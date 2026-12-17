"""SSH public keys for the read-only rsync service.

People enroll their own public keys (Account page, or `alloyctl ssh setup` with a personal token). Alloy writes
them to one authorized_keys file that only the restricted service's sshd reads, each line locked down with
``restrict``, a forced read-only command and an ``expiry-time``. Revoking a key rewrites the file; sshd reads it
on every login, so no reload is needed. There is never a shared private key: Alloy only stores public halves.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import os
import re
import struct
import tempfile
from pathlib import Path

from .. import metadata as md
from .service import AlloyError, NotFound

ALLOWED_TYPES = {
    "ssh-ed25519", "sk-ssh-ed25519@openssh.com",
    "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "sk-ecdsa-sha2-nistp256@openssh.com",
    "ssh-rsa",
}
MIN_RSA_BITS = 3072
MAX_KEYS_PER_USER = 20
EXPIRY_CHOICES = (30, 90, 365)
DEFAULT_EXPIRY = 365
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._@()-]{0,63}$")


def _read_string(blob: bytes, off: int) -> tuple[bytes, int]:
    if off + 4 > len(blob):
        raise ValueError("truncated")
    (n,) = struct.unpack(">I", blob[off:off + 4])
    if off + 4 + n > len(blob):
        raise ValueError("truncated")
    return blob[off + 4:off + 4 + n], off + 4 + n


def parse_public_key(line: str) -> tuple[str, str, str]:
    """Return (type, base64 data, SHA256 fingerprint) for one OpenSSH public key line.

    Options in front of the key ("command=..." and the like) and anything after it are refused or dropped:
    only the bare key is kept, so nobody can smuggle their own options into authorized_keys.
    """
    parts = (line or "").strip().split()
    if len(parts) < 2:
        raise AlloyError("paste one OpenSSH public key, e.g. the contents of id_ed25519.pub")
    ktype, data = parts[0], parts[1]
    if ktype not in ALLOWED_TYPES:
        raise AlloyError(f"key type {ktype[:40]!r} is not accepted; use ssh-ed25519 (ssh-keygen -t ed25519)")
    try:
        blob = base64.b64decode(data, validate=True)
        inner, off = _read_string(blob, 0)
        if inner.decode() != ktype:
            raise ValueError("type mismatch")
        if ktype == "ssh-rsa":
            _e, off = _read_string(blob, off)
            n, off = _read_string(blob, off)
            bits = int.from_bytes(n, "big").bit_length()
            if bits < MIN_RSA_BITS:
                raise AlloyError(f"RSA keys need at least {MIN_RSA_BITS} bits (this one has {bits}); ed25519 is better")
        elif ktype == "ssh-ed25519":
            pk, off = _read_string(blob, off)
            if len(pk) != 32:
                raise ValueError("bad ed25519 key")
    except AlloyError:
        raise
    except Exception:
        raise AlloyError("that doesn't look like a valid OpenSSH public key") from None
    fp = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")
    return ktype, data, fp


def add(conn, user, public_key: str, name: str = "", days: int = DEFAULT_EXPIRY, actor: str | None = None,
        ip: str | None = None, audit=None) -> dict:
    ktype, data, fp = parse_public_key(public_key)
    name = (name or "").strip() or (public_key.strip().split()[2] if len(public_key.split()) > 2 else "ssh key")
    name = re.sub(r"[^A-Za-z0-9 ._@()-]", "-", name)[:64].strip("-. ") or "ssh key"
    if days not in EXPIRY_CHOICES:
        raise AlloyError(f"expiry must be one of {', '.join(map(str, EXPIRY_CHOICES))} days")
    if conn.execute("SELECT 1 FROM ssh_keys WHERE fingerprint=?", (fp,)).fetchone():
        raise AlloyError("that key is already enrolled (revoke it first to enroll it again)")
    active = conn.execute("SELECT count(*) FROM ssh_keys WHERE user_id=? AND revoked=0", (user.id,)).fetchone()[0]
    if active >= MAX_KEYS_PER_USER:
        raise AlloyError(f"at most {MAX_KEYS_PER_USER} active SSH keys per account; revoke one first")
    now = md.utcnow()
    expires = md.iso(now + dt.timedelta(days=days))
    cur = conn.execute(
        "INSERT INTO ssh_keys (user_id, name, key_type, key_data, fingerprint, created, expires) VALUES (?,?,?,?,?,?,?)",
        (user.id, name, ktype, data, fp, md.iso(now), expires))
    if audit:
        audit(conn, actor or f"user:{user.username}", "sshkey.add", f"user:{user.username}",
              {"fingerprint": fp, "name": name, "expires": expires}, ip)
    return {"id": cur.lastrowid, "name": name, "type": ktype, "fingerprint": fp, "expires": expires}


def list_for(conn, user_id: int) -> list[dict]:
    now = md.iso(md.utcnow())
    out = []
    for r in conn.execute("SELECT * FROM ssh_keys WHERE user_id=? ORDER BY revoked, id DESC", (user_id,)):
        state = "revoked" if r["revoked"] else ("expired" if r["expires"] and r["expires"] <= now else "active")
        out.append({"id": r["id"], "name": r["name"], "type": r["key_type"], "fingerprint": r["fingerprint"],
                    "created": r["created"], "expires": r["expires"], "state": state})
    return out


def revoke(conn, user, key_id: int, actor: str | None = None, ip: str | None = None, audit=None,
           any_user: bool = False) -> dict:
    r = conn.execute("SELECT * FROM ssh_keys WHERE id=?", (key_id,)).fetchone()
    if r is None or (not any_user and r["user_id"] != user.id):
        raise NotFound("no such SSH key")
    conn.execute("UPDATE ssh_keys SET revoked=1 WHERE id=?", (key_id,))
    if audit:
        audit(conn, actor or f"user:{user.username}", "sshkey.revoke", f"key:{r['fingerprint']}", {}, ip)
    return {"id": key_id, "fingerprint": r["fingerprint"]}


def authorized_keys(conn, command: str) -> str:
    """The whole authorized_keys file for the restricted account: active keys of enabled users only."""
    now = md.utcnow()
    if '"' in command or "\n" in command:
        raise ValueError("ssh_command must not contain quotes or newlines")
    lines = ["# Written by Alloy (alloy ssh-keys write). Do not edit: changes are overwritten.\n"]
    rows = conn.execute(
        "SELECT k.*, u.username FROM ssh_keys k JOIN users u ON u.id=k.user_id "
        "WHERE k.revoked=0 AND u.disabled=0 ORDER BY k.id")
    for r in rows:
        if r["expires"] and md.parse_iso(r["expires"]) <= now:
            continue
        opts = f'restrict,command="{command}"'
        if r["expires"]:
            # Server-local time without a "Z": the UTC suffix needs a newer OpenSSH than Ubuntu 22.04 has.
            opts += f',expiry-time="{md.parse_iso(r["expires"]).astimezone().strftime("%Y%m%d%H%M")}"'
        comment = f"alloy-key-{r['id']}-{re.sub(r'[^A-Za-z0-9._-]', '', r['username'])}"
        lines.append(f"{opts} {r['key_type']} {r['key_data']} {comment}\n")
    return "".join(lines)


def write_authorized_keys(conn, path: Path, command: str) -> int:
    """Atomically replace `path`. Returns the number of keys written. Mode 0644: public keys only."""
    text = authorized_keys(conn, command)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".alloy-keys-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)
    return text.count("\n") - 1


def host_info(cfg) -> dict | None:
    """What the signed timestamp tells clients about the rsync service, or None if it isn't set up."""
    if not cfg.ssh_host or cfg.ssh_host_key_file is None:
        return None
    try:
        line = Path(cfg.ssh_host_key_file).read_text().strip()
    except OSError:
        return None
    ktype, data, fp = parse_public_key(line)
    return {"host": cfg.ssh_host, "port": cfg.ssh_port, "user": cfg.ssh_user, "proxy": cfg.ssh_proxy,
            "host_keys": [f"{ktype} {data}"], "host_key_fingerprints": [fp]}
