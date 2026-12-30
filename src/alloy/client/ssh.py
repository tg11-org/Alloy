"""`alloyctl ssh setup`: everything needed for read-only rsync, without touching ~/.ssh.

* The service's host key comes from the signed timestamp (verified against the root you pinned with
  `alloyctl trust`), so the first connection is never a blind "trust this host?" prompt.
* Your client key is your own: made here with ssh-keygen if you don't name one, and only its public half is
  sent to Alloy (with a personal token from `alloyctl login`), or pasted by you on the Account page.
* Everything goes in Alloy's own folder (``~/.config/alloy/ssh/`` or ``%APPDATA%\\Alloy\\ssh``): a separate
  ``known_hosts`` and an SSH ``config`` with a host alias. Your ~/.ssh/config and known_hosts are never read or
  written.
"""

from __future__ import annotations

import os
import re
import shutil
import socket
import subprocess
from dataclasses import dataclass
from pathlib import Path

from .api import Client, HTTPError, config_dir
from .trust import TrustError


@dataclass
class Setup:
    alias: str
    config: Path
    known_hosts: Path
    key: Path
    service: dict
    enrolled: dict | None
    note: str = ""


def ssh_dir() -> Path:
    return config_dir() / "ssh"


def service_info(client: Client) -> dict:
    info = client.refresh()["timestamp"].get("ssh")
    if not info or not info.get("host") or not info.get("host_keys"):
        raise TrustError(f"{client.server} does not offer rsync over SSH (no signed host key published)")
    return checked_info(info)


def checked_info(info: dict) -> dict:
    """These values go into an SSH config and a known_hosts file, one per line: refuse anything but plain ones."""
    keys = info.get("host_keys")
    ok = (isinstance(info.get("host"), str) and re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", info["host"])
          and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_-]{0,31}", str(info.get("user", "alloy-sync")))
          and re.fullmatch(r"[0-9]{1,5}", str(info.get("port", 22))) and 0 < int(info.get("port", 22)) < 65536
          and isinstance(keys, list) and keys
          and all(isinstance(k, str) and re.fullmatch(r"[a-z0-9@.-]+ [A-Za-z0-9+/=]+", k) for k in keys))
    if not ok:
        raise TrustError("the server's SSH details are not usable (unexpected characters)")
    return info


def _q(p: Path | str) -> str:
    s = str(p)
    if '"' in s or "\n" in s:
        raise ValueError(f"unusable path for an SSH config: {s!r}")
    return f'"{s}"' if any(c.isspace() for c in s) else s


def _keygen(path: Path, comment: str) -> None:
    exe = shutil.which("ssh-keygen")
    if not exe:
        raise TrustError("ssh-keygen not found: install OpenSSH, or pass --key with an existing key")
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        subprocess.run([exe, "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(path)], check=True)
    except subprocess.CalledProcessError as e:
        raise TrustError(f"ssh-keygen failed (exit {e.returncode})") from None


def known_hosts_text(info: dict) -> str:
    host = info["host"] if int(info.get("port", 22)) == 22 else f"[{info['host']}]:{int(info['port'])}"
    return "".join(f"{host} {k}\n" for k in info["host_keys"])


def config_text(alias: str, info: dict, key: Path, known_hosts: Path) -> str:
    lines = [
        "# Written by alloyctl ssh setup. Use with: ssh -F <this file>  (rsync -e 'ssh -F <this file>')",
        f"Host {alias}",
        f"    HostName {info['host']}",
        f"    User {info.get('user', 'alloy-sync')}",
        f"    Port {int(info.get('port', 22))}",
        f"    IdentityFile {_q(key)}",
        "    IdentitiesOnly yes",
        f"    UserKnownHostsFile {_q(known_hosts)}",
        "    StrictHostKeyChecking yes",
        "    UpdateHostKeys no",
        "    ForwardAgent no",
        "    ForwardX11 no",
        "    ClearAllForwardings yes",
        "    RequestTTY no",
    ]
    if info.get("proxy") == "cloudflared":
        lines.append("    ProxyCommand cloudflared access ssh --hostname %h")
    return "\n".join(lines) + "\n"


def setup(client: Client, *, key: Path | None = None, alias: str = "alloy", name: str | None = None,
          days: int = 365, enroll: bool = True) -> Setup:
    if not alias.replace("-", "").replace("_", "").isalnum():
        raise ValueError("alias: letters, digits, - and _ only")
    info = service_info(client)
    d = ssh_dir()
    d.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(d, 0o700)
    except OSError:
        pass
    key = Path(key) if key else d / "id_ed25519"
    pub = Path(str(key) + ".pub")
    if not key.exists():
        if pub.exists():
            raise TrustError(f"{pub} exists without its private key {key}")
        _keygen(key, f"alloy@{socket.gethostname()}")
    if not pub.exists():
        raise TrustError(f"no public key next to {key} (expected {pub})")
    try:
        os.chmod(key, 0o600)
    except OSError:
        pass

    enrolled, note = None, ""
    if enroll:
        if client.token:
            try:
                enrolled = client.ssh_key_add(pub.read_text().strip(), name or f"alloyctl on {socket.gethostname()}"[:64],
                                              days)
            except HTTPError as e:
                if "already enrolled" in str(e):
                    note = "this key was already enrolled"
                else:
                    raise
        else:
            note = (f"no token: paste {pub} on your Account page ({client.server}/account#ssh-keys), "
                    "or run `alloyctl login` and this command again")

    kh = d / "known_hosts"
    kh.write_text(known_hosts_text(info))
    cfg = d / "config"
    cfg.write_text(config_text(alias, info, key, kh))
    return Setup(alias, cfg, kh, key, info, enrolled, note)
