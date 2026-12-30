"""Personal tokens: people who signed in with TG11-Accounts make their own, like GitHub's personal access
tokens, on the Account page or with `alloyctl login`.

A personal token carries scopes (read / publish / promote / delete on a package glob) and the list of
repositories it may be used in. Each request also checks the user's rights at that moment (see
`auth.lookup`), so a token never outlives its owner's access.

`alloyctl login` uses a device authorization flow (in the style of RFC 8628) that Alloy runs itself,
so it works from a headless shell or WSL and does not need anything new on the TG11-Accounts side:

1. alloyctl POSTs /v1/cli/login and gets a device_code (secret, kept by the CLI) and a user_code.
2. The person opens /cli/activate, signs in, checks the code and the name of the machine, picks the
   repositories and actions, and approves.
3. alloyctl polls /v1/cli/login/token with its device_code; once approved it gets the token, once.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import secrets

from .. import metadata as md
from . import auth
from .accounts import User, can_read
from .auth import ACTIONS
from .browse import group_members
from .service import AlloyError, Forbidden, NotFound

# What the forms send as `days` -> (label, lifetime). Days are plain numbers; "0" is never.
EXPIRY_CHOICES: dict[str, tuple[str, dt.timedelta | None]] = {
    "1h": ("in 1 hour", dt.timedelta(hours=1)),
    "1": ("in 1 day", dt.timedelta(days=1)),
    "7": ("in 7 days", dt.timedelta(days=7)),
    "30": ("in 30 days", dt.timedelta(days=30)),
    "90": ("in 90 days", dt.timedelta(days=90)),
    "365": ("in 365 days", dt.timedelta(days=365)),
    "0": ("never", None),
}
DEFAULT_EXPIRY = "90"
LOGIN_TTL = 600                          # seconds a `alloyctl login` code stays valid
POLL_INTERVAL = 3
USER_CODE_ALPHABET = "BCDFGHJKLMNPQRSTVWXZ"  # no vowels (no words), no look-alikes
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._@:+-]{0,63}$")
PATTERN_RE = re.compile(r"^[a-z0-9.*?_+@/\-\[\]]{1,100}$")  # @ and /: npm scopes, owner/name


class LoginPending(AlloyError):
    """Polling before the person approved. `code` follows RFC 8628."""

    status = 400

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _hash(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def _audit(conn, actor: str, action: str, target: str, detail: dict, ip: str | None) -> None:
    conn.execute("INSERT INTO audit (ts, actor, action, target, detail, ip) VALUES (?,?,?,?,?,?)",
                 (md.iso(md.utcnow()), actor, action, target, json.dumps(detail, sort_keys=True), ip))


def csrf_token(session_cookie: str | None) -> str:
    """Per-session form token: forms that change things carry it, so another site cannot post them."""
    return _hash("alloy-csrf:" + (session_cookie or ""))[:32]


def check_csrf(session_cookie: str | None, sent: str | None) -> None:
    if not session_cookie or not sent or not secrets.compare_digest(csrf_token(session_cookie), sent):
        raise Forbidden("this form expired; reload the page and try again")


def writable_repos(conn, user: User) -> list[dict]:
    roles = auth.user_repo_roles(conn, user.id, user.is_admin)
    rows = conn.execute("SELECT id, name, type, format, visibility FROM repositories WHERE type='hosted'"
                        " ORDER BY name").fetchall()
    return [{**dict(r), "role": roles[r["id"]]} for r in rows if r["id"] in roles]


def read_only_repos(conn, user: User) -> list[dict]:
    """Private repositories the user may read but not publish to (also proxies and groups): for read tokens only.
    Public ones are left out, since they need no token."""
    writable = {r["id"] for r in writable_repos(conn, user)}
    rows = conn.execute("SELECT * FROM repositories WHERE visibility='private' ORDER BY name").fetchall()
    return [{**{k: r[k] for k in ("id", "name", "type", "format", "visibility")}, "role": "read"}
            for r in rows if r["id"] not in writable and can_read(conn, user, r)]


def with_members(conn, user: User, repo_ids: list[int]) -> list[int]:
    """The chosen repositories plus the private members of chosen groups, as far as the user may read them. Without
    them a group would answer as if its private packages didn't exist."""
    out = set(repo_ids)
    for r in conn.execute("SELECT * FROM repositories WHERE type='group'").fetchall():
        if r["id"] in out:
            out |= {m["id"] for m in group_members(conn, r)
                    if (m["visibility"] or "public") != "public" and can_read(conn, user, m)}
    return sorted(out)


def _validate(conn, user: User, name: str, actions: list[str], pattern: str, repo_ids: list[int],
              days: str) -> tuple[list[str], list[int], str | None]:
    name = (name or "").strip()
    if not NAME_RE.match(name):
        raise AlloyError("give the token a name: letters, digits, spaces and . _ @ : + - (up to 64)")
    actions = [a for a in ACTIONS if a in set(actions)]
    if not actions:
        raise AlloyError("pick at least one of read, publish, promote, delete")
    pattern = (pattern or "*").strip()
    if not PATTERN_RE.match(pattern):
        raise AlloyError("package pattern: lower-case name or glob such as userpkg or misery-*")
    allowed = {r["id"] for r in writable_repos(conn, user)}
    readable = {r["id"] for r in read_only_repos(conn, user)}
    repo_ids = sorted(set(repo_ids))
    if not repo_ids:
        raise AlloyError("pick at least one repository")
    if actions == ["read"]:
        if not set(repo_ids) <= allowed | readable:
            raise Forbidden("you can only make tokens for repositories you own or may write to, and read tokens for"
                            " private ones you may read")
        repo_ids = with_members(conn, user, repo_ids)
    elif not set(repo_ids) <= allowed:
        raise Forbidden("you can only make tokens for repositories you own or may write to"
                        + ("; for the others make a token that only has read" if set(repo_ids) <= allowed | readable else ""))
    if days not in EXPIRY_CHOICES:
        raise AlloyError(f"expiry must be one of: {', '.join(label for label, _ in EXPIRY_CHOICES.values())}")
    lifetime = EXPIRY_CHOICES[days][1]
    expires = md.iso(md.utcnow() + lifetime) if lifetime else None
    return [f"{a}:{pattern}" for a in actions], repo_ids, expires


def create(conn, user: User, name: str, actions: list[str], pattern: str, repo_ids: list[int],
           days: str = DEFAULT_EXPIRY, ip: str | None = None) -> tuple[str, dict]:
    """Make a personal token now (Account page). Returns (token, info); the token is shown once."""
    scopes, repo_ids, expires = _validate(conn, user, name, actions, pattern, repo_ids, days)
    token = auth.create_token(conn, name.strip(), scopes, user.id, repo_ids, expires)
    _audit(conn, f"user:{user.username}", "token.create", name.strip(),
           {"scopes": scopes, "repositories": _repo_names(conn, repo_ids), "expires": expires}, ip)
    return token, {"name": name.strip(), "scopes": scopes, "repositories": _repo_names(conn, repo_ids),
                   "expires": expires}


def _repo_names(conn, ids) -> list[str]:
    if not ids:
        return []
    marks = ",".join("?" * len(ids))
    return [r["name"] for r in conn.execute(f"SELECT name FROM repositories WHERE id IN ({marks}) ORDER BY name",
                                            list(ids))]


def list_for(conn, user_id: int) -> list[dict]:
    now = md.iso(md.utcnow())
    out = []
    for r in conn.execute("SELECT * FROM tokens WHERE user_id=? ORDER BY revoked, id DESC", (user_id,)):
        d = {k: r[k] for k in ("id", "name", "created", "last_used", "expires", "revoked")}
        d["scopes"] = json.loads(r["scopes"])
        d["repositories"] = _repo_names(conn, json.loads(r["repositories"] or "[]"))
        d["state"] = "revoked" if r["revoked"] else ("expired" if r["expires"] and r["expires"] <= now else "active")
        out.append(d)
    return out


def revoke(conn, user: User, token_id: int, ip: str | None = None) -> None:
    n = conn.execute("UPDATE tokens SET revoked=1 WHERE id=? AND user_id=? AND revoked=0",
                     (token_id, user.id)).rowcount
    if not n:
        raise NotFound("no such token")
    _audit(conn, f"user:{user.username}", "token.revoke", str(token_id), {}, ip)


def describe_principal(conn, p: auth.Principal) -> dict:
    row = conn.execute("SELECT * FROM tokens WHERE id=?", (p.token_id,)).fetchone()
    return {"name": p.name, "user": p.user, "scopes": p.scopes,
            "repositories": _repo_names(conn, sorted(p.repo_roles)) if p.repo_roles is not None else None,
            "expires": row["expires"] if row else None, "personal": p.user is not None}


# --- alloyctl login (device authorization) -----------------------------------------------------
def normalize_user_code(code: str | None) -> str:
    letters = "".join(c for c in (code or "").upper() if c.isalpha())
    return f"{letters[:4]}-{letters[4:8]}" if len(letters) == 8 else ""


def start_login(conn, client_name: str, ip: str | None) -> dict:
    client_name = re.sub(r"[^\w .@:+-]", "", str(client_name or ""))[:64].strip() or "alloyctl"
    now = md.utcnow()
    conn.execute("DELETE FROM cli_logins WHERE expires<=?", (md.iso(now),))
    device_code = secrets.token_urlsafe(32)
    for _ in range(10):
        letters = "".join(secrets.choice(USER_CODE_ALPHABET) for _ in range(8))
        user_code = f"{letters[:4]}-{letters[4:]}"
        if not conn.execute("SELECT 1 FROM cli_logins WHERE user_code=?", (user_code,)).fetchone():
            break
    conn.execute("INSERT INTO cli_logins (device_hash, user_code, client_name, created, expires, ip)"
                 " VALUES (?,?,?,?,?,?)",
                 (_hash(device_code), user_code, client_name, md.iso(now),
                  md.iso(now + dt.timedelta(seconds=LOGIN_TTL)), ip))
    return {"device_code": device_code, "user_code": user_code, "expires_in": LOGIN_TTL,
            "interval": POLL_INTERVAL, "client_name": client_name}


def pending(conn, user_code: str) -> dict | None:
    code = normalize_user_code(user_code)
    if not code:
        return None
    r = conn.execute("SELECT * FROM cli_logins WHERE user_code=? AND status='pending' AND expires>?",
                     (code, md.iso(md.utcnow()))).fetchone()
    return dict(r) if r else None


def decide(conn, user: User, user_code: str, approve: bool, name: str = "", actions: list[str] = (),
           pattern: str = "*", repo_ids: list[int] = (), days: str = DEFAULT_EXPIRY, ip: str | None = None) -> dict:
    row = pending(conn, user_code)
    if row is None:
        raise NotFound("that code is unknown or expired; run alloyctl login again")
    if not approve:
        conn.execute("UPDATE cli_logins SET status='denied', user_id=? WHERE device_hash=?",
                     (user.id, row["device_hash"]))
        _audit(conn, f"user:{user.username}", "cli_login.deny", row["client_name"], {}, ip)
        return row
    scopes, repo_ids, expires = _validate(conn, user, name or row["client_name"], list(actions), pattern,
                                          list(repo_ids), days)
    conn.execute("UPDATE cli_logins SET status='approved', user_id=?, token_name=?, scopes=?, repositories=?,"
                 " token_expires=? WHERE device_hash=?",
                 (user.id, (name or row["client_name"]).strip(), json.dumps(scopes), json.dumps(repo_ids), expires,
                  row["device_hash"]))
    _audit(conn, f"user:{user.username}", "cli_login.approve", row["client_name"],
           {"scopes": scopes, "repositories": _repo_names(conn, repo_ids), "expires": expires}, ip)
    return row


def poll(conn, device_code: str, ip: str | None = None) -> dict:
    """The CLI asks for its token. Raises LoginPending until approved; hands the token out once."""
    now = md.utcnow()
    row = conn.execute("SELECT * FROM cli_logins WHERE device_hash=?", (_hash(device_code or ""),)).fetchone()
    if row is None:
        raise LoginPending("expired_token", "this login is unknown or already used; run alloyctl login again")
    if md.parse_iso(row["expires"]) <= now:
        conn.execute("DELETE FROM cli_logins WHERE device_hash=?", (row["device_hash"],))
        raise LoginPending("expired_token", "the code expired before it was approved; run alloyctl login again")
    if row["status"] == "denied":
        conn.execute("DELETE FROM cli_logins WHERE device_hash=?", (row["device_hash"],))
        raise LoginPending("access_denied", "the login was declined in the browser")
    if row["status"] == "pending":
        last = row["last_poll"]
        conn.execute("UPDATE cli_logins SET last_poll=? WHERE device_hash=?", (md.iso(now), row["device_hash"]))
        if last and md.parse_iso(last) > now - dt.timedelta(seconds=POLL_INTERVAL - 1):
            raise LoginPending("slow_down", "polling too fast")
        raise LoginPending("authorization_pending", "waiting for approval in the browser")
    u = conn.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone()
    conn.execute("DELETE FROM cli_logins WHERE device_hash=?", (row["device_hash"],))
    if u is None or u["disabled"]:
        raise LoginPending("access_denied", "this account is disabled on Alloy")
    scopes, repo_ids = json.loads(row["scopes"]), json.loads(row["repositories"])
    token = auth.create_token(conn, row["token_name"], scopes, u["id"], repo_ids, row["token_expires"])
    _audit(conn, f"user:{u['username']}", "token.create", row["token_name"],
           {"scopes": scopes, "repositories": _repo_names(conn, repo_ids), "expires": row["token_expires"],
            "via": "alloyctl login"}, ip)
    return {"token": token, "name": row["token_name"], "user": u["username"], "scopes": scopes,
            "repositories": _repo_names(conn, repo_ids), "expires": row["token_expires"]}
