"""Scoped API tokens.

A token has scopes like "publish:misery-*", "promote:misery-*", "delete:*" or "admin".
Only the SHA-256 of a token is stored. Tokens look like `alloy_<43 chars>`.

Two kinds:

* Server tokens, made by an admin with `alloy token create`: their scopes are all there is.
* Personal tokens, made by a signed-in user (Account page or `alloyctl login`): their scopes AND the
  user's current rights apply. They work only in the repositories chosen when the token was made, and
  only while the user still owns them or is a write/admin member (site admins: every repository).
  Disabling the user, or removing them from a repository, takes effect on the next request.
"""

from __future__ import annotations

import fnmatch
import hashlib
import hmac
import json
import re
import secrets
from dataclasses import dataclass

from ..metadata import iso, utcnow

ACTIONS = ("publish", "promote", "delete")
SCOPE_RE = re.compile(r"^(admin|(publish|promote|delete):[a-z0-9.*?_+@/\-\[\]]+)$")  # @ and /: npm scopes


WRITE_ROLES = ("owner", "write", "admin")


@dataclass
class Principal:
    token_id: int
    name: str
    scopes: list[str]
    user: str | None = None                 # username, for personal tokens
    repo_roles: dict[int, str] | None = None  # personal tokens: repository id -> role; None = not limited

    @property
    def actor(self) -> str:
        return f"user:{self.user}/token:{self.name}" if self.user else f"token:{self.name}"

    def may_use_repo(self, repository_id: int, action: str) -> bool:
        """Personal tokens: may this token act in this repository? Deleting needs owner or admin."""
        if self.repo_roles is None:
            return True
        role = self.repo_roles.get(repository_id)
        if role is None:
            return False
        return action != "delete" or role in ("owner", "admin")

    def allows(self, action: str, package: str) -> bool:
        if "admin" in self.scopes:
            return True
        for s in self.scopes:
            a, _, pattern = s.partition(":")
            if a == action and fnmatch.fnmatchcase(package, pattern):
                return True
        return False


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def validate_scopes(scopes: list[str]) -> list[str]:
    if not scopes:
        raise ValueError("a token needs at least one scope")
    for s in scopes:
        if not SCOPE_RE.match(s):
            raise ValueError(f"bad scope {s!r}; use admin or publish|promote|delete:<package glob>")
    return scopes


def create_token(conn, name: str, scopes: list[str], user_id: int | None = None,
                 repositories: list[int] | None = None, expires: str | None = None) -> str:
    validate_scopes(scopes)
    if user_id is not None and "admin" in scopes:
        raise ValueError("personal tokens cannot have the admin scope")
    if user_id is not None and not repositories:
        raise ValueError("a personal token needs at least one repository")
    token = "alloy_" + secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO tokens (name, hash, scopes, created, user_id, repositories, expires) VALUES (?,?,?,?,?,?,?)",
        (name, hash_token(token), json.dumps(scopes), iso(utcnow()), user_id,
         json.dumps(sorted(set(repositories))) if repositories else None, expires),
    )
    return token


def user_repo_roles(conn, user_id: int, is_admin: bool) -> dict[int, str]:
    """Repositories this user may write to, with their role: owner, admin or write."""
    if is_admin:
        return {r["id"]: "admin" for r in conn.execute("SELECT id FROM repositories")}
    roles = {r["repository_id"]: r["role"] for r in conn.execute(
        "SELECT repository_id, role FROM repository_members WHERE user_id=? AND role IN ('write','admin')",
        (user_id,))}
    # Organization repositories: owners are admins there, maintainers may write; plain members only read.
    for r in conn.execute(
            "SELECT r.id, m.role FROM organization_members m JOIN repositories r ON r.org_id=m.org_id"
            " WHERE m.user_id=? AND m.role IN ('owner','maintainer')", (user_id,)):
        if r["role"] == "owner":
            roles[r["id"]] = "admin"
        else:
            roles.setdefault(r["id"], "write")
    for r in conn.execute("SELECT id FROM repositories WHERE owner_id=?", (user_id,)):
        roles[r["id"]] = "owner"
    return roles


def lookup(conn, token: str) -> Principal | None:
    if not token.startswith("alloy_"):
        return None
    h = hash_token(token)
    row = conn.execute("SELECT * FROM tokens WHERE hash = ? AND revoked = 0", (h,)).fetchone()
    if row is None or not hmac.compare_digest(row["hash"], h):
        return None
    now = iso(utcnow())
    if row["expires"] and row["expires"] <= now:
        return None
    user = None
    roles = None
    if row["user_id"] is not None:
        u = conn.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone()
        if u is None or u["disabled"]:
            return None
        user = u["username"]
        current = user_repo_roles(conn, u["id"], bool(u["is_admin"]))
        chosen = json.loads(row["repositories"] or "[]")
        roles = {rid: current[rid] for rid in chosen if rid in current}
    conn.execute("UPDATE tokens SET last_used = ? WHERE id = ?", (now, row["id"]))
    return Principal(row["id"], row["name"], json.loads(row["scopes"]), user, roles)
