"""Scoped API tokens.

A token has scopes like "publish:misery-*", "promote:misery-*", "delete:*", "read:misery-*" or "admin".
Only the SHA-256 of a token is stored. Tokens look like `alloy_<43 chars>`.

Two kinds:

* Server tokens, made by an admin with `alloy token create`: their scopes are all there is.
* Personal tokens, made by a signed-in user (Account page or `alloyctl login`): their scopes AND the
  user's current rights apply. They work only in the repositories chosen when the token was made, and
  only while the user still owns them or is a write/admin member (site admins: every repository).
  Disabling the user, or removing them from a repository, takes effect on the next request.

`read:<glob>` is for machines that only download from private repositories. A token with a read scope reads only the
packages its scopes match; one that has nothing but read scopes can't change anything. Tokens without a read scope
read what they always did (see `access.Access` and `accounts.check_package_readable`).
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

ACTIONS = ("read", "publish", "promote", "delete")
SCOPE_RE = re.compile(r"^(admin|(read|publish|promote|delete):[a-z0-9.*?_+@/\-\[\]]+)$")  # @ and /: npm scopes


WRITE_ROLES = ("owner", "write", "admin")


@dataclass
class Principal:
    token_id: int
    name: str
    scopes: list[str]
    user: str | None = None                 # username, for personal tokens
    repo_roles: dict[int, str] | None = None  # personal tokens: repository id -> role; None = not limited
    user_id: int | None = None              # personal tokens: whose. Look the user up by this, never by name

    @property
    def actor(self) -> str:
        return f"user:{self.user}/token:{self.name}" if self.user else f"token:{self.name}"

    @property
    def read_only(self) -> bool:
        return all(s.startswith("read:") for s in self.scopes)

    @property
    def limits_reads(self) -> bool:
        """Does this token read only the packages its scopes name?"""
        return "admin" not in self.scopes and any(s.startswith("read:") for s in self.scopes)

    @property
    def reads_everything(self) -> bool:
        return "read:*" in self.scopes

    def may_read(self, package: str) -> bool:
        """A token that may change a package may also read it."""
        return any(self.allows(a, package) for a in ACTIONS)

    def may_use_repo(self, repository_id: int, action: str) -> bool:
        """May this token act in this repository? Personal tokens: deleting needs owner or admin."""
        if action != "read" and self.read_only:
            return False
        if self.repo_roles is None:
            return True
        role = self.repo_roles.get(repository_id)
        if role is None:
            return False
        if role == "read":
            return action == "read"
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
            raise ValueError(f"bad scope {s!r}; use admin or read|publish|promote|delete:<package glob>")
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
        from .accounts import User, can_read  # imports service, which imports this module

        for rid in set(chosen) - set(roles):  # not (or no longer) allowed to write, but still to read
            r = conn.execute("SELECT * FROM repositories WHERE id=?", (rid,)).fetchone()
            if r is not None and can_read(conn, User.from_row(u), r):
                roles[rid] = "read"
    conn.execute("UPDATE tokens SET last_used = ? WHERE id = ?", (now, row["id"]))
    return Principal(row["id"], row["name"], json.loads(row["scopes"]), user, roles, row["user_id"])
