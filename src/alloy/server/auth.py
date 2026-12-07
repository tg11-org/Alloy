"""Scoped API tokens.

A token has scopes like "publish:misery-*", "promote:misery-*", "delete:*" or "admin".
Only the SHA-256 of a token is stored. Tokens look like `alloy_<43 chars>`.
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
SCOPE_RE = re.compile(r"^(admin|(publish|promote|delete):[a-z0-9.*?_+\-\[\]]+)$")


@dataclass
class Principal:
    token_id: int
    name: str
    scopes: list[str]

    @property
    def actor(self) -> str:
        return f"token:{self.name}"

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


def create_token(conn, name: str, scopes: list[str]) -> str:
    validate_scopes(scopes)
    token = "alloy_" + secrets.token_urlsafe(32)
    conn.execute(
        "INSERT INTO tokens (name, hash, scopes, created) VALUES (?, ?, ?, ?)",
        (name, hash_token(token), json.dumps(scopes), iso(utcnow())),
    )
    return token


def lookup(conn, token: str) -> Principal | None:
    if not token.startswith("alloy_"):
        return None
    h = hash_token(token)
    row = conn.execute("SELECT * FROM tokens WHERE hash = ? AND revoked = 0", (h,)).fetchone()
    if row is None or not hmac.compare_digest(row["hash"], h):
        return None
    conn.execute("UPDATE tokens SET last_used = ? WHERE id = ?", (iso(utcnow()), row["id"]))
    return Principal(row["id"], row["name"], json.loads(row["scopes"]))
