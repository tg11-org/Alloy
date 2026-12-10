"""Sign-in with TG11-Accounts (OpenID Connect), browser sessions, and who may see which repository.

Flow: authorization code with PKCE (S256), `state` bound to a short-lived cookie, `nonce` checked
in the ID token, and the ID token's signature checked against the provider's JWKS.

Repositories are public unless marked private. A private repository is visible to its owner,
its members, and site admins. Users exist once they have signed in; nothing is created on the
provider side.
"""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import secrets
import time
import urllib.parse
from dataclasses import dataclass

import httpx
import jwt

from .. import metadata as md
from ..config import Config
from .service import AlloyError, NotFound

SESSION_COOKIE = "alloy_session"
STATE_COOKIE = "alloy_login"
STATE_TTL = 600
DISCOVERY_TTL = 3600
ID_TOKEN_ALGS = ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES256", "ES384", "ES512", "EdDSA"]


class LoginFailed(AlloyError):
    status = 400


@dataclass
class User:
    id: int
    username: str
    display_name: str
    email: str
    is_admin: bool

    @classmethod
    def from_row(cls, r) -> "User":
        return cls(r["id"], r["username"], r["display_name"] or r["username"], r["email"], bool(r["is_admin"]))


def _hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def safe_next(target: str | None) -> str:
    """Only same-site paths: `/x` yes, `//evil`, `/\\evil` and absolute URLs no."""
    if not target or not target.startswith("/") or target.startswith("//") or "\\" in target:
        return "/"
    return target


# --- who may see what --------------------------------------------------------------------------
def can_read(conn, user: User | None, repo_row) -> bool:
    if (repo_row["visibility"] or "public") == "public":
        return True
    if user is None:
        return False
    if user.is_admin or repo_row["owner_id"] == user.id:
        return True
    if repo_row["org_id"] is not None and conn.execute(
            "SELECT 1 FROM organization_members WHERE org_id=? AND user_id=?",
            (repo_row["org_id"], user.id)).fetchone() is not None:
        return True
    return conn.execute("SELECT 1 FROM repository_members WHERE repository_id=? AND user_id=?",
                        (repo_row["id"], user.id)).fetchone() is not None


def readable_repo_ids(conn, user: User | None) -> set[int]:
    rows = conn.execute("SELECT id, owner_id, org_id, visibility FROM repositories").fetchall()
    return {r["id"] for r in rows if can_read(conn, user, r)}


def check_package_readable(conn, user: User | None, package: str, principal=None) -> None:
    """Raise NotFound (not Forbidden, so private names don't leak) unless the package is readable.

    `principal` is an API token: one that may publish, promote or delete the package may also read it.
    """
    r = conn.execute("SELECT r.* FROM packages p JOIN repositories r ON r.id=p.repository_id WHERE p.name=?",
                     (package,)).fetchone()
    if r is None or can_read(conn, user, r):
        return
    if principal is not None and principal.may_use_repo(r["id"], "read") \
            and any(principal.allows(a, package) for a in ("publish", "promote", "delete")):
        return
    raise NotFound(f"no package {package}")


# --- users and sessions --------------------------------------------------------------------------
class Accounts:
    def __init__(self, cfg: Config, db, transport=None):
        self.cfg = cfg
        self.acfg = cfg.accounts
        self.db = db
        self.transport = transport
        self._discovery: tuple[float, dict] | None = None
        self._jwks: tuple[float, dict] | None = None

    @property
    def enabled(self) -> bool:
        return self.acfg.enabled

    @property
    def secure_cookies(self) -> bool:
        return self.cfg.public_url.startswith("https://")

    @property
    def redirect_uri(self) -> str:
        return f"{self.cfg.public_url}/auth/callback"

    def user_for_session(self, token: str | None) -> User | None:
        if not token:
            return None
        conn = self.db.connect()
        r = conn.execute(
            "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.hash=? AND s.expires>? AND u.disabled=0",
            (_hash(token), md.iso(md.utcnow()))).fetchone()
        return User.from_row(r) if r else None

    def start_session(self, user_id: int, ip: str | None) -> str:
        token = secrets.token_urlsafe(32)
        now = md.utcnow()
        with self.db.connect() as conn:
            conn.execute("DELETE FROM sessions WHERE expires<=?", (md.iso(now),))
            conn.execute("INSERT INTO sessions (hash, user_id, created, expires, ip) VALUES (?,?,?,?,?)",
                         (_hash(token), user_id, md.iso(now),
                          md.iso(now + dt.timedelta(days=self.acfg.session_days)), ip))
        return token

    def end_session(self, token: str | None) -> None:
        if token:
            with self.db.connect() as conn:
                conn.execute("DELETE FROM sessions WHERE hash=?", (_hash(token),))

    def upsert_user(self, claims: dict, ip: str | None = None) -> int:
        sub = str(claims["sub"])
        username = str(claims.get("preferred_username") or claims.get("nickname") or claims.get("email") or sub)
        groups = claims.get(self.acfg.groups_claim) or []
        if isinstance(groups, str):
            groups = [groups]
        admin = sub in self.acfg.admin_subjects or bool(self.acfg.admin_group and self.acfg.admin_group in groups)
        now = md.iso(md.utcnow())
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE issuer=? AND subject=?", (self.acfg.issuer, sub)).fetchone()
            if row is None:
                cur = conn.execute(
                    "INSERT INTO users (issuer, subject, username, email, display_name, is_admin, created, last_login)"
                    " VALUES (?,?,?,?,?,?,?,?)",
                    (self.acfg.issuer, sub, username, str(claims.get("email") or ""), str(claims.get("name") or ""),
                     int(admin), now, now))
                uid = cur.lastrowid
                action = "user.create"
            else:
                uid = row["id"]
                if row["disabled"]:
                    raise LoginFailed("this account is disabled on Alloy")
                # Config can grant admin; it never takes away an admin set with `alloy user admin`.
                conn.execute(
                    "UPDATE users SET username=?, email=?, display_name=?, is_admin=max(is_admin, ?), last_login=? WHERE id=?",
                    (username, str(claims.get("email") or ""), str(claims.get("name") or ""), int(admin), now, uid))
                action = "user.login"
            conn.execute("INSERT INTO audit (ts, actor, action, target, detail, ip) VALUES (?,?,?,?,?,?)",
                         (now, f"user:{username}", action, username, "{}", ip))
        return uid

    # --- OpenID Connect ------------------------------------------------------------------------
    def _client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=self.transport, timeout=15, follow_redirects=False)

    async def discovery(self) -> dict:
        if self._discovery and time.monotonic() - self._discovery[0] < DISCOVERY_TTL:
            return self._discovery[1]
        async with self._client() as c:
            r = await c.get(f"{self.acfg.issuer}/.well-known/openid-configuration")
        if r.status_code != 200:
            raise LoginFailed(f"sign-in provider discovery failed ({r.status_code})")
        doc = r.json()
        if doc.get("issuer", "").rstrip("/") != self.acfg.issuer:
            raise LoginFailed("sign-in provider reports a different issuer than alloy.toml")
        self._discovery = (time.monotonic(), doc)
        return doc

    async def _jwk_set(self, force: bool = False) -> jwt.PyJWKSet:
        if force or not self._jwks or time.monotonic() - self._jwks[0] > DISCOVERY_TTL:
            d = await self.discovery()
            async with self._client() as c:
                r = await c.get(d["jwks_uri"])
            if r.status_code != 200:
                raise LoginFailed(f"could not fetch the provider's signing keys ({r.status_code})")
            self._jwks = (time.monotonic(), r.json())
        return jwt.PyJWKSet.from_dict(self._jwks[1])

    async def login_url(self, next_path: str) -> tuple[str, str]:
        """Returns (provider URL to redirect to, state for the binding cookie)."""
        d = await self.discovery()
        state = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        verifier = secrets.token_urlsafe(48)
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        now = md.utcnow()
        with self.db.connect() as conn:
            conn.execute("DELETE FROM login_states WHERE created<?",
                         (md.iso(now - dt.timedelta(seconds=STATE_TTL)),))
            conn.execute("INSERT INTO login_states (state, nonce, verifier, next, created) VALUES (?,?,?,?,?)",
                         (state, nonce, verifier, safe_next(next_path), md.iso(now)))
        q = urllib.parse.urlencode({
            "response_type": "code",
            "client_id": self.acfg.client_id,
            "redirect_uri": self.redirect_uri,
            "scope": " ".join(self.acfg.scopes),
            "state": state,
            "nonce": nonce,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        })
        sep = "&" if "?" in d["authorization_endpoint"] else "?"
        return f"{d['authorization_endpoint']}{sep}{q}", state

    async def finish_login(self, code: str, state: str, cookie_state: str | None, ip: str | None) -> tuple[int, str]:
        """Returns (user id, path to send the browser back to)."""
        if not cookie_state or not secrets.compare_digest(state, cookie_state):
            raise LoginFailed("sign-in was started in another browser or expired; try again")
        with self.db.connect() as conn:
            row = conn.execute("SELECT * FROM login_states WHERE state=?", (state,)).fetchone()
            conn.execute("DELETE FROM login_states WHERE state=?", (state,))
        if row is None or md.parse_iso(row["created"]) < md.utcnow() - dt.timedelta(seconds=STATE_TTL):
            raise LoginFailed("sign-in expired; try again")
        d = await self.discovery()
        form = {"grant_type": "authorization_code", "code": code, "redirect_uri": self.redirect_uri,
                "code_verifier": row["verifier"]}
        auth = None
        methods = d.get("token_endpoint_auth_methods_supported") or ["client_secret_basic"]
        secret = self.acfg.secret()
        if secret and "client_secret_basic" in methods:
            auth = (urllib.parse.quote(self.acfg.client_id, safe=""), urllib.parse.quote(secret, safe=""))
        else:
            form["client_id"] = self.acfg.client_id
            if secret:
                form["client_secret"] = secret
        async with self._client() as c:
            r = await c.post(d["token_endpoint"], data=form, auth=auth, headers={"Accept": "application/json"})
        if r.status_code != 200:
            raise LoginFailed(f"the sign-in provider refused the code ({r.status_code})")
        tokens = r.json()
        claims = await self.verify_id_token(tokens.get("id_token") or "", row["nonce"])
        if d.get("userinfo_endpoint") and tokens.get("access_token"):
            async with self._client() as c:
                u = await c.get(d["userinfo_endpoint"], headers={"Authorization": f"Bearer {tokens['access_token']}"})
            if u.status_code == 200:
                info = u.json()
                if str(info.get("sub")) == str(claims["sub"]):
                    claims = {**info, **claims}
        return self.upsert_user(claims, ip), row["next"]

    async def verify_id_token(self, id_token: str, nonce: str) -> dict:
        if not id_token:
            raise LoginFailed("the sign-in provider sent no ID token")
        try:
            header = jwt.get_unverified_header(id_token)
        except jwt.PyJWTError as e:
            raise LoginFailed(f"malformed ID token: {e}") from None
        if header.get("alg") not in ID_TOKEN_ALGS:
            raise LoginFailed(f"ID token algorithm {header.get('alg')!r} is not accepted")
        key = None
        for attempt in (False, True):  # refetch once: the provider may have rotated keys
            keys = await self._jwk_set(force=attempt)
            key = next((k for k in keys.keys if not header.get("kid") or k.key_id == header.get("kid")), None)
            if key:
                break
        if key is None:
            raise LoginFailed("ID token is signed with a key the provider does not publish")
        try:
            claims = jwt.decode(id_token, key=key, algorithms=[header["alg"]], audience=self.acfg.client_id,
                                issuer=(await self.discovery())["issuer"], leeway=60,
                                options={"require": ["exp", "iat", "iss", "aud", "sub"]})
        except jwt.PyJWTError as e:
            raise LoginFailed(f"ID token rejected: {e}") from None
        if not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
            raise LoginFailed("ID token nonce does not match this sign-in")
        return claims
