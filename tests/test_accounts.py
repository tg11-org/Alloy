"""TG11-Accounts sign-in (OpenID Connect), private repositories, and /browse listings."""

import base64
import hashlib
import re
import json
import secrets
import time
import urllib.parse

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from alloy.server import cli
from alloy.server.db import SCHEMA_VERSION
from alloy.server.accounts import safe_next
from alloy.server.app import create_app

from conftest import upload

ISSUER = "https://accounts.example"


class FakeProvider:
    """Just enough of an OpenID provider: discovery, JWKS, token and userinfo endpoints."""

    def __init__(self):
        self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.kid = "k1"
        self.codes: dict[str, dict] = {}
        self.claims = {"sub": "u-123", "preferred_username": "gage", "name": "Gage", "email": "g@example.test",
                       "groups": ["staff"]}
        self.tamper: dict = {}
        self.token_requests: list[httpx.Request] = []

    def jwk(self):
        d = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key()))
        return {**d, "kid": self.kid, "use": "sig", "alg": "RS256"}

    def authorize(self, url: str) -> tuple[str, str]:
        """Plays the user approving the sign-in; returns (code, state)."""
        q = dict(urllib.parse.parse_qsl(urllib.parse.urlsplit(url).query))
        assert url.startswith(ISSUER + "/authorize?")
        assert q["response_type"] == "code" and q["client_id"] == "alloy"
        assert q["redirect_uri"] == "http://testserver/auth/callback"
        assert q["code_challenge_method"] == "S256" and "openid" in q["scope"].split()
        code = secrets.token_urlsafe(8)
        self.codes[code] = q
        return code, q["state"]

    def id_token(self, q):
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": "alloy", "iat": now, "exp": now + 300, "nonce": q["nonce"],
                  **self.claims, **self.tamper}
        return jwt.encode(claims, self.key, algorithm="RS256", headers={"kid": self.kid})

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        if path == "/.well-known/openid-configuration":
            return httpx.Response(200, json={
                "issuer": ISSUER, "authorization_endpoint": ISSUER + "/authorize",
                "token_endpoint": ISSUER + "/token", "jwks_uri": ISSUER + "/jwks",
                "userinfo_endpoint": ISSUER + "/userinfo",
                "token_endpoint_auth_methods_supported": ["client_secret_basic"],
            })
        if path == "/jwks":
            return httpx.Response(200, json={"keys": [self.jwk()]})
        if path == "/token":
            self.token_requests.append(request)
            form = dict(urllib.parse.parse_qsl(request.content.decode()))
            expected = "Basic " + base64.b64encode(b"alloy:s3cret").decode()
            if request.headers.get("authorization") != expected:
                return httpx.Response(401, json={"error": "invalid_client"})
            q = self.codes.pop(form.get("code"), None)
            if q is None:
                return httpx.Response(400, json={"error": "invalid_grant"})
            challenge = base64.urlsafe_b64encode(hashlib.sha256(form["code_verifier"].encode()).digest()).rstrip(b"=")
            if challenge.decode() != q["code_challenge"]:
                return httpx.Response(400, json={"error": "invalid_grant", "error_description": "pkce"})
            return httpx.Response(200, json={"access_token": "at", "token_type": "Bearer",
                                             "id_token": self.id_token(q)})
        if path == "/userinfo":
            return httpx.Response(200, json={"sub": self.claims["sub"], "email_verified": True})
        return httpx.Response(404)


@pytest.fixture
def site(env):
    env.cfg.accounts.issuer = ISSUER
    env.cfg.accounts.client_id = "alloy"
    env.cfg.accounts.client_secret = "s3cret"
    env.cfg.accounts.admin_group = "alloy-admins"
    env.idp = FakeProvider()
    env.app = create_app(env.cfg, env.repo, resign_interval=0, oidc_transport=httpx.MockTransport(env.idp.handler))
    env.web = TestClient(env.app, follow_redirects=False)
    return env


def sign_in(site, client=None, next_path="/account"):
    client = client or site.web
    r = client.get("/auth/login", params={"next": next_path})
    assert r.status_code == 303, r.text
    code, state = site.idp.authorize(r.headers["location"])
    return client.get("/auth/callback", params={"code": code, "state": state})


def test_sign_in_and_out(site):
    assert site.web.get("/auth/me").json() == {"signed_in": False, "accounts_enabled": True}
    assert "Sign in" in site.web.get("/").text
    r = sign_in(site)
    assert r.status_code == 303 and r.headers["location"] == "/account"
    assert "alloy_session" in r.headers["set-cookie"] and "HttpOnly" in r.headers["set-cookie"]
    me = site.web.get("/auth/me").json()
    assert me == {"signed_in": True, "username": "gage", "name": "Gage", "admin": False}
    page = site.web.get("/account")
    assert page.status_code == 200 and "g@example.test" in page.text and "Sign out" in page.text
    # Only a hash of the cookie is stored.
    token = site.web.cookies.get("alloy_session")
    stored = [r["hash"] for r in site.repo.db.connect().execute("SELECT hash FROM sessions")]
    assert token not in stored and hashlib.sha256(token.encode()).hexdigest() in stored

    assert site.web.post("/auth/logout").status_code == 403  # only from Alloy's own Sign out button
    assert site.web.get("/auth/me").json()["signed_in"] is True
    form = re.search(r'action="/auth/logout"><input type="hidden" name="csrf" value="([0-9a-f]+)"', page.text)
    assert site.web.post("/auth/logout", data={"csrf": form[1]}).status_code == 303
    site.web.cookies.clear()
    site.web.cookies.set("alloy_session", token)  # the old cookie no longer works
    assert site.web.get("/auth/me").json()["signed_in"] is False
    # Signing in again finds the same user.
    sign_in(site)
    assert site.repo.db.connect().execute("SELECT count(*) FROM users").fetchone()[0] == 1


def test_admin_from_group(site):
    site.idp.claims["groups"] = ["alloy-admins"]
    sign_in(site)
    assert site.web.get("/auth/me").json()["admin"] is True


def test_state_must_come_from_same_browser(site):
    r = site.web.get("/auth/login")
    code, state = site.idp.authorize(r.headers["location"])
    other = TestClient(site.app, follow_redirects=False)
    r = other.get("/auth/callback", params={"code": code, "state": state})
    assert r.status_code == 400 and "another browser" in r.text
    assert other.get("/auth/me").json()["signed_in"] is False


def test_state_is_single_use(site):
    r = site.web.get("/auth/login")
    code, state = site.idp.authorize(r.headers["location"])
    assert site.web.get("/auth/callback", params={"code": code, "state": state}).status_code == 303
    site.web.cookies.set("alloy_login", state)
    r = site.web.get("/auth/callback", params={"code": code, "state": state})
    assert r.status_code == 400 and "expired" in r.text


@pytest.mark.parametrize("tamper, message", [
    ({"aud": "someone-else"}, "audience"),
    ({"iss": "https://evil.example"}, "issuer"),
    ({"nonce": "wrong"}, "nonce"),
    ({"exp": int(time.time()) - 3600}, "expired"),
])
def test_bad_id_tokens_rejected(site, tamper, message):
    site.idp.tamper = tamper
    r = sign_in(site)
    assert r.status_code == 400 and message in r.text.lower()
    assert site.web.get("/auth/me").json()["signed_in"] is False


def test_id_token_signed_by_unknown_key_rejected(site):
    published = site.idp.jwk()
    site.idp.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)  # signs with an unpublished key
    site.idp.jwk = lambda: published
    r = sign_in(site)
    assert r.status_code == 400 and "signature" in r.text.lower()


def test_provider_error_shown(site):
    r = site.web.get("/auth/callback", params={"error": "access_denied", "error_description": "User cancelled"})
    assert r.status_code == 400 and "User cancelled" in r.text


def test_open_redirects_refused():
    assert safe_next("/browse/x/") == "/browse/x/"
    for bad in ("https://evil.example/", "//evil.example", "/\\evil.example", "", None, "javascript:alert(1)"):
        assert safe_next(bad) == "/"


def test_sign_in_off_when_not_configured(env):
    assert "Sign in" not in env.tc.get("/").text
    r = env.tc.get("/auth/login", follow_redirects=False)
    assert r.status_code == 404 and "not set up" in r.text
    assert env.tc.get("/auth/me").json() == {"signed_in": False, "accounts_enabled": False}


# --- browse ------------------------------------------------------------------------------------

def test_browse_raw_repository(env):
    assert upload(env.tc, env.build, "misery-pack", "1.0.0", {"misery.pak": b"PAK" * 100, "README.txt": b"hi"}).status_code == 201
    assert upload(env.tc, env.build, "misery-pack", "1.1.0", {"misery.pak": b"PAK" * 200}).status_code == 201
    top = env.tc.get("/browse/")
    assert top.status_code == 200 and "raw/" in top.text
    assert env.tc.get("/browse/?format=json").json()["repositories"][0]["files"] == 3
    r = env.tc.get("/browse/raw/")
    assert r.status_code == 200 and "Index of" in r.text and "misery-pack/" in r.text
    listing = env.tc.get("/browse/raw/misery-pack/1.0.0/?format=json").json()
    assert [(e["name"], e["size"]) for e in listing["entries"]] == [("README.txt", 2), ("misery.pak", 300)]
    assert listing["entries"][1]["url"] == "/files/misery-pack/1.0.0/misery.pak"
    assert env.tc.get(listing["entries"][1]["url"]).content == b"PAK" * 100
    # Files redirect to their download URL; missing paths 404; ".." never escapes.
    r = env.tc.get("/browse/raw/misery-pack/1.0.0/misery.pak", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "/files/misery-pack/1.0.0/misery.pak"
    assert env.tc.get("/browse/raw/nope/").status_code == 404
    assert env.tc.get("/browse/nope/").status_code == 404


def test_browse_lists_proxy_cache(env):
    from test_apt import Upstream

    up = Upstream()
    env.repo.create_repository("ubuntu", "proxy", "apt", config={"upstream": "http://archive.example/ubuntu/"})
    tc = TestClient(create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(up.handler)))
    assert tc.get("/browse/ubuntu/?format=json").json()["entries"] == []
    tc.get("/apt/ubuntu/pool/main/h/hello/hello_2.10-3_amd64.deb")
    tc.get("/apt/ubuntu/dists/noble/InRelease")
    top = tc.get("/browse/ubuntu/?format=json").json()["entries"]
    assert [(e["name"], e["type"]) for e in top] == [("dists", "dir"), ("pool", "dir")]
    deep = tc.get("/browse/ubuntu/pool/main/h/hello/?format=json").json()["entries"]
    assert deep[0]["name"] == "hello_2.10-3_amd64.deb" and deep[0]["size"] == 300_000
    assert deep[0]["url"] == "/apt/ubuntu/pool/main/h/hello/hello_2.10-3_amd64.deb"
    n = len(up.hits)
    tc.get("/browse/ubuntu/pool/main/h/hello/")
    assert len(up.hits) == n  # browsing never goes upstream
    # A name with LIKE wildcards matches literally.
    assert tc.get("/browse/ubuntu/poo%25/").status_code == 404


# --- private repositories ---------------------------------------------------------------------

def test_private_repository_visibility(site):
    assert upload(site.tc, site.admin, "secret-pack", "1.0.0", {"a.bin": b"x"}, repository="raw").status_code == 201
    site.repo.create_repository("mine")
    assert upload(site.tc, site.admin, "open-pack", "1.0.0", {"b.bin": b"y"}, repository="mine").status_code == 201
    cfg = site.tmp / "alloy.toml"
    cfg.write_text(f'[storage]\ndata_dir = "{site.cfg.data_dir}"\n')
    run = lambda *a: cli.main(["-c", str(cfg), *a])  # noqa: E731
    run("repo", "set", "raw", "--visibility", "private")

    guest = TestClient(site.app, follow_redirects=False)
    assert "secret-pack" not in guest.get("/").text and "open-pack" in guest.get("/").text
    assert "raw/" not in guest.get("/browse/").text
    for path in ("/browse/raw/", "/packages/secret-pack", "/files/secret-pack/1.0.0/a.bin",
                 "/v1/metadata/packages/secret-pack.json", "/v1/secret-pack/stable/latest"):
        assert guest.get(path).status_code == 404, path
    # A token that may publish the package can still read it (alloyctl pull for private repos).
    h = {"Authorization": f"Bearer {site.build}"}
    assert guest.get("/v1/metadata/packages/secret-pack.json", headers=h).status_code == 404  # build: misery-* only
    h = {"Authorization": f"Bearer {site.admin}"}
    assert guest.get("/files/secret-pack/1.0.0/a.bin", headers=h).content == b"x"

    # Owner sees it once signed in; a different user does not until made a member.
    sign_in(site)
    run("repo", "set", "raw", "--owner", "gage")
    assert site.web.get("/browse/raw/").status_code == 200
    assert site.web.get("/files/secret-pack/1.0.0/a.bin").content == b"x"
    assert "raw" in site.web.get("/account").text

    other = TestClient(site.app, follow_redirects=False)
    site.idp.claims = {"sub": "u-456", "preferred_username": "friend"}
    sign_in(site, other)
    assert other.get("/browse/raw/").status_code == 404
    run("repo", "member", "raw", "friend", "read")
    assert other.get("/browse/raw/").status_code == 200
    run("user", "set", "friend", "--disabled", "on")
    assert other.get("/auth/me").json()["signed_in"] is False


def test_existing_database_gains_owner_columns(tmp_path):
    import sqlite3

    from alloy.server.db import Database

    path = tmp_path / "old.db"
    c = sqlite3.connect(path)
    c.executescript("CREATE TABLE schema_version (version INTEGER NOT NULL); INSERT INTO schema_version VALUES (2);"
                    "CREATE TABLE repositories (id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE, type TEXT NOT NULL,"
                    " format TEXT NOT NULL DEFAULT 'raw', config TEXT NOT NULL DEFAULT '{}', created TEXT NOT NULL);"
                    "INSERT INTO repositories (name, type, created) VALUES ('raw', 'hosted', 'x');")
    c.commit()
    c.close()
    db = Database(path)
    row = db.connect().execute("SELECT * FROM repositories").fetchone()
    assert row["visibility"] == "public" and row["owner_id"] is None
    assert db.connect().execute("SELECT version FROM schema_version").fetchone()[0] == SCHEMA_VERSION
    Database(path)  # second open is a no-op
