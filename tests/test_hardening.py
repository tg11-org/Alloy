"""Small checks on values that come from outside: control files, URLs, server answers."""

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.client import ssh as cssh
from alloy.client.api import Client
from alloy.client.trust import TrustError
from alloy.server.app import create_app
from alloy.server.apt import BadPackage, parse_deb822
from alloy.server.docker import same_site
from alloy.server.netguard import AllowList, guard_sync_client


def test_control_fields_are_unique():
    assert parse_deb822("Package: a\nVersion: 1\n") == [("Package", "a"), ("Version", "1")]
    for text in ("Package: a\nVersion: 1\nPackage: b\n", "Package: a\npackage: b\n"):
        with pytest.raises(BadPackage):
            parse_deb822(text)


def test_same_site():
    assert same_site("https://auth.docker.io/token", "https://registry-1.docker.io")
    assert same_site("https://ghcr.io/token", "https://ghcr.io")
    assert same_site("https://gitlab.com/jwt/auth", "https://registry.gitlab.com")
    assert same_site("https://10.0.0.5:5000/token", "https://10.0.0.5:5000")
    assert not same_site("https://auth.example.net/token", "https://registry-1.docker.io")
    assert not same_site("https://10.0.0.6/token", "https://10.0.0.5")
    assert not same_site("not a url", "https://ghcr.io")


def test_registry_login_stays_on_the_registrys_site(env, tmp_path):
    seen = []

    def handler(request):
        seen.append((request.url.host, request.headers.get("authorization", "")))
        if request.url.host in ("auth.reg.example", "tokens.elsewhere.example"):
            return httpx.Response(200, json={"token": "t"})
        if request.headers.get("authorization") != "Bearer t":
            return httpx.Response(401, headers={"WWW-Authenticate": f'Bearer realm="{env.realm}",service="reg"'})
        return httpx.Response(404, json={"errors": [{"code": "MANIFEST_UNKNOWN"}]})

    secret = tmp_path / "token"
    secret.write_text("s3cret")
    env.repo.create_repository("reg", "proxy", "docker", config={
        "upstream": "https://hub.reg.example", "username": "me", "token_file": str(secret)})
    for realm, with_login in (("https://auth.reg.example/token", True), ("https://tokens.elsewhere.example/token", False)):
        env.realm = realm
        seen.clear()
        app = create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(handler))
        TestClient(app).get("/v2/reg/library/demo/manifests/latest", headers={"Authorization": f"Bearer {env.admin}"})
        asked = [a for h, a in seen if h == httpx.URL(realm).host]
        assert asked and all(a.startswith("Basic ") == with_login for a in asked), (realm, seen)


def test_webhook_client_connects_only_to_public_addresses():
    c = httpx.Client(timeout=5)
    guard_sync_client(c, AllowList())
    for url in ("http://127.0.0.1:9/", "http://localhost:9/", "http://[::1]:9/", "http://10.0.0.1/"):
        with pytest.raises(httpx.ConnectError, match="private or local|cannot resolve"):
            c.post(url, content=b"{}")


def test_ssh_details_must_be_plain():
    good = {"host": "rs-ssh.example.org", "port": 22, "user": "alloy-sync", "host_keys": ["ssh-ed25519 AAAAC3Nz"]}
    assert cssh.checked_info(good) is good
    for key, value in (("host", "a\n    ProxyCommand x"), ("host", "a b"), ("user", "u\nx"), ("user", "-oProxyCommand=x"),
                       ("port", "22\nx"), ("port", 0), ("host_keys", ["ssh-ed25519 AAAA\nother ssh-rsa BBBB"]),
                       ("host_keys", [])):
        with pytest.raises(TrustError):
            cssh.checked_info({**good, key: value})


def test_snap_download_takes_plain_file_names(tmp_path):
    class Fake:
        def __init__(self, info):
            self.info = info

        def request(self, method, path, body=None, headers=None):
            import json
            return 200, json.dumps(self.info).encode()

        def download(self, path, out, headers=None):
            raise AssertionError("nothing should be downloaded")

    good = {"snap_id": "abc", "revision": 3, "sha3_384": "0" * 96, "file": "demo_3.snap", "assert_file": "demo_3.assert"}
    for key, value in (("file", "../demo.snap"), ("assert_file", "/tmp/x"), ("file", ""), ("snap_id", "a/b"),
                       ("sha3_384", "zz")):
        c = Client("http://testserver", state_dir=tmp_path / "s", transport=Fake({**good, key: value}))
        with pytest.raises(TrustError):
            c.snap_download("demo", dest=tmp_path / "out")
    assert not (tmp_path / "out").exists()
