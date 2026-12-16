import json

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.openpgp import SigningKey, certificate_fingerprint, keyring
from alloy.server.app import create_app

PPA_PATH = "/freecad-maintainers/freecad-stable/ubuntu"


class Launchpad:
    def __init__(self, key: SigningKey, served: SigningKey | None = None):
        self.key = key
        self.served = served or key
        self.hits = []
        self.down = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.hits.append(str(request.url))
        if self.down:
            raise httpx.ConnectError("down")
        host, path = request.url.host, request.url.path
        if host == "api.launchpad.net" and path == "/1.0/~freecad-maintainers/+archive/ubuntu/freecad-stable":
            return httpx.Response(200, json={"signing_key_fingerprint": self.key.fingerprint})
        if host == "keyserver.ubuntu.com" and path == "/pks/lookup":
            assert request.url.params["search"] == "0x" + self.key.fingerprint
            return httpx.Response(200, text="-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: Hostname:\n\n"
                                  + __import__("base64").b64encode(keyring([self.served])).decode()
                                  + "\n-----END PGP PUBLIC KEY BLOCK-----\n")
        if host == "ppa.launchpadcontent.net" and path == PPA_PATH + "/dists/noble/InRelease":
            return httpx.Response(200, stream=httpx.ByteStream(b"signed by the PPA"), headers={"Content-Length": "17"})
        return httpx.Response(404)


@pytest.fixture
def ppa(env, tmp_path):
    key = SigningKey.generate("Launchpad PPA for FreeCAD Maintainers")
    lp = Launchpad(key)
    env.repo.create_repository("freecad", "proxy", "apt", config={"upstream": "ppa:freecad-maintainers/freecad-stable"})
    env.ptc = TestClient(create_app(env.cfg, env.repo, resign_interval=0,
                                    upstream_transport=httpx.MockTransport(lp.handler)))
    env.lp, env.key = lp, key
    return env


def test_ppa_shorthand_and_files(ppa):
    row = ppa.repo.db.connect().execute("SELECT config FROM repositories WHERE name='freecad'").fetchone()
    cfg = json.loads(row["config"])
    assert cfg == {"ppa": "freecad-maintainers/freecad-stable",
                   "upstream": "https://ppa.launchpadcontent.net" + PPA_PATH}
    r = ppa.ptc.get("/apt/freecad/dists/noble/InRelease")
    assert r.status_code == 200 and r.content == b"signed by the PPA"


def test_ppa_key_checked_and_cached(ppa):
    r = ppa.ptc.get("/apt/freecad/key.asc")
    assert r.status_code == 200, r.text
    assert certificate_fingerprint(r.text) == ppa.key.fingerprint
    assert r.headers["x-alloy-fingerprint"] == ppa.key.fingerprint
    n = len(ppa.lp.hits)
    ppa.lp.down = True
    assert ppa.ptc.get("/apt/freecad/key.asc").status_code == 200  # from the cache
    assert len(ppa.lp.hits) == n
    page = ppa.ptc.get("/apt/freecad/")
    assert page.status_code == 200
    assert ppa.key.fingerprint in page.text and "freecad-maintainers-freecad-stable.asc" in page.text


def test_ppa_wrong_key_refused(env):
    lp = Launchpad(SigningKey.generate("real"), served=SigningKey.generate("impostor"))
    env.repo.create_repository("freecad", "proxy", "apt", config={"upstream": "ppa:freecad-maintainers/freecad-stable"})
    tc = TestClient(create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(lp.handler)))
    r = tc.get("/apt/freecad/key.asc")
    assert r.status_code == 502 and "not " + lp.key.fingerprint in r.json()["error"]
    assert "could not be fetched" in tc.get("/apt/freecad/").text


def test_not_a_ppa(env):
    env.repo.create_repository("ubuntu", "proxy", "apt", config={"upstream": "http://archive.example/ubuntu"})
    assert env.tc.get("/apt/ubuntu/key.asc").status_code == 404
