import base64
import hashlib
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.client.api import Client, HTTPError
from alloy.client.trust import TrustError
from alloy.server import auth
from alloy.server.app import create_app
from alloy.server.service import AlloyError
from alloy.server.snap import parse_channel, pick, split_assertions

from conftest import TestTransport

ROOT_KEY = "-CvQKAwRQ5h3Ffn10FILJoEZUXOv6km9FwA80-Rcj-f-6jadQ89VRswHNiEB9Lxk"
STORE_KEY = "BWDEoaqyr25nF5SNCvEv2v7QnM9QsfCc0PBMYD_i2NGSQ32EF2d4D0hqUel3m8ul"
SNAP_ID = "A" * 31 + "B"
SNAP = b"hsqs" + b"\0" * 5000 + b"librepcb"
DIGEST_HEX = hashlib.sha3_384(SNAP).hexdigest()
DIGEST_B64 = base64.urlsafe_b64encode(hashlib.sha3_384(SNAP).digest()).decode().rstrip("=")


def assertion(headers: dict, body: bytes = b"") -> bytes:
    h = dict(headers)
    if body:
        h["body-length"] = str(len(body))
    text = "\n".join(f"{k}: {v}" for k, v in h.items()).encode()
    sig = b"AcLBXAQAAQoABgUCX" + b"x" * 40
    return text + b"\n\n" + (body + b"\n\n" if body else b"") + sig


ASSERTIONS = {
    f"/v2/assertions/snap-revision/{DIGEST_B64}": assertion({
        "type": "snap-revision", "authority-id": "canonical", "snap-sha3-384": DIGEST_B64,
        "developer-id": "dev123", "snap-id": SNAP_ID, "snap-revision": "77", "snap-size": str(len(SNAP)),
        "sign-key-sha3-384": STORE_KEY}),
    f"/v2/assertions/snap-declaration/16/{SNAP_ID}": assertion({
        "type": "snap-declaration", "authority-id": "canonical", "series": "16", "snap-id": SNAP_ID,
        "publisher-id": "dev123", "snap-name": "librepcb", "sign-key-sha3-384": STORE_KEY}),
    "/v2/assertions/account/dev123": assertion({
        "type": "account", "authority-id": "canonical", "account-id": "dev123", "display-name": "LibrePCB",
        "validation": "unproven", "sign-key-sha3-384": STORE_KEY}),
    f"/v2/assertions/account-key/{STORE_KEY}": assertion({
        "type": "account-key", "authority-id": "canonical", "account-id": "canonical", "name": "store",
        "public-key-sha3-384": STORE_KEY, "sign-key-sha3-384": ROOT_KEY}, body=b"AcbBTQRWhcGAARAA" + b"k" * 30),
}


def channel(track, risk, arch, rev, data=SNAP):
    return {"channel": {"architecture": arch, "name": risk, "risk": risk, "track": track},
            "download": {"sha3-384": hashlib.sha3_384(data).hexdigest(), "size": len(data),
                         "url": f"https://api.snapcraft.io/api/v1/snaps/download/{SNAP_ID}_{rev}.snap"},
            "revision": rev, "version": f"1.{rev}", "base": "core22", "confinement": "strict", "type": "app"}


INFO = {"name": "librepcb", "snap-id": SNAP_ID, "snap": {"summary": "EDA software"},
        "channel-map": [channel("latest", "stable", "amd64", 77), channel("latest", "edge", "amd64", 80, b"edge"),
                        channel("latest", "stable", "arm64", 78, b"arm")]}


class Store:
    def __init__(self):
        self.hits = []
        self.down = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.hits.append((request.url.path, dict(request.headers)))
        if self.down:
            raise httpx.ConnectError("down")
        p = request.url.path
        if p == "/v2/snaps/info/librepcb":
            assert request.headers["snap-device-series"] == "16"
            return httpx.Response(200, json=INFO)
        if p.startswith("/v2/snaps/info/"):
            return httpx.Response(404, json={"error-list": [{"code": "resource-not-found"}]})
        if p == f"/api/v1/snaps/download/{SNAP_ID}_77.snap":  # the store redirects to its CDN
            return httpx.Response(302, headers={"Location": "https://cdn.example/librepcb_77.snap"})
        if p == f"/api/v1/snaps/download/{SNAP_ID}_78.snap":  # not the bytes the store's digest names
            return httpx.Response(200, stream=httpx.ByteStream(SNAP))
        if p == "/librepcb_77.snap":
            return httpx.Response(200, stream=httpx.ByteStream(SNAP), headers={"Content-Length": str(len(SNAP))})
        if p in ASSERTIONS:
            assert request.headers["accept"] == "application/x.ubuntu.assertion"
            return httpx.Response(200, content=ASSERTIONS[p])
        return httpx.Response(404)


@pytest.fixture
def snap(env):
    store = Store()
    env.repo.create_repository("snapcraft", "proxy", "snap", config={"upstream": "https://api.snapcraft.io"})
    app = create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(store.handler))
    env.stc = TestClient(app)
    env.store = store
    return env


def test_channels():
    assert parse_channel("stable") == ("latest", "stable")
    assert parse_channel("8.x") == ("8.x", "stable")
    assert parse_channel("8.x/beta") == ("8.x", "beta")
    with pytest.raises(AlloyError):
        parse_channel("latest/nightly")
    assert pick(INFO, "stable", "amd64")["revision"] == 77
    assert pick(INFO, "edge", "amd64")["revision"] == 80
    assert pick(INFO, "beta", "amd64")["revision"] == 77  # closed: follows stable
    with pytest.raises(AlloyError, match="no riscv64 build"):
        pick(INFO, "stable", "riscv64")
    with pytest.raises(AlloyError, match="nothing in 2.x/stable"):
        pick(INFO, "2.x/stable", "amd64")


def test_resolve_and_info_cache(snap):
    r = snap.stc.get("/snap/snapcraft/resolve/librepcb?arch=amd64")
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["revision"] == 77 and d["sha3_384"] == DIGEST_HEX and d["base"] == "core22"
    assert d["snap_url"] == f"http://testserver/snap/snapcraft/download/{SNAP_ID}_77.snap"
    assert d["assert_url"] == f"http://testserver/snap/snapcraft/assertions/{DIGEST_HEX}.assert"
    n = len(snap.store.hits)
    assert snap.stc.get("/snap/snapcraft/resolve/librepcb?channel=edge").json()["revision"] == 80
    assert len(snap.store.hits) == n  # info came from the cache
    snap.store.down = True
    with snap.stc as c:  # still served while the store is down (fresh cache)
        assert c.get("/snap/snapcraft/info/librepcb").json()["snap-id"] == SNAP_ID
    snap.store.down = False
    assert snap.stc.get("/snap/snapcraft/resolve/nosuchsnap").status_code == 404
    assert snap.stc.get("/snap/snapcraft/resolve/Bad_Name").status_code == 404
    assert snap.stc.get("/snap/snapcraft/resolve/librepcb?arch=sparc").status_code == 400
    page = snap.stc.get("/snap/snapcraft/")
    assert page.status_code == 200 and "snap-download librepcb" in page.text and "librepcb</code></a>" in page.text


def test_download_is_cached(snap):
    url = f"/snap/snapcraft/download/{SNAP_ID}_77.snap"
    r = snap.stc.get(url)
    assert r.status_code == 200 and r.content == SNAP and r.headers["x-alloy-cache"] == "miss"
    r = snap.stc.get(url)
    assert r.content == SNAP and r.headers["x-alloy-cache"] == "hit"
    assert r.headers["content-type"] == "application/vnd.snap"
    assert sum(1 for p, _ in snap.store.hits if p.endswith(".snap")) == 2  # one redirect + one CDN fetch
    assert snap.stc.get("/snap/snapcraft/download/../../etc/passwd").status_code == 404
    assert snap.stc.get("/snap/snapcraft/download/notasnap.snap").status_code == 404
    assert snap.stc.get(f"/snap/snapcraft/download/{SNAP_ID}_99.snap").status_code == 404


def test_assertions_bundle(snap):
    r = snap.stc.get(f"/snap/snapcraft/assertions/{DIGEST_HEX}.assert")
    assert r.status_code == 200, r.text
    parts = split_assertions(r.content)
    types = [p.split(b"\n", 1)[0].decode() for p in parts]
    # prerequisites before what needs them; the built-in canonical account and root key left out
    assert types == ["type: account-key", "type: account", "type: snap-declaration", "type: snap-revision"]
    assert b"account-id: canonical\ndisplay-name" not in r.content
    assert ROOT_KEY.encode() not in r.content.replace(b"sign-key-sha3-384: " + ROOT_KEY.encode(), b"")
    # the body of the account-key survives intact
    assert ASSERTIONS[f"/v2/assertions/account-key/{STORE_KEY}"] in r.content
    assert snap.stc.get("/snap/snapcraft/assertions/" + "0" * 96 + ".assert").status_code == 404
    assert snap.stc.get("/snap/snapcraft/assertions/xyz.assert").status_code == 404


def test_alloyctl_snap_download(snap, tmp_path):
    c = Client("http://testserver", state_dir=tmp_path / "state", transport=TestTransport(snap.stc))
    r = c.snap_download("librepcb", arch="amd64", dest=tmp_path / "out")
    assert (tmp_path / "out" / "librepcb_77.snap").read_bytes() == SNAP
    assert b"type: snap-revision" in (tmp_path / "out" / "librepcb_77.assert").read_bytes()
    assert r["base"] == "core22"
    # a file that doesn't match the store's digest is refused and not left behind
    with pytest.raises(TrustError):
        c.snap_download("librepcb", arch="arm64", dest=tmp_path / "bad")
    assert not any((tmp_path / "bad").iterdir())


def test_snap_repo_kinds(env):
    with pytest.raises(AlloyError):
        env.repo.create_repository("snaps", "hosted", "snap")


def test_alloyctl_snap_download_from_a_private_repository(snap, tmp_path):
    with snap.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET visibility='private' WHERE name='snapcraft'")
        token = auth.create_token(conn, "reader", ["read:librepcb"])

    def client(**kw):
        return Client("http://testserver", state_dir=tmp_path / "state", transport=TestTransport(snap.stc), **kw)

    client(token=token).snap_download("librepcb", arch="amd64", dest=tmp_path / "out")
    assert (tmp_path / "out" / "librepcb_77.snap").read_bytes() == SNAP
    with pytest.raises(HTTPError):
        client(token="alloy_wrong").snap_download("librepcb", arch="amd64", dest=tmp_path / "none")
