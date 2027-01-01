import base64
import gzip
import hashlib
import io
import json
import tarfile

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.server import auth
from alloy.server.app import create_app
from alloy.server.npm import split_path, ssri, tarball_name


def tgz(name="demo-pkg", version="1.0.0") -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        data = json.dumps({"name": name, "version": version}).encode()
        info = tarfile.TarInfo("package/package.json")
        info.size = len(data)
        t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def publish_doc(name="demo-pkg", version="1.0.0", data=None, tags=None, **manifest):
    data = data if data is not None else tgz(name, version)
    fname = tarball_name(name, version)
    return {
        "_id": name, "name": name, "description": "demo package",
        "dist-tags": tags if tags is not None else {"latest": version},
        "versions": {version: {"name": name, "version": version, "description": "demo package",
                               "dependencies": {"left-pad": "^1.3.0"}, **manifest,
                               "dist": {"integrity": ssri(data), "shasum": hashlib.sha1(data).hexdigest(),
                                        "tarball": f"http://testserver/npm/js/{name}/-/{fname}"}}},
        "readme": "# demo", "access": None,
        "_attachments": {fname: {"content_type": "application/octet-stream",
                                 "data": base64.b64encode(data).decode(), "length": len(data)}},
    }


def bearer(t):
    return {"Authorization": f"Bearer {t}"}


def enc(name):
    return name.replace("/", "%2f")


@pytest.fixture
def hosted(env):
    env.repo.create_repository("js", "hosted", "npm")
    with env.repo.db.connect() as conn:
        env.demo = auth.create_token(conn, "demo", ["publish:demo-*", "publish:@tg11/*", "delete:demo-*"])
        env.prom = auth.create_token(conn, "prom", ["publish:demo-*", "promote:demo-*"])
    return env


def test_split_path():
    assert split_path("left-pad") == ("left-pad", [])
    assert split_path("@types%2fnode") == ("@types/node", [])
    assert split_path("@types/node/-/node-1.0.0.tgz") == ("@types/node", ["-", "node-1.0.0.tgz"])
    assert split_path("left-pad/latest") == ("left-pad", ["latest"])
    assert tarball_name("@tg11/thing", "2.0.0") == "thing-2.0.0.tgz"


def test_publish_install_and_rules(hosted):
    tc = hosted.tc
    data = tgz()
    r = tc.put("/npm/js/demo-pkg", json=publish_doc(data=data), headers=bearer(hosted.demo))
    assert r.status_code == 200, r.text
    doc = tc.get("/npm/js/demo-pkg").json()
    assert doc["dist-tags"] == {"latest": "1.0.0"} and doc["readme"] == "# demo"
    v = doc["versions"]["1.0.0"]
    assert v["dist"]["integrity"] == ssri(data)
    assert v["dist"]["tarball"] == "http://testserver/npm/js/demo-pkg/-/demo-pkg-1.0.0.tgz"
    t = tc.get("/npm/js/demo-pkg/-/demo-pkg-1.0.0.tgz")
    assert t.status_code == 200 and t.content == data and t.headers["x-alloy-sha256"] == hashlib.sha256(data).hexdigest()
    assert tc.get("/npm/js/demo-pkg/latest").json()["version"] == "1.0.0"
    assert tc.get("/npm/js/demo-pkg/1.0.0").json()["dependencies"] == {"left-pad": "^1.3.0"}
    assert tc.get("/npm/js/demo-pkg/9.9.9").status_code == 404
    # immutable versions
    r = tc.put("/npm/js/demo-pkg", json=publish_doc(data=tgz(version="1.0.0") + b"x"), headers=bearer(hosted.demo))
    assert r.status_code in (400, 409)
    assert tc.put("/npm/js/demo-pkg", json=publish_doc(), headers=bearer(hosted.demo)).status_code == 409
    # rights
    assert tc.put("/npm/js/other-pkg", json=publish_doc("other-pkg"), headers=bearer(hosted.demo)).status_code == 403
    assert tc.put("/npm/js/demo-pkg", json=publish_doc(version="2.0.0")).status_code == 401
    # integrity checked
    bad = publish_doc(version="3.0.0")
    bad["versions"]["3.0.0"]["dist"]["integrity"] = "sha512-AAAA"
    assert tc.put("/npm/js/demo-pkg", json=bad, headers=bearer(hosted.demo)).status_code == 400
    # not gzip
    assert tc.put("/npm/js/demo-pkg", json=publish_doc(version="4.0.0", data=b"plain"),
                  headers=bearer(hosted.demo)).status_code == 400
    page = tc.get("/npm/js/")
    assert page.status_code == 200 and "demo-pkg" in page.text


def test_scoped_and_tags(hosted):
    tc = hosted.tc
    assert tc.put(f"/npm/js/{enc('@tg11/thing')}", json=publish_doc("@tg11/thing"), headers=bearer(hosted.demo)).status_code == 200
    doc = tc.get("/npm/js/@tg11%2fthing").json()
    assert doc["name"] == "@tg11/thing"
    assert doc["versions"]["1.0.0"]["dist"]["tarball"].endswith("/npm/js/@tg11/thing/-/thing-1.0.0.tgz")
    assert tc.get("/npm/js/@tg11/thing/-/thing-1.0.0.tgz").status_code == 200
    assert tc.get("/npm/js/@tg11/thing").status_code == 200
    # a beta publish doesn't move latest
    tc.put("/npm/js/demo-pkg", json=publish_doc(), headers=bearer(hosted.prom))
    r = tc.put("/npm/js/demo-pkg", json=publish_doc(version="2.0.0-beta.1", tags={"beta": "2.0.0-beta.1"}),
               headers=bearer(hosted.prom))
    assert r.status_code == 200
    assert tc.get("/npm/js/-/package/demo-pkg/dist-tags").json() == {"latest": "1.0.0", "beta": "2.0.0-beta.1"}
    # moving tags needs promote
    assert tc.put("/npm/js/-/package/demo-pkg/dist-tags/latest", json="2.0.0-beta.1",
                  headers=bearer(hosted.demo)).status_code == 403
    assert tc.put("/npm/js/-/package/demo-pkg/dist-tags/latest", json="2.0.0-beta.1",
                  headers=bearer(hosted.prom)).status_code == 200
    assert tc.delete("/npm/js/-/package/demo-pkg/dist-tags/beta", headers=bearer(hosted.prom)).status_code == 200
    assert tc.get("/npm/js/-/package/demo-pkg/dist-tags").json() == {"latest": "2.0.0-beta.1"}
    assert tc.delete("/npm/js/-/package/demo-pkg/dist-tags/latest", headers=bearer(hosted.prom)).status_code == 400


def test_deprecate_unpublish_remove(hosted):
    tc = hosted.tc
    tc.put("/npm/js/demo-pkg", json=publish_doc(), headers=bearer(hosted.demo))
    tc.put("/npm/js/demo-pkg", json=publish_doc(version="1.1.0"), headers=bearer(hosted.demo))
    doc = tc.get("/npm/js/demo-pkg").json()
    doc["versions"]["1.0.0"]["deprecated"] = "use 1.1"
    assert tc.put("/npm/js/demo-pkg/-rev/1-abc", json=doc, headers=bearer(hosted.demo)).status_code == 200
    assert tc.get("/npm/js/demo-pkg").json()["versions"]["1.0.0"]["deprecated"] == "use 1.1"
    del doc["versions"]["1.0.0"]
    r = tc.put("/npm/js/demo-pkg/-rev/2-abc", json=doc, headers=bearer(hosted.demo))
    assert r.status_code == 400 and "alloy npm remove" in r.json()["error"]
    r = tc.delete("/v1/npm/js/packages/demo-pkg/versions/1.1.0", headers=bearer(hosted.demo))
    assert r.status_code == 200
    doc = tc.get("/npm/js/demo-pkg").json()
    assert list(doc["versions"]) == ["1.0.0"] and doc["dist-tags"]["latest"] == "1.0.0"
    assert tc.get("/npm/js/demo-pkg/-/demo-pkg-1.1.0.tgz").status_code == 404


def test_login_whoami_search(hosted):
    tc = hosted.tc
    r = tc.put("/npm/js/-/user/org.couchdb.user:gage", json={"name": "gage", "password": hosted.demo})
    assert r.status_code == 201 and r.json()["token"] == hosted.demo
    assert tc.put("/npm/js/-/user/org.couchdb.user:gage", json={"name": "gage", "password": "nope"}).status_code == 401
    assert tc.get("/npm/js/-/whoami", headers=bearer(hosted.demo)).json() == {"username": "demo"}
    assert tc.get("/npm/js/-/whoami").status_code == 401
    assert tc.get("/npm/js/-/ping").status_code == 200
    tc.put("/npm/js/demo-pkg", json=publish_doc(), headers=bearer(hosted.demo))
    s = tc.get("/npm/js/-/v1/search?text=demo").json()
    assert s["objects"][0]["package"]["name"] == "demo-pkg"


def test_private_repo_needs_token(hosted):
    tc = hosted.tc
    tc.put("/npm/js/demo-pkg", json=publish_doc(), headers=bearer(hosted.demo))
    with hosted.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET visibility='private' WHERE name='js'")
    assert tc.get("/npm/js/demo-pkg").status_code == 404
    assert tc.get("/npm/js/demo-pkg", headers=bearer(hosted.admin)).status_code == 200


# --- proxy and group ----------------------------------------------------------------------------

LP = tgz("left-pad", "1.3.0")


class Registry:
    def __init__(self):
        self.hits = []
        self.down = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.raw_path.decode()
        self.hits.append((request.method, path, dict(request.headers)))
        if self.down:
            raise httpx.ConnectError("down")
        if path == "/left-pad":
            if request.headers.get("if-none-match") == '"e1"':
                return httpx.Response(304)
            doc = {"name": "left-pad", "dist-tags": {"latest": "1.3.0"}, "versions": {"1.3.0": {
                "name": "left-pad", "version": "1.3.0",
                "dist": {"integrity": ssri(LP), "tarball": "https://reg.example/left-pad/-/left-pad-1.3.0.tgz"}}}}
            if "install-v1" not in request.headers.get("accept", ""):
                doc["readme"] = "full document"
            return httpx.Response(200, json=doc, headers={"ETag": '"e1"'})
        if path == "/@types%2fnode":
            return httpx.Response(200, json={"name": "@types/node", "dist-tags": {"latest": "1.0.0"}, "versions": {
                "1.0.0": {"dist": {"tarball": "https://reg.example/@types/node/-/node-1.0.0.tgz"}}}})
        if path == "/demo-pkg":  # a public package with the same name as a private one
            return httpx.Response(200, json={"name": "demo-pkg", "dist-tags": {"latest": "99.0.0"}, "versions": {
                "99.0.0": {"dist": {"tarball": "https://reg.example/demo-pkg/-/demo-pkg-99.0.0.tgz"}}}})
        if path in ("/left-pad/-/left-pad-1.3.0.tgz", "/demo-pkg/-/demo-pkg-99.0.0.tgz"):
            return httpx.Response(200, stream=httpx.ByteStream(LP), headers={"Content-Length": str(len(LP))})
        if path == "/huge/-/huge-1.0.0.tgz":
            return httpx.Response(200, stream=httpx.ByteStream(b""), headers={"Content-Length": str(5 * 1024**3)})
        if path.startswith("/-/npm/v1/security/advisories/bulk"):
            return httpx.Response(200, json={"left-pad": []})
        if path.startswith("/-/v1/search"):
            return httpx.Response(200, json={"objects": [{"package": {"name": "left-pad"}}]})
        return httpx.Response(404, json={"error": "Not found"})


@pytest.fixture
def proxied(hosted):
    up = Registry()
    hosted.repo.create_repository("npmjs", "proxy", "npm", config={"upstream": "https://reg.example"})
    hosted.repo.create_repository("npm", "group", "npm", config={"members": ["js", "npmjs"]})
    hosted.tc = TestClient(create_app(hosted.cfg, hosted.repo, resign_interval=0,
                                      upstream_transport=httpx.MockTransport(up.handler)))
    hosted.up = up
    return hosted


def test_proxy_documents_and_tarballs(proxied):
    tc, up = proxied.tc, proxied.up
    r = tc.get("/npm/npmjs/left-pad", headers={"Accept": "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8"})
    assert r.status_code == 200 and r.headers["x-alloy-cache"] == "miss"
    assert r.headers["content-type"].startswith("application/vnd.npm.install-v1+json")
    tar = r.json()["versions"]["1.3.0"]["dist"]["tarball"]
    assert tar == "http://testserver/npm/npmjs/left-pad/-/left-pad-1.3.0.tgz"
    assert "readme" not in r.json()
    full = tc.get("/npm/npmjs/left-pad")  # full document is cached separately
    assert full.json()["readme"] == "full document" and full.headers["x-alloy-cache"] == "miss"
    assert tc.get("/npm/npmjs/left-pad").headers["x-alloy-cache"] == "hit"
    t = tc.get("/npm/npmjs/left-pad/-/left-pad-1.3.0.tgz")
    assert t.status_code == 200 and t.content == LP and t.headers["x-alloy-cache"] == "miss"
    assert tc.get("/npm/npmjs/left-pad/-/left-pad-1.3.0.tgz").headers["x-alloy-cache"] == "hit"
    with proxied.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2000-01-01T00:00:00Z'")
    assert tc.get("/npm/npmjs/left-pad").headers["x-alloy-cache"] == "revalidated"
    with proxied.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2000-01-01T00:00:00Z'")
    up.down = True
    assert tc.get("/npm/npmjs/left-pad").headers["x-alloy-cache"] == "stale"
    assert tc.get("/npm/npmjs/left-pad/-/left-pad-1.3.0.tgz").status_code == 200  # cached
    assert tc.get("/npm/npmjs/never-seen").status_code == 502
    up.down = False
    r = tc.get("/npm/npmjs/huge/-/huge-1.0.0.tgz", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "https://reg.example/huge/-/huge-1.0.0.tgz"
    assert tc.get("/npm/npmjs/nope").status_code == 404
    assert tc.get("/npm/npmjs/left-pad/-/..%2f..%2fetc.tgz").status_code == 404
    page = tc.get("/npm/npmjs/")
    assert page.status_code == 200 and "left-pad" in page.text
    assert tc.get("/browse/npmjs/?format=json").status_code == 200


def test_proxy_scoped(proxied):
    r = proxied.tc.get("/npm/npmjs/@types%2fnode")
    assert r.status_code == 200
    assert any(h[1] == "/@types%2fnode" for h in proxied.up.hits)
    assert r.json()["versions"]["1.0.0"]["dist"]["tarball"] == "http://testserver/npm/npmjs/@types/node/-/node-1.0.0.tgz"


def test_group_first_member_wins(proxied):
    tc = proxied.tc
    tc.put("/npm/js/demo-pkg", json=publish_doc(), headers=bearer(proxied.demo))
    doc = tc.get("/npm/npm/demo-pkg").json()
    assert list(doc["versions"]) == ["1.0.0"]  # the hosted one, not the public 99.0.0
    assert tc.get("/npm/npm/left-pad").json()["dist-tags"]["latest"] == "1.3.0"
    assert tc.get("/npm/npm/left-pad/-/left-pad-1.3.0.tgz").content == LP
    assert tc.get("/npm/npm/demo-pkg/-/demo-pkg-1.0.0.tgz").status_code == 200
    r = tc.post("/npm/npm/-/npm/v1/security/advisories/bulk", content=b'{"left-pad":["1.3.0"]}',
                headers={"Content-Type": "application/json"})
    assert r.status_code == 200 and r.json() == {"left-pad": []}
    assert tc.post("/npm/js/-/npm/v1/security/advisories/bulk", content=b"{}").json() == {}
    s = tc.get("/npm/npm/-/v1/search?text=pad").json()
    assert [o["package"]["name"] for o in s["objects"]] == ["left-pad"]
    assert tc.get("/npm/npm/").status_code == 200
    # publishing to a group is refused
    assert tc.put("/npm/npm/demo-pkg", json=publish_doc(version="5.0.0"), headers=bearer(proxied.demo)).status_code == 400


def make_private(env, *names):
    with env.repo.db.connect() as conn:
        for n in names:
            conn.execute("UPDATE repositories SET visibility='private' WHERE name=?", (n,))


def test_private_repo_login_and_publish_only_token(hosted):
    tc = hosted.tc
    make_private(hosted, "js")
    with hosted.repo.db.connect() as conn:
        reader = auth.create_token(conn, "reader", ["read:demo-*"])
        remover = auth.create_token(conn, "remover", ["delete:demo-*"])

    def login(repo, password):
        return tc.put(f"/npm/{repo}/-/user/org.couchdb.user:me", json={"name": "me", "password": password}).status_code

    # npm login has the token only in its body
    assert login("js", hosted.demo) == 201 and login("js", reader) == 201
    assert login("js", "alloy_wrong") == 401 == login("nope", "alloy_wrong")
    assert login("js", remover) == 404 == login("nope", hosted.demo)
    # publishing needs no right to read, as with twine; reading still does
    assert tc.put("/npm/js/demo-pkg", json=publish_doc(), headers=bearer(hosted.demo)).status_code == 200
    assert tc.get("/npm/js/demo-pkg", headers=bearer(hosted.demo)).status_code == 404
    assert tc.get("/npm/js/demo-pkg", headers=bearer(reader)).status_code == 200
    assert tc.put("/npm/js/other", json=publish_doc("other"), headers=bearer(hosted.demo)).status_code == 403
    assert tc.put("/npm/js/demo-pkg", json=publish_doc(version="2.0.0"), headers=bearer(reader)).status_code == 403
    for h in ({}, bearer(remover)):
        assert tc.put("/npm/js/demo-pkg", json=publish_doc(version="2.0.0"), headers=h).status_code == 404


def test_group_tarballs_are_at_the_group(proxied):
    """Yarn 1 sends the token only to addresses under the registry it is set for."""
    tc = proxied.tc
    tc.put("/npm/js/demo-pkg", json=publish_doc(), headers=bearer(proxied.demo))
    for name, version in (("demo-pkg", "1.0.0"), ("left-pad", "1.3.0")):
        for h in ({}, {"Accept": "application/vnd.npm.install-v1+json"}):
            url = tc.get(f"/npm/npm/{name}", headers=h).json()["versions"][version]["dist"]["tarball"]
            assert url == f"http://testserver/npm/npm/{name}/-/{name}-{version}.tgz"
            assert tc.get(url).status_code == 200
    assert "/npm/js/" in tc.get("/npm/js/demo-pkg").json()["versions"]["1.0.0"]["dist"]["tarball"]


def test_group_tarball_never_comes_from_a_later_member(proxied):
    """The hosted package lost a version: a public package of the same name must not fill the gap."""
    tc = proxied.tc
    tc.put("/npm/js/demo-pkg", json=publish_doc(), headers=bearer(proxied.demo))
    assert tc.get("/npm/npmjs/demo-pkg/-/demo-pkg-99.0.0.tgz").status_code == 200
    assert tc.get("/npm/npm/demo-pkg/-/demo-pkg-99.0.0.tgz").status_code == 404
