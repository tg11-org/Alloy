import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.server.app import create_app

YEAR = "public, max-age=31536000, immutable"
ZIP = b"PK\x03\x04" + b"module source " * 500
MOD = "example.com/!example-!org/tool"


class Upstream:
    def __init__(self):
        self.hits = []
        self.down = False
        self.status = None
        self.files = {
            f"/{MOD}/@v/list": b"v1.0.0\nv1.1.0\n",
            f"/{MOD}/@latest": b'{"Version":"v1.1.0"}',
            f"/{MOD}/@v/v1.1.0.info": b'{"Version":"v1.1.0"}',
            f"/{MOD}/@v/v1.1.0.mod": b"module example.com/Example-Org/tool\n",
            f"/{MOD}/@v/v1.1.0.zip": ZIP,
            f"/{MOD}/@v/v2.0.0+incompatible.info": b'{"Version":"v2.0.0+incompatible"}',
            f"/{MOD}/@v/main.info": b'{"Version":"v1.1.1-0.20260101000000-abcdefabcdef"}',
            "/latest": b"go.sum database tree\n5\n",
            f"/lookup/{MOD}@v1.1.0": b"5\nexample.com/Example-Org/tool v1.1.0 h1:x=\n",
            "/tile/8/0/x001/234.p/56": b"\x01\xff" * 32,
        }

    def handler(self, request):
        path = request.url.raw_path.decode()
        self.hits.append((request.url.host, path))
        if self.down:
            raise httpx.ConnectError("down")
        if self.status:
            return httpx.Response(self.status)
        body = self.files.get(path)
        if body is None:
            return httpx.Response(404, text="not found: module nope: no such repository\nmore detail")
        return httpx.Response(200, stream=httpx.ByteStream(body), headers={"Content-Length": str(len(body))})


@pytest.fixture
def go(env):
    env.up = Upstream()
    env.repo.create_repository("golang", "proxy", "go", config={"upstream": "https://proxy.example"})
    env.app = create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(env.up.handler))
    env.tc = TestClient(env.app, follow_redirects=False)
    env.get = lambda p, **kw: env.tc.get("/go/golang/" + p, **kw)
    return env


def expire(env):
    with env.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2020-01-01T00:00:00Z'")


def test_versions_are_kept(go):
    for name, body, ctype in (("info", b'{"Version":"v1.1.0"}', "application/json"),
                              ("mod", b"module example.com/Example-Org/tool\n", "text/plain; charset=utf-8"),
                              ("zip", ZIP, "application/zip")):
        for note in ("miss", "hit"):
            r = go.get(f"{MOD}/@v/v1.1.0.{name}")
            assert (r.status_code, r.content, r.headers["content-type"]) == (200, body, ctype)
            assert r.headers["x-alloy-cache"] == note and r.headers["cache-control"] == YEAR
    assert len(go.up.hits) == 3
    expire(go)
    go.up.down = True
    assert go.get(f"{MOD}/@v/v1.1.0.zip").content == ZIP
    assert go.get(f"{MOD}/@v/v1.1.0.mod").headers["x-alloy-cache"] == "hit"
    assert go.get(f"{MOD}/@v/v1.0.0.zip").status_code == 502


@pytest.mark.parametrize("path", [f"{MOD}/@v/list", f"{MOD}/@latest", f"{MOD}/@v/main.info", "sumdb/sum.golang.org/latest"])
def test_what_changes_is_refreshed(go, path):
    first = go.get(path)
    assert first.status_code == 200 and first.headers["cache-control"] == "public, no-cache"
    assert go.get(path).headers["x-alloy-cache"] == "hit"
    expire(go)
    go.up.files = {k: b"new" for k in go.up.files}
    assert go.get(path).content == b"new"
    expire(go)
    go.up.down = True
    r = go.get(path)
    assert (r.content, r.headers["x-alloy-cache"]) == (b"new", "stale")


def test_incompatible_versions(go):
    assert go.get(f"{MOD}/@v/v2.0.0+incompatible.info").headers["cache-control"] == YEAR


def test_not_found_says_why_in_plain_text(go):
    """go tries the next GOPROXY entry on a 404 or 410 only, and shows the text only if it is text/plain."""
    r = go.get("example.com/nope/@v/list")
    assert r.status_code == 404 and r.headers["content-type"].startswith("text/plain")
    assert r.text == "not found: module nope: no such repository\n"
    go.up.status = 429
    assert go.get("example.com/nope/@v/list").status_code == 503
    go.up.status = 403
    assert go.get("example.com/nope/@v/v1.0.0.zip").status_code == 502


@pytest.mark.parametrize("path", [
    "nodot/pkg/@v/list", "example.com/Upper/@v/list", "example.com/../x/@v/list", "example.com/.git/@v/list",
    f"{MOD}/@v/main.zip", f"{MOD}/@v/main.mod", f"{MOD}/@v/v1.1.0.exe", f"{MOD}/@v/", f"{MOD}/@v/V1.info", MOD,
    "sumdb/evil.example/supported", "sumdb/sum.golang.org/other", f"sumdb/sum.golang.org/lookup/{MOD}@main",
    "sumdb/sum.golang.org/tile/8/0/../../latest"])
def test_nothing_else_is_fetched(go, path):
    r = go.tc.get(httpx.URL("http://testserver", raw_path=("/go/golang/" + path).encode()))
    assert r.status_code == 404
    assert go.up.hits == []


def test_checksum_database(go):
    assert go.get("sumdb/sum.golang.org/supported").status_code == 200
    assert go.up.hits == []
    for path in (f"lookup/{MOD}@v1.1.0", "tile/8/0/x001/234.p/56"):
        for note in ("miss", "hit"):
            r = go.get("sumdb/sum.golang.org/" + path)
            assert r.content == go.up.files["/" + path] and r.headers["x-alloy-cache"] == note
            assert r.headers["cache-control"] == YEAR
    assert go.up.hits == [("sum.golang.org", f"/lookup/{MOD}@v1.1.0"), ("sum.golang.org", "/tile/8/0/x001/234.p/56")]


def test_big_modules_redirect(go):
    go.cfg.go_max_file_bytes = 100
    r = go.get(f"{MOD}/@v/v1.1.0.zip")
    assert r.status_code == 302 and r.headers["location"] == f"https://proxy.example/{MOD}/@v/v1.1.0.zip"


def test_pages(go):
    go.get(f"{MOD}/@v/v1.1.0.zip")
    page = go.tc.get("/go/golang/").text
    assert "http://testserver/go/golang" in page
    assert "example.com/Example-Org/tool" in page and "v1.1.0" in page
    assert "/go/golang/" in go.tc.get("/").text
    files = go.tc.get("/browse/golang/example.com/!example-!org/tool/@v/?format=json").json()["entries"]
    assert [f["name"] for f in files] == ["v1.1.0.zip"]
    assert go.tc.get(files[0]["url"]).content == ZIP


def test_private(go):
    with go.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET visibility='private' WHERE name='golang'")
    r = go.get(f"{MOD}/@v/list")
    assert r.status_code == 401 and r.headers["www-authenticate"].startswith("Basic")
    assert go.tc.get("/go/nope/x.example/@v/list").status_code == 401
    r = go.get(f"{MOD}/@v/v1.1.0.zip", auth=("token", go.admin))
    assert r.content == ZIP and r.headers["cache-control"] == "private, max-age=31536000, immutable"
