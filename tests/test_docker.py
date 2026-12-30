import base64
import hashlib
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.server import auth
from alloy.server.app import create_app
from alloy.server.docker import DockerProxy, next_page, parse_challenge

INDEX, MANIFEST = "application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json"
YEAR = "public, max-age=31536000, immutable"


def sha(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


LAYER, OTHER, BIG = b"layer-bytes" * 500, b"other image's layer" * 90, b"B" * 60_000
CHILD = json.dumps({"schemaVersion": 2, "layers": [{"digest": sha(LAYER)}, {"digest": sha(BIG)}]}).encode()
TOP = json.dumps({"schemaVersion": 2, "manifests": [{"digest": sha(CHILD)}]}).encode()


class Registry:
    """A registry like Docker Hub: anonymous tokens per image, layers behind a redirect to another host."""

    def __init__(self):
        self.images = {"library/tiny": {"latest": TOP}, "org/app": {"v1": TOP}, "org/secret": {"v1": TOP}}
        self.blobs = {"library/tiny": [LAYER, BIG], "org/app": [LAYER], "org/secret": [OTHER]}
        self.hits = []
        self.down = self.limited = self.wrong = False
        self.digest_header = True
        self.login = None

    def count(self, method, part):
        return sum(1 for m, host, path, _ in self.hits if m == method and part in host + path)

    def handler(self, request: httpx.Request) -> httpx.Response:
        host, path, h = request.url.host, request.url.path, request.headers
        self.hits.append((request.method, host, path, dict(h)))
        if self.down:
            raise httpx.ConnectError("down")
        if host == "auth.example":
            if h.get("authorization") and h["authorization"] != self.login:
                return httpx.Response(401)
            image = request.url.params["scope"].split(":")[1]
            if image == "org/secret" and not h.get("authorization"):
                return httpx.Response(403)
            return httpx.Response(200, json={"token": "t-" + image, "expires_in": 300})
        if host == "cdn.example":
            assert "authorization" not in h  # the registry's token stays with the registry
            body = next(b for bs in self.blobs.values() for b in bs if path == "/" + sha(b))
            if self.wrong:
                body = b"x" * len(body)
            if h.get("range"):
                start = int(h["range"][6:].partition("-")[0])
                return httpx.Response(206, stream=httpx.ByteStream(body[start:]), headers={
                    "Content-Length": str(len(body) - start),
                    "Content-Range": f"bytes {start}-{len(body) - 1}/{len(body)}"})
            return httpx.Response(200, stream=httpx.ByteStream(body), headers={"Content-Length": str(len(body))})
        image, _, ref = path.removeprefix("/v2/").rpartition("/")
        image, _, kind = image.rpartition("/")
        if h.get("authorization") != f"Bearer t-{image}":
            return httpx.Response(401, headers={
                "WWW-Authenticate": 'Bearer realm="https://auth.example/token",service="reg.example"'})
        if image not in self.images:
            return httpx.Response(404)
        if kind == "tags":
            more = {"Link": f'</v2/{image}/tags/list?last=b&n=2&evil=1>; rel="next"'}
            return httpx.Response(200, stream=httpx.ByteStream(b'{"tags": ["a", "b"]}'), headers=more)
        if kind == "blobs":
            if ref not in map(sha, self.blobs[image]):
                return httpx.Response(404)
            return httpx.Response(307, headers={"Location": f"https://cdn.example/{ref}"})
        if self.limited:
            return httpx.Response(429)
        body = self.images[image].get(ref) or next((b for b in (TOP, CHILD) if sha(b) == ref), None)
        if body is None:
            return httpx.Response(404)
        assert INDEX in h["accept"] and MANIFEST in h["accept"]
        out = {"Content-Type": INDEX if body != CHILD else MANIFEST, "Content-Length": str(len(body))}
        if self.digest_header:
            out["Docker-Content-Digest"] = sha(body)
        return httpx.Response(200, headers=out, stream=httpx.ByteStream(b"" if request.method == "HEAD" else body))


@pytest.fixture
def reg(env):
    env.up = Registry()
    env.repo.create_repository("hub", "proxy", "docker", config={"upstream": "https://reg.example"})
    env.app = create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(env.up.handler))
    env.tc = TestClient(env.app, follow_redirects=False)
    return env


def expire(env):
    with env.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2020-01-01T00:00:00Z' WHERE path LIKE '%/\\_tags/%' ESCAPE '\\'")


def basic(token, user="x"):
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()}


def cached(env, like="blobs/%"):
    return [r["path"] for r in env.repo.db.connect().execute("SELECT path FROM proxy_cache WHERE path LIKE ?", (like,))]


def test_pull_and_cache(reg):
    tc, up = reg.tc, reg.up
    r = tc.head("/v2/hub/org/app/manifests/v1")
    assert r.status_code == 200 and r.headers["docker-content-digest"] == sha(TOP)
    assert r.headers["content-length"] == str(len(TOP)) and r.headers["content-type"] == INDEX
    assert up.count("GET", "/manifests/") == 0  # asking for a new version is no pull
    r = tc.get("/v2/hub/org/app/manifests/v1")
    assert r.content == TOP and r.headers["cache-control"] == "public, no-cache"
    r = tc.get(f"/v2/hub/org/app/manifests/{sha(CHILD)}")
    assert r.content == CHILD and r.headers["content-type"] == MANIFEST and r.headers["cache-control"] == YEAR
    url = f"/v2/hub/org/app/blobs/{sha(LAYER)}"
    r = tc.get(url)
    assert r.content == LAYER and r.headers["x-alloy-cache"] == "miss" and r.headers["content-length"] == str(len(LAYER))
    before = len(up.hits)
    r = tc.get(url)
    assert r.content == LAYER and r.headers["x-alloy-cache"] == "hit" and r.headers["cache-control"] == YEAR
    assert tc.get(url, headers={"Range": "bytes=10-"}).content == LAYER[10:]
    assert tc.head(url).headers["content-length"] == str(len(LAYER))
    assert tc.get("/v2/hub/org/app/manifests/v1").headers["x-alloy-cache"] == "hit"
    assert len(up.hits) == before
    page = tc.get("/docker/hub/").text
    assert "org/app" in page and "testserver/hub/" in page and "reg.example" in page
    assert "/docker/hub/" in tc.get("/").text
    for path in ("images/org/app/_tags/", "images/org/app/_layers/", "images/org/app/_manifests/", "blobs/sha256/"):
        for f in tc.get(f"/browse/hub/{path}").text.split('href="')[1:]:
            href = f.partition('"')[0]
            if href.startswith("/v2/"):
                assert tc.get(href).status_code == 200, href


def test_tag_moves_and_upstream_goes_down(reg):
    tc, up, url = reg.tc, reg.up, "/v2/hub/org/app/manifests/v1"
    tc.get(url)
    expire(reg)
    assert tc.get(url).headers["x-alloy-cache"] == "revalidated" and up.count("GET", "/manifests/") == 1
    up.images["org/app"]["v1"] = CHILD
    assert tc.get(url).content == TOP
    expire(reg)
    assert tc.get(url).content == CHILD
    expire(reg)
    up.down = True
    r = tc.get(url)
    assert r.content == CHILD and r.headers["x-alloy-cache"] == "stale"
    r = tc.get("/v2/hub/org/app/manifests/v2")
    assert r.status_code == 502 and r.json()["errors"][0]["code"] == "UNAVAILABLE"
    up.down = False
    del up.images["org/app"]["v1"]
    r = tc.get(url)
    assert r.status_code == 404 and r.json()["errors"][0]["code"] == "MANIFEST_UNKNOWN"
    assert not cached(reg, "%/_tags/v1")


def test_registry_that_sends_no_digest(reg):
    reg.up.digest_header = False
    r = reg.tc.head("/v2/hub/org/app/manifests/v1")
    assert r.headers["docker-content-digest"] == sha(TOP) and r.headers["content-length"] == str(len(TOP))


def test_rate_limited(reg):
    reg.up.limited = True
    r = reg.tc.get("/v2/hub/org/app/manifests/v1")
    assert r.status_code == 429 and r.json()["errors"][0]["code"] == "TOOMANYREQUESTS"


def test_official_images_are_under_library(env):
    env.repo.create_repository("a", "proxy", "docker", config={"upstream": "https://docker.io"})
    env.repo.create_repository("b", "proxy", "docker", config={"upstream": "https://ghcr.io"})
    p = DockerProxy(env.repo)
    rows = {r["name"]: r for r in env.repo.db.connect().execute("SELECT * FROM repositories")}
    assert p.settings(rows["a"])["upstream"] == "https://registry-1.docker.io"
    assert p.image(rows["a"], "nginx") == "library/nginx" and p.image(rows["a"], "me/x") == "me/x"
    assert p.image(rows["b"], "nginx") == "nginx"


def test_big_layers_redirect(reg):
    reg.cfg.docker_max_file_bytes = 50_000
    r = reg.tc.get(f"/v2/hub/library/tiny/blobs/{sha(BIG)}")
    assert r.status_code == 307 and r.headers["location"] == f"https://cdn.example/{sha(BIG)}"
    assert r.headers["cache-control"] == "private, no-store" and not cached(reg)


def test_wrong_layer_is_not_kept(reg):
    reg.up.wrong = True
    reg.tc.get(f"/v2/hub/org/app/blobs/{sha(LAYER)}")
    assert not cached(reg)
    reg.up.wrong = False
    assert reg.tc.get(f"/v2/hub/org/app/blobs/{sha(LAYER)}").content == LAYER and len(cached(reg)) == 1


def test_resumed_download(reg):
    url = f"/v2/hub/org/app/blobs/{sha(LAYER)}"
    r = reg.tc.get(url, headers={"Range": "bytes=100-"})
    assert r.status_code == 206 and r.content == LAYER[100:] and not cached(reg)
    assert r.headers["content-range"] == f"bytes 100-{len(LAYER) - 1}/{len(LAYER)}"
    assert reg.tc.get(url, headers={"Range": "bytes=0-"}).content == LAYER and len(cached(reg)) == 1


def test_a_layer_only_through_its_own_images(reg):
    """Cached layers are shared between images, but asking for one still means being able to pull an image with it."""
    tc, up = reg.tc, reg.up
    tc.get(f"/v2/hub/org/app/blobs/{sha(LAYER)}")
    up.blobs["org/other"] = up.images["org/other"] = {}
    r = tc.get(f"/v2/hub/org/other/blobs/{sha(LAYER)}")
    assert r.status_code == 404 and r.json()["errors"][0]["code"] == "BLOB_UNKNOWN"
    n = up.count("GET", "cdn.example")
    assert tc.get(f"/v2/hub/library/tiny/blobs/{sha(LAYER)}").content == LAYER
    assert up.count("GET", "cdn.example") == n and len(cached(reg)) == 1


def test_allow(reg):
    reg.repo.create_repository("some", "proxy", "docker", config={"upstream": "https://reg.example", "allow": ["org/*"]})
    assert reg.tc.get("/v2/some/org/app/manifests/v1").status_code == 200
    n = len(reg.up.hits)
    for path in ("manifests/latest", f"blobs/{sha(LAYER)}", "tags/list"):
        assert reg.tc.get(f"/v2/some/library/tiny/{path}").status_code == 404
    assert len(reg.up.hits) == n


def test_own_cache_limit(reg):
    reg.cfg.docker_max_cache_bytes = 62_000
    reg.tc.get(f"/v2/hub/org/app/blobs/{sha(LAYER)}")
    with reg.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET last_access='2020-01-01T00:00:00Z'")
    reg.tc.get(f"/v2/hub/library/tiny/blobs/{sha(BIG)}")
    assert cached(reg) == ["blobs/sha256/" + sha(BIG)[7:]]
    files = [p.name for p in (reg.cfg.cache_dir / "docker/hub/blobs").rglob("*") if p.is_file()]
    assert files == [sha(BIG)[7:]]


def test_upstream_login(reg, tmp_path):
    (tmp_path / "pw").write_text("s3cret\n")
    reg.up.login = basic("s3cret", "gage")["Authorization"]
    config = {"upstream": "https://reg.example", "username": "gage", "token_file": str(tmp_path / "pw"),
              "token_service": "auth.example"}
    reg.repo.create_repository("mine", "proxy", "docker", config=config)
    assert reg.tc.get("/v2/hub/org/secret/manifests/v1").status_code == 404
    assert reg.tc.get("/v2/mine/org/secret/manifests/v1").status_code == 200
    assert reg.tc.get(f"/v2/mine/org/secret/blobs/{sha(OTHER)}").content == OTHER
    for method, host, _, h in reg.up.hits:  # the password goes to the token service alone
        assert host == "auth.example" or "Basic" not in h.get("authorization", "")
    reg.up.login = "changed"
    reg.repo.create_repository("old", "proxy", "docker", config=config)
    assert reg.tc.get("/v2/old/org/secret/manifests/v1").status_code == 502


def test_signing_in(reg):
    tc = reg.tc
    with reg.repo.db.connect() as conn:
        app = auth.create_token(conn, "app", ["read:org/*"])
        conn.execute("UPDATE repositories SET visibility='private' WHERE name='hub'")
    r = tc.get("/v2/")
    assert r.status_code == 401
    scheme, params = parse_challenge(r.headers["www-authenticate"])
    assert scheme == "bearer" and params == {"realm": "http://testserver/v2/token", "service": "testserver"}
    guest = {"Authorization": "Bearer " + tc.get("/v2/token").json()["token"]}
    assert tc.get("/v2/", headers=guest).status_code == 200
    assert tc.get("/v2/token", headers=basic("alloy_wrong")).status_code == 401
    assert tc.get("/v2/", headers={"Authorization": "Bearer alloy_wrong"}).status_code == 401
    r = tc.get("/v2/token", headers=basic(app))
    mine = {"Authorization": "Bearer " + r.json()["token"]}
    assert r.headers["cache-control"] == "no-store" and tc.get("/v2/", headers=mine).status_code == 200
    url = "/v2/hub/org/app/manifests/v1"
    for h in ({}, guest):
        hidden, missing = tc.get(url, headers=h), tc.get(url.replace("hub", "nope"), headers=h)
        assert hidden.status_code == missing.status_code == 401
        assert hidden.text.replace("hub", "nope") == missing.text
    r = tc.get(url, headers=mine)
    assert r.status_code == 200 and r.headers["cache-control"].startswith("private")
    layer = tc.get(f"/v2/hub/org/app/blobs/{sha(LAYER)}", headers=mine)
    assert layer.content == LAYER
    n = len(reg.up.hits)
    for path in ("manifests/latest", f"blobs/{sha(LAYER)}", "tags/list"):  # a token for other images
        assert tc.get(f"/v2/hub/library/tiny/{path}", headers=mine).status_code == 404
    assert len(reg.up.hits) == n
    assert tc.get("/docker/hub/").status_code == 404


def test_tag_list(reg):
    r = reg.tc.get("/v2/hub/org/app/tags/list?n=2")
    assert r.json() == {"name": "hub/org/app", "tags": ["a", "b"]}
    assert r.headers["link"] == '</v2/hub/org/app/tags/list?last=b&n=2>; rel="next"'
    assert next_page("") is None and next_page('<https://x/?n=5>; rel="prev"') is None


@pytest.mark.parametrize("path", [
    "hub/org/app/manifests/..", "hub/org/app/manifests/-x", "hub/Org/app/manifests/v1", "hub/org/%2e%2e/app/manifests/v1",
    "hub/org/_tags/manifests/v1", "hub/org/app/blobs/sha256:abc", "hub/org/app/blobs/md5:" + "a" * 32, "_catalog",
    "hub/org/app/manifests/sha256:" + "A" * 64, "hub/org%0aapp/manifests/v1", "hub/org/app%3Fx/manifests/v1"])
def test_bad_paths_never_leave(reg, path):
    r = reg.tc.get("/v2/" + path)
    assert r.status_code == 404 and reg.up.hits == []


def test_pushing_is_refused(reg):
    assert reg.tc.post("/v2/hub/org/app/blobs/uploads/").status_code == 405
    assert reg.tc.put("/v2/hub/org/app/manifests/v1", content=TOP).status_code == 405


def test_cli(env, tmp_path, capsys):
    from alloy.server.cli import main

    conf = tmp_path / "alloy.toml"
    conf.write_text(f'[server]\npublic_url = "https://alloy.example"\n[storage]\ndata_dir = "{env.cfg.data_dir}"\n'
                    "[docker]\nmax_cache_bytes = 5\n")
    run = lambda *a: main(["--config", str(conf), "repo", "create", *a])
    run("dh", "--type", "proxy", "--format", "docker", "--allow", "library/*", "--username", "g", "--token-file", "/x")
    assert "docker pull alloy.example/dh/<image>:<tag>" in capsys.readouterr().out
    row = env.repo.db.connect().execute("SELECT config FROM repositories WHERE name='dh'").fetchone()
    assert json.loads(row["config"]) == {"upstream": "https://registry-1.docker.io", "allow": ["library/*"],
                                         "username": "g", "token_file": "/x"}
    with pytest.raises(SystemExit):
        run("dh2", "--type", "proxy", "--format", "docker", "--username", "g")
    from alloy.config import load

    assert load(conf).docker_max_cache_bytes == 5
