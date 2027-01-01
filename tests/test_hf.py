import json

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.server.app import create_app
from alloy.server.apt import AptProxy
from alloy.server.hf import classify

SHA = "0123456789abcdef0123456789abcdef01234567"
CONFIG = b'{"model_type": "tiny"}'
SMALL = b"S" * 1000
BIG = 5 * 1024**3


class Hub:
    def __init__(self):
        self.hits = []
        self.down = False
        self.config_etag = '"cfg1"'
        self.commit = SHA

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path
        self.hits.append((request.method, request.url.host, path, request.url.query.decode(), dict(request.headers)))
        if self.down:
            raise httpx.ConnectError("down")
        if request.url.host == "cdn.example":
            body = SMALL
            return httpx.Response(200, stream=httpx.ByteStream(b"" if request.method == "HEAD" else body),
                                  headers={"Content-Length": str(len(body))})
        if path == "/api/models/org/tiny":
            return httpx.Response(200, json={"id": "org/tiny", "sha": SHA}, headers={
                "Link": '<https://hub.example/api/models/org/tiny?cursor=2>; rel="next"'})
        if path == "/api/models/org/gated":
            if request.headers.get("authorization") != "Bearer hf_x":
                return httpx.Response(401, headers={"X-Error-Code": "GatedRepo"})
            return httpx.Response(200, json={"id": "org/gated", "sha": SHA})
        if path == "/api/models/org/tiny/xet-read-token/main":
            return httpx.Response(200, json={"accessToken": "t", "casUrl": "https://cas.example"})
        if path in ("/org/tiny/resolve/main/config.json", f"/org/tiny/resolve/{SHA}/config.json"):
            h = {"X-Repo-Commit": self.commit, "ETag": self.config_etag, "Content-Length": str(len(CONFIG)),
                 "Content-Type": "application/json"}
            return httpx.Response(200, stream=httpx.ByteStream(b"" if request.method == "HEAD" else CONFIG), headers=h)
        if path == "/org/tiny/resolve/main/tokenizer.json":
            return httpx.Response(307, headers={"Location": f"/api/resolve-cache/models/org/tiny/{SHA}/tokenizer.json"})
        if path == f"/api/resolve-cache/models/org/tiny/{SHA}/tokenizer.json":
            h = {"X-Repo-Commit": SHA, "ETag": '"tok"', "Content-Length": "2"}
            return httpx.Response(200, stream=httpx.ByteStream(b"" if request.method == "HEAD" else b"{}"), headers=h)
        if path == "/org/tiny/resolve/main/small.bin":
            return httpx.Response(302, headers={
                "Location": "https://cdn.example/small?sig=1", "X-Repo-Commit": SHA,
                "X-Linked-Etag": '"small-sha256"', "X-Linked-Size": str(len(SMALL)), "X-Xet-Hash": "abc",
                "Link": '<https://hub.example/api/models/org/tiny/xet-read-token/main>; rel="xet-auth"'})
        if path == "/org/tiny/resolve/main/model.safetensors":
            return httpx.Response(302, headers={
                "Location": "https://cdn.example/big?sig=2", "X-Repo-Commit": SHA,
                "X-Linked-Etag": '"big-sha256"', "X-Linked-Size": str(BIG), "X-Xet-Hash": "def",
                "Link": '<https://hub.example/api/models/org/tiny/xet-read-token/main>; rel="xet-auth"'})
        return httpx.Response(404, headers={"X-Error-Code": "EntryNotFound"})


@pytest.fixture
def hub(env):
    up = Hub()
    env.repo.create_repository("huggingface", "proxy", "hf", config={"upstream": "https://hub.example"})
    app = create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(up.handler))
    env.htc = TestClient(app)
    env.up = up
    return env


def hub_hits(env, host="hub.example"):
    return [h for h in env.up.hits if h[1] == host]


def test_classify():
    assert classify("api/models/org/tiny") == ("api", False)
    assert classify(f"api/models/org/tiny/revision/{SHA}") == ("api", True)
    assert classify("api/datasets/org/data/tree/main/sub/dir") == ("api", False)
    assert classify("gpt2/resolve/main/config.json") == ("file", False)
    assert classify(f"org/tiny/resolve/{SHA}/a/b.json") == ("file", True)
    assert classify("datasets/org/data/resolve/main/x.parquet") == ("file", False)
    assert classify("api/models/org/tiny/xet-read-token/main") == ("nocache", False)
    for bad in ("api/spaces/org/x", "api/whoami-v2", "org/tiny/blob/main/x", "../etc/passwd",
                "org/tiny/resolve/main/../../x", "api/models/org/tiny/discussions"):
        assert classify(bad) is None, bad


def test_api_cached_and_links_rewritten(hub):
    r = hub.htc.get("/hf/huggingface/api/models/org/tiny")
    assert r.status_code == 200 and r.json()["sha"] == SHA and r.headers["x-alloy-cache"] == "miss"
    assert r.headers["link"] == '<http://testserver/hf/huggingface/api/models/org/tiny?cursor=2>; rel="next"'
    r = hub.htc.get("/hf/huggingface/api/models/org/tiny")
    assert r.headers["x-alloy-cache"] == "hit" and r.json()["sha"] == SHA
    assert len(hub_hits(hub)) == 1
    # Query strings are part of the key, and the Hub being down serves the last good copy.
    hub.htc.get("/hf/huggingface/api/models/org/tiny?expand=sha")
    assert hub_hits(hub)[-1][3] == "expand=sha"
    with hub.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2000-01-01T00:00:00Z'")
    hub.up.down = True
    r = hub.htc.get("/hf/huggingface/api/models/org/tiny")
    assert r.status_code == 200 and r.headers["x-alloy-cache"] == "stale"


def test_small_file_cached_with_hub_headers(hub):
    path = "/hf/huggingface/org/tiny/resolve/main/config.json"
    r = hub.htc.head(path)
    assert r.status_code == 200 and r.headers["x-repo-commit"] == SHA and r.headers["etag"] == '"cfg1"'
    assert r.headers["content-length"] == str(len(CONFIG))
    r = hub.htc.get(path)
    assert r.content == CONFIG and r.headers["x-alloy-cache"] == "miss"
    r = hub.htc.get(path)
    assert r.content == CONFIG and r.headers["x-alloy-cache"] == "hit" and r.headers["x-repo-commit"] == SHA
    r = hub.htc.head(path)
    assert r.headers["x-alloy-cache"] == "hit" and r.headers["content-length"] == str(len(CONFIG))
    # After the TTL the Hub is asked again; an unchanged ETag keeps the cached copy.
    with hub.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2000-01-01T00:00:00Z'")
    n = len(hub_hits(hub))
    r = hub.htc.get(path)
    assert r.headers["x-alloy-cache"] == "revalidated" and r.content == CONFIG
    assert [h[0] for h in hub_hits(hub)[n:]] == ["HEAD"]


def test_commit_pinned_file_never_revalidated(hub):
    path = f"/hf/huggingface/org/tiny/resolve/{SHA}/config.json"
    hub.htc.get(path)
    with hub.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2000-01-01T00:00:00Z'")
    hub.up.down = True
    assert hub.htc.get(path).headers["x-alloy-cache"] == "hit"


def test_relative_hub_redirect_followed_on_server(hub):
    r = hub.htc.get("/hf/huggingface/org/tiny/resolve/main/tokenizer.json", follow_redirects=False)
    assert r.status_code == 200 and r.content == b"{}"


def test_weights_redirect_to_cdn_and_are_not_stored(hub):
    path = "/hf/huggingface/org/tiny/resolve/main/model.safetensors"
    for method in ("HEAD", "GET"):
        r = hub.htc.request(method, path, follow_redirects=False)
        assert r.status_code == 302 and r.headers["location"] == "https://cdn.example/big?sig=2"
        assert r.headers["x-linked-size"] == str(BIG) and r.headers["x-linked-etag"] == '"big-sha256"'
        assert r.headers["x-repo-commit"] == SHA and r.headers["x-xet-hash"] == "def"
        assert "testserver/hf/huggingface/api/models/org/tiny/xet-read-token/main" in r.headers["link"]
    assert not hub_hits(hub, "cdn.example")
    assert hub.repo.db.connect().execute("SELECT count(*) FROM proxy_cache").fetchone()[0] == 0


def test_small_lfs_file_fetched_from_cdn_and_cached(hub):
    path = "/hf/huggingface/org/tiny/resolve/main/small.bin"
    r = hub.htc.head(path, follow_redirects=False)
    # Alloy serves the bytes itself, so the Xet headers that would send the client elsewhere are dropped.
    assert r.status_code == 200 and r.headers["content-length"] == str(len(SMALL))
    assert r.headers["x-linked-etag"] == '"small-sha256"' and "x-xet-hash" not in r.headers
    assert "xet-auth" not in r.headers.get("link", "")
    r = hub.htc.get(path)
    assert r.content == SMALL and r.headers["x-alloy-cache"] == "miss"
    cdn = hub_hits(hub, "cdn.example")
    assert len(cdn) == 1 and "authorization" not in cdn[0][4]
    assert hub.htc.get(path).headers["x-alloy-cache"] == "hit"


def test_tokens_pass_through_uncached(hub):
    r = hub.htc.get("/hf/huggingface/api/models/org/gated")
    assert r.status_code == 401 and r.headers["x-error-code"] == "GatedRepo"
    auth = {"Authorization": "Bearer hf_x"}
    r = hub.htc.get("/hf/huggingface/api/models/org/gated", headers=auth)
    assert r.status_code == 200 and r.headers["x-alloy-cache"] == "pass"
    r = hub.htc.get("/hf/huggingface/org/tiny/resolve/main/config.json", headers=auth)
    assert r.content == CONFIG and r.headers["x-alloy-cache"] == "pass"
    assert hub.repo.db.connect().execute("SELECT count(*) FROM proxy_cache").fetchone()[0] == 0
    assert hub.htc.get("/hf/huggingface/api/models/org/gated").status_code == 401


def test_xet_token_never_cached(hub):
    for _ in range(2):
        r = hub.htc.get("/hf/huggingface/api/models/org/tiny/xet-read-token/main")
        assert r.status_code == 200 and r.json()["accessToken"] == "t" and r.headers["x-alloy-cache"] == "pass"
    assert len(hub_hits(hub)) == 2


def test_refuses_other_paths_and_missing_files(hub):
    assert hub.htc.get("/hf/huggingface/api/whoami-v2").status_code == 404
    assert hub.htc.get("/hf/huggingface/api/spaces/org/x").status_code == 404
    assert not hub.up.hits
    r = hub.htc.get("/hf/huggingface/org/tiny/resolve/main/nope.txt")
    assert r.status_code == 404 and r.headers["x-error-code"] == "EntryNotFound"
    assert hub.htc.get("/hf/nosuch/api/models/org/tiny").status_code == 404


def test_page_and_prune(hub):
    r = hub.htc.get("/hf/huggingface/")
    assert r.status_code == 200 and "HF_ENDPOINT" in r.text and "http://testserver/hf/huggingface" in r.text
    assert "/hf/huggingface/" in hub.htc.get("/").text
    hub.htc.get("/hf/huggingface/org/tiny/resolve/main/config.json")
    hub.htc.get("/hf/huggingface/api/models/org/tiny")
    assert "config.json" in hub.htc.get("/browse/huggingface/org/tiny/resolve/main/").text
    files = [p for p in (hub.cfg.cache_dir / "hf").rglob("*") if p.is_file() and ".tmp" not in p.parts]
    assert len(files) == 2
    n, freed = AptProxy(hub.repo).prune(max_bytes=0)
    assert n == 2 and not [p for p in files if p.exists()]
    stats = {s["name"]: s for s in AptProxy(hub.repo).stats()}
    assert stats["huggingface"]["files"] == 0 and stats["huggingface"]["format"] == "hf"


def test_unchanged_file_gets_the_new_commit(hub):
    """hf_hub_download() files a download under X-Repo-Commit: an old one would leave it at the old version for good."""
    path = "/hf/huggingface/org/tiny/resolve/main/config.json"
    assert hub.htc.get(path).headers["x-repo-commit"] == SHA
    with hub.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2000-01-01T00:00:00Z'")
    hub.up.commit = "f" * 40
    for method, note in (("HEAD", "revalidated"), ("HEAD", "hit"), ("GET", "hit")):
        r = hub.htc.request(method, path)
        assert r.headers["x-alloy-cache"] == note and r.headers["x-repo-commit"] == "f" * 40
        assert r.headers["content-length"] == str(len(CONFIG)) and r.headers["etag"] == '"cfg1"'
    assert r.content == CONFIG
