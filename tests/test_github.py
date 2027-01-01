import hashlib
import json

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.server.app import create_app

ZIP = b"PK-release-bytes" * 64
BIG = 2 * 1024**3


def release(tag, assets, digest_ok=True):
    out = []
    for name, body, size in assets:
        a = {"name": name, "size": size if size is not None else len(body),
             "browser_download_url": f"https://github.com/Example-Org/tool/releases/download/{tag}/{name}"}
        if body is not None:
            a["digest"] = "sha256:" + (hashlib.sha256(body).hexdigest() if digest_ok else "0" * 64)
        out.append(a)
    return {"tag_name": tag, "name": tag, "assets": out}


class GitHub:
    def __init__(self):
        self.hits = []
        self.api_down = False
        self.bad_digest = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        path = request.url.raw_path.decode()
        self.hits.append((request.url.host, path, dict(request.headers)))
        if request.url.host == "api.example":
            if self.api_down:
                return httpx.Response(403, headers={"x-ratelimit-remaining": "0"})
            if path == "/repos/Example-Org/tool/releases/tags/v1.0":
                if request.headers.get("if-none-match") == '"r1"':
                    return httpx.Response(304)
                return httpx.Response(200, headers={"ETag": '"r1"'}, json=release(
                    "v1.0", [("tool.zip", ZIP, None), ("huge.bin", None, BIG)], not self.bad_digest))
            if path == "/repos/Example-Org/tool/releases/latest":
                return httpx.Response(200, json=release("v1.0", [("tool.zip", ZIP, None)]))
            if path.startswith("/repos/Example-Org/tool/releases?"):
                return httpx.Response(200, json=[release("v1.0", [("tool.zip", ZIP, None)])])
            if path == "/repos/Example-Org/tool/releases/tags/cli%2Fv2.0":
                return httpx.Response(200, json=release("cli/v2.0", [("tool.zip", ZIP, None)]))
            return httpx.Response(404, json={"message": "Not Found"})
        if request.url.host == "gh.example":
            if path == "/Example-Org/tool/releases/download/v1.0/tool.zip":
                return httpx.Response(302, headers={"Location": "https://objects.example/blob/1"})
            if path == "/Example-Org/tool/releases/download/cli%2Fv2.0/tool.zip":
                return httpx.Response(302, headers={"Location": "https://objects.example/blob/1"})
            if path in ("/Example-Org/tool/archive/refs/tags/v1.0.tar.gz", "/Example-Org/tool/archive/refs/tags/cli/v2.0.tar.gz"):
                return httpx.Response(200, stream=httpx.ByteStream(b"tarball"))  # chunked: no Content-Length
            return httpx.Response(404)
        if request.url.host == "objects.example" and path == "/blob/1":
            return httpx.Response(200, stream=httpx.ByteStream(ZIP), headers={
                "Content-Type": "application/octet-stream", "Content-Length": str(len(ZIP))})
        return httpx.Response(404)


@pytest.fixture
def gh(env):
    up = GitHub()
    env.repo.create_repository("github", "proxy", "github", config={
        "upstream": "https://gh.example", "api_upstream": "https://api.example"})
    env.tc = TestClient(create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(up.handler)))
    env.up = up
    return env


def downloads(up):
    return [h for h in up.hits if h[0] == "objects.example"]


def test_asset_cached_and_checked(gh):
    tc, up = gh.tc, gh.up
    url = "/github/github/Example-Org/tool/releases/download/v1.0/tool.zip"
    r = tc.get(url)
    assert r.status_code == 200 and r.content == ZIP
    assert r.headers["x-alloy-cache"] == "miss"
    assert r.headers["x-alloy-sha256"] == hashlib.sha256(ZIP).hexdigest()
    r = tc.get(url)
    assert r.status_code == 200 and r.content == ZIP and r.headers["x-alloy-cache"] == "hit"
    assert r.headers["x-alloy-sha256"] == hashlib.sha256(ZIP).hexdigest()
    assert len(downloads(up)) == 1
    # owner/name are case-insensitive on GitHub, so they share the cache
    assert tc.get(url.replace("Example-Org/tool", "example-org/TOOL")).headers["x-alloy-cache"] == "hit"
    page = tc.get("/github/github/")
    assert page.status_code == 200 and "tool.zip" in page.text and "v1.0" in page.text
    listing = tc.get("/browse/github/releases/example-org/tool/v1.0/?format=json")
    assert listing.status_code == 200


def test_bad_digest_never_cached(gh):
    gh.up.bad_digest = True
    url = "/github/github/Example-Org/tool/releases/download/v1.0/tool.zip"
    assert gh.tc.get(url).headers["x-alloy-cache"] == "miss"
    assert gh.tc.get(url).headers["x-alloy-cache"] == "miss"
    assert len(downloads(gh.up)) == 2


def test_big_asset_redirects_and_unknown_asset_404(gh):
    r = gh.tc.get("/github/github/Example-Org/tool/releases/download/v1.0/huge.bin", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "https://gh.example/Example-Org/tool/releases/download/v1.0/huge.bin"
    assert gh.tc.get("/github/github/Example-Org/tool/releases/download/v1.0/nope.zip").status_code == 404
    assert gh.tc.get("/github/github/Example-Org/tool/releases/download/v9/tool.zip").status_code == 404
    assert gh.tc.get("/github/github/Example-Org/tool/releases/download/v1.0/..").status_code == 404


def test_api_down_still_downloads(gh):
    gh.up.api_down = True
    r = gh.tc.get("/github/github/Example-Org/tool/releases/download/v1.0/tool.zip")
    assert r.status_code == 200 and r.content == ZIP and "x-alloy-sha256" not in r.headers
    r = gh.tc.get("/github/github/Example-Org/tool/releases/latest/download/tool.zip", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"].startswith("https://gh.example/")
    r = gh.tc.get("/github/github/api/repos/Example-Org/tool/releases/latest")
    assert r.status_code == 502 and "token_file" in r.json()["error"]


def test_latest_redirects_to_tag(gh):
    r = gh.tc.get("/github/github/Example-Org/tool/releases/latest/download/tool.zip", follow_redirects=False)
    assert r.status_code == 302
    assert r.headers["location"] == "/github/github/Example-Org/tool/releases/download/v1.0/tool.zip"


def test_api_rewrites_download_urls(gh):
    r = gh.tc.get("/github/github/api/repos/Example-Org/tool/releases/tags/v1.0")
    assert r.status_code == 200
    urls = [a["browser_download_url"] for a in r.json()["assets"]]
    assert urls[0] == "http://testserver/github/github/Example-Org/tool/releases/download/v1.0/tool.zip"
    r = gh.tc.get("/github/github/api/repos/Example-Org/tool/releases?per_page=500")
    assert r.status_code == 200 and r.json()[0]["tag_name"] == "v1.0"
    assert any("per_page=100" in h[1] for h in gh.up.hits)
    assert gh.tc.get("/github/github/api/repos/Example-Org/missing/releases/latest").status_code == 404


def test_api_conditional_revalidation(gh):
    url = "/github/github/api/repos/Example-Org/tool/releases/tags/v1.0"
    assert gh.tc.get(url).headers["x-alloy-cache"] == "miss"
    assert gh.tc.get(url).headers["x-alloy-cache"] == "hit"
    with gh.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2000-01-01T00:00:00Z'")
    assert gh.tc.get(url).headers["x-alloy-cache"] == "revalidated"


def test_archive_cached_without_length(gh):
    url = "/github/github/Example-Org/tool/archive/refs/tags/v1.0.tar.gz"
    r = gh.tc.get(url)
    assert r.status_code == 200 and r.content == b"tarball"
    assert gh.tc.get(url).headers["x-alloy-cache"] == "hit"
    assert gh.tc.get("/github/github/Example-Org/tool/archive/refs/tags/v1.0.rar").status_code == 404


def test_allow_list(gh):
    gh.repo.create_repository("ue4ss", "proxy", "github", config={
        "upstream": "https://gh.example", "api_upstream": "https://api.example", "allow": ["Other-Org/*"]})
    r = gh.tc.get("/github/ue4ss/Example-Org/tool/releases/download/v1.0/tool.zip")
    assert r.status_code == 404 and "not mirrored" in r.json()["error"]
    assert gh.up.hits == []


def test_token_only_sent_to_api(gh, tmp_path):
    tok = tmp_path / "gh.token"
    tok.write_text("ghp_secret\n")
    with gh.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET config=? WHERE name='github'", (json.dumps({
            "upstream": "https://gh.example", "api_upstream": "https://api.example", "token_file": str(tok)}),))
    assert gh.tc.get("/github/github/Example-Org/tool/releases/download/v1.0/tool.zip").status_code == 200
    for host, _, headers in gh.up.hits:
        assert ("authorization" in headers) == (host == "api.example")
        if host == "api.example":
            assert headers["authorization"] == "Bearer ghp_secret"


def test_private_repo_hidden(gh):
    with gh.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET visibility='private' WHERE name='github'")
    assert gh.tc.get("/github/github/Example-Org/tool/releases/download/v1.0/tool.zip").status_code == 404
    assert gh.tc.get("/github/github/").status_code == 404


def test_create_defaults():
    from alloy.server.service import DEFAULT_UPSTREAMS

    assert DEFAULT_UPSTREAMS["github"] == "https://github.com"


def test_tags_with_slashes(gh):
    """Repositories with several projects tag them like cli/v2.0."""
    base = "/github/github/Example-Org/tool"
    rel = gh.tc.get("/github/github/api/repos/Example-Org/tool/releases/tags/cli%2Fv2.0").json()
    url = rel["assets"][0]["browser_download_url"]
    assert url == f"http://testserver{base}/releases/download/cli/v2.0/tool.zip"  # Apache refuses %2F by default
    for u, note in ((url, "miss"), (url, "hit"), (f"{base}/releases/download/cli%2Fv2.0/tool.zip", "hit")):
        r = gh.tc.get(u)
        assert r.status_code == 200 and r.content == ZIP and r.headers["x-alloy-cache"] == note
    for note in ("miss", "hit"):
        r = gh.tc.get(f"{base}/archive/refs/tags/cli/v2.0.tar.gz")
        assert r.content == b"tarball" and r.headers["x-alloy-cache"] == note
        assert r.headers["content-disposition"] == 'attachment; filename="tool-cli-v2.0.tar.gz"'
    page = gh.tc.get("/github/github/").text
    assert "cli/v2.0" in page and "/releases/download/cli/v2.0/tool.zip" in page and "%252F" not in page
    for tag in ("..%2Fv2.0", "cli%2F..", "cli%2F%2Fv2.0", "%2Fv2.0", "cli%2F"):
        assert gh.tc.get(f"{base}/releases/download/{tag}/tool.zip").status_code == 404


def test_first_download_has_the_same_file_name(gh):
    """`curl -OJ` only reads filename=, so the first download and the next ones have to send the name that way."""
    url = "/github/github/Example-Org/tool/archive/refs/tags/v1.0.tar.gz"
    assert [gh.tc.get(url).headers["content-disposition"] for _ in range(2)] == ['attachment; filename="tool-1.0.tar.gz"'] * 2
