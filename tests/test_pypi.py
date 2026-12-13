import base64
import hashlib
import io
import json
import re
import zipfile

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.server import auth
from alloy.server.app import create_app
from alloy.server.pypi import JSON_TYPE, choose_format, normalize, parse_html_project, version_from_filename

PIP_ACCEPT = f"{JSON_TYPE}, application/vnd.pypi.simple.v1+html; q=0.1, text/html; q=0.01"
METADATA = b"Metadata-Version: 2.1\nName: Demo_Pkg\nVersion: 1.0\nRequires-Python: >=3.10\nSummary: demo\n"


def wheel(name="demo_pkg", version="1.0", extra=b"") -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(f"{name}/__init__.py", b"X = 1\n" + extra)
        z.writestr(f"{name}-{version}.dist-info/METADATA", METADATA.replace(b"1.0", version.encode()))
        z.writestr(f"{name}-{version}.dist-info/WHEEL", b"Wheel-Version: 1.0\n")
    return buf.getvalue()


def basic(token: str) -> dict:
    return {"Authorization": "Basic " + base64.b64encode(f"__token__:{token}".encode()).decode()}


def twine(tc, token, repo, filename, body, name="Demo_Pkg", version="1.0", **extra):
    data = {":action": "file_upload", "protocol_version": "1", "name": name, "version": version,
            "filetype": "bdist_wheel" if filename.endswith(".whl") else "sdist",
            "sha256_digest": hashlib.sha256(body).hexdigest(), "requires_python": ">=3.10", "summary": "demo",
            "classifiers": ["A", "B"], **extra}
    return tc.post(f"/pypi/{repo}/", data=data, files={"content": (filename, io.BytesIO(body), "application/octet-stream")},
                   headers=basic(token) if token else {})


@pytest.fixture
def hosted(env):
    env.repo.create_repository("python", "hosted", "pypi")
    with env.repo.db.connect() as conn:
        env.demo = auth.create_token(conn, "demo", ["publish:demo-*", "delete:demo-*"])
    return env


def test_helpers():
    assert normalize("Demo_Pkg.Thing") == "demo-pkg-thing"
    assert choose_format(PIP_ACCEPT) == "json"
    assert choose_format("text/html") == "html"
    assert choose_format(None) == "html"
    assert choose_format("text/html", JSON_TYPE) == "json"
    assert version_from_filename("demo-pkg", "demo_pkg-1.0-py3-none-any.whl") == "1.0"
    assert version_from_filename("demo-pkg", "demo-pkg-2.0rc1.tar.gz") == "2.0rc1"
    files = parse_html_project(b'<a href="../../p/x-1.0.tar.gz#sha256=ab" data-requires-python="&gt;=3.8" '
                               b'data-core-metadata="sha256=cd" data-yanked="">x-1.0.tar.gz</a>',
                               "https://up.example/simple/x/")
    assert files == [{"filename": "x-1.0.tar.gz", "url": "https://up.example/p/x-1.0.tar.gz", "hashes": {"sha256": "ab"},
                      "requires-python": ">=3.8", "core-metadata": {"sha256": "cd"}, "yanked": True}]


def test_hosted_upload_and_install_index(hosted):
    tc = hosted.tc
    w = wheel()
    r = twine(tc, hosted.demo, "python", "demo_pkg-1.0-py3-none-any.whl", w)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "added"
    # same file again: fine (so --skip-existing and re-runs work); different bytes, same name: 409
    assert twine(tc, hosted.demo, "python", "demo_pkg-1.0-py3-none-any.whl", w).json()["status"] == "unchanged"
    assert twine(tc, hosted.demo, "python", "demo_pkg-1.0-py3-none-any.whl", wheel(extra=b"#")).status_code == 409

    idx = tc.get("/pypi/python/simple/")
    assert idx.status_code == 200 and 'href="demo-pkg/"' in idx.text
    assert tc.get("/pypi/python/simple/", headers={"Accept": PIP_ACCEPT}).json()["projects"] == [{"name": "demo-pkg"}]

    # non-normalized names and missing slashes redirect to the canonical page
    r = tc.get("/pypi/python/simple/Demo_Pkg", follow_redirects=False)
    assert r.status_code == 301 and r.headers["location"] == "/pypi/python/simple/demo-pkg/"

    page = tc.get("/pypi/python/simple/demo-pkg/", headers={"Accept": PIP_ACCEPT})
    assert page.headers["content-type"] == JSON_TYPE
    d = page.json()
    assert d["name"] == "Demo_Pkg" and d["versions"] == ["1.0"] and d["meta"]["api-version"] == "1.1"
    (f,) = d["files"]
    sha = hashlib.sha256(w).hexdigest()
    assert f["hashes"] == {"sha256": sha} and f["requires-python"] == ">=3.10" and f["yanked"] is False
    assert f["core-metadata"] == {"sha256": hashlib.sha256(METADATA).hexdigest()}
    assert tc.get(f["url"]).content == w
    assert tc.get(f["url"] + ".metadata").content == METADATA

    html = tc.get("/pypi/python/simple/demo-pkg/").text
    assert f'#sha256={sha}' in html and 'data-requires-python="&gt;=3.10"' in html and "data-core-metadata=" in html

    page = tc.get("/pypi/python/")
    text = re.sub(r"<[^>]+>", "", page.text)
    assert page.status_code == 200 and "--repository-url http://testserver/pypi/python/" in text
    assert "Demo_Pkg" in page.text
    assert "demo_pkg-1.0-py3-none-any.whl" in tc.get("/browse/python/demo-pkg/").text


def test_hosted_sdist_and_checks(hosted):
    tc = hosted.tc
    assert twine(tc, hosted.demo, "python", "demo_pkg-1.0.tar.gz", b"sdist").status_code == 200
    assert twine(tc, hosted.demo, "python", "demo_pkg-1.0.tar.gz", b"x", version="1.1").status_code == 400  # name/version
    assert twine(tc, hosted.demo, "python", "other-1.0.tar.gz", b"x").status_code == 400                    # not this project
    assert twine(tc, hosted.demo, "python", "demo_pkg-1.0.exe", b"x").status_code == 400
    assert twine(tc, hosted.demo, "python", "demo_pkg-2.0.tar.gz", b"x", version="2.0",
                 sha256_digest="0" * 64).status_code == 400
    assert twine(tc, None, "python", "demo_pkg-3.0.tar.gz", b"x", version="3.0").status_code == 401
    assert twine(tc, hosted.build, "python", "demo_pkg-3.0.tar.gz", b"x", version="3.0").status_code == 403  # scope
    assert twine(tc, hosted.demo, "nope", "demo_pkg-3.0.tar.gz", b"x", version="3.0").status_code == 404
    # sdists have no core metadata
    (f,) = tc.get("/pypi/python/simple/demo-pkg/", headers={"Accept": PIP_ACCEPT}).json()["files"]
    assert f["core-metadata"] is False and "data-core-metadata" not in tc.get("/pypi/python/simple/demo-pkg/").text


def test_yank_and_remove(hosted):
    tc = hosted.tc
    twine(tc, hosted.demo, "python", "demo_pkg-1.0.tar.gz", b"one")
    hosted.repo.pypi.yank("python", "demo-pkg", "1.0", "broken")
    (f,) = tc.get("/pypi/python/simple/demo-pkg/", headers={"Accept": PIP_ACCEPT}).json()["files"]
    assert f["yanked"] == "broken"
    assert 'data-yanked="broken"' in tc.get("/pypi/python/simple/demo-pkg/").text
    hosted.repo.pypi.yank("python", "demo-pkg", "1.0", None)
    assert tc.get("/pypi/python/simple/demo-pkg/", headers={"Accept": PIP_ACCEPT}).json()["files"][0]["yanked"] is False

    sha = hashlib.sha256(b"one").hexdigest()
    assert hosted.repo.storage.exists(sha)
    url = "/v1/pypi/python/projects/demo-pkg/versions/1.0"
    assert tc.delete(url, headers={"Authorization": f"Bearer {hosted.build}"}).status_code == 403
    assert tc.delete(url, headers={"Authorization": f"Bearer {hosted.demo}"}).json() == {"removed": 1}
    assert tc.get("/pypi/python/simple/demo-pkg/").status_code == 404
    assert not hosted.repo.storage.exists(sha)


def test_private_repository_needs_token(hosted):
    tc = hosted.tc
    twine(tc, hosted.demo, "python", "demo_pkg-1.0.tar.gz", b"one")
    with hosted.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET visibility='private' WHERE name='python'")
    assert tc.get("/pypi/python/simple/demo-pkg/").status_code == 404
    assert tc.get("/pypi/python/simple/demo-pkg/", headers=basic("alloy_wrong")).status_code == 404
    assert tc.get("/pypi/python/simple/demo-pkg/", headers=basic(hosted.demo)).status_code == 404   # not admin
    assert tc.get("/pypi/python/simple/demo-pkg/", headers=basic(hosted.admin)).status_code == 200
    assert tc.get("/pypi/python/simple/demo-pkg/",
                  headers={"Authorization": f"Bearer {hosted.admin}"}).status_code == 200


# --- proxy -------------------------------------------------------------------------------------

SMALL = b"wheel-bytes" * 100
BIG_SIZE = 3 * 1024**3


class Upstream:
    def __init__(self):
        self.hits = []
        self.down = False

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.hits.append((request.method, request.url.host, request.url.raw_path.decode(), dict(request.headers)))
        if self.down:
            raise httpx.ConnectError("down")
        path = request.url.raw_path.decode()
        if request.url.host == "files.example":
            if path == "/packages/ab/cd/requests-2.0-py3-none-any.whl":
                return httpx.Response(200, stream=httpx.ByteStream(SMALL), headers={
                    "Content-Type": "binary/octet-stream", "Content-Length": str(len(SMALL))})
            if path == "/packages/ab/cd/requests-2.0-py3-none-any.whl.metadata":
                return httpx.Response(200, stream=httpx.ByteStream(b"Name: requests\n"), headers={"Content-Length": "15"})
            if path == "/packages/ee/ff/torch-2.0%2Bcpu-cp312-none-linux_x86_64.whl":
                return httpx.Response(200, stream=httpx.ByteStream(b""), headers={"Content-Length": str(BIG_SIZE)})
            return httpx.Response(404)
        if path == "/simple/requests/":
            if request.headers.get("if-none-match") == '"v1"':
                return httpx.Response(304)
            return httpx.Response(200, headers={"Content-Type": JSON_TYPE, "ETag": '"v1"'}, json={
                "meta": {"api-version": "1.1"}, "name": "requests", "versions": ["2.0"],
                "files": [{"filename": "requests-2.0-py3-none-any.whl",
                           "url": "https://files.example/packages/ab/cd/requests-2.0-py3-none-any.whl",
                           "hashes": {"sha256": hashlib.sha256(SMALL).hexdigest()}, "requires-python": ">=3.8",
                           "core-metadata": {"sha256": "aa"}, "yanked": False, "size": len(SMALL)},
                          {"filename": "requests-2.0.tar.gz", "url": "https://elsewhere.example/requests-2.0.tar.gz",
                           "hashes": {"sha256": "bb"}}]})
        if path == "/simple/torch/":  # an index that only speaks HTML
            return httpx.Response(200, headers={"Content-Type": "text/html"}, content=(
                b'<html><body><a href="https://files.example/packages/ee/ff/torch-2.0%2Bcpu-cp312-none-linux_x86_64.whl'
                b'#sha256=cc">torch-2.0+cpu-cp312-none-linux_x86_64.whl</a></body></html>'))
        if path == "/simple/demo-pkg/":
            return httpx.Response(200, headers={"Content-Type": JSON_TYPE}, json={
                "meta": {"api-version": "1.0"}, "name": "demo-pkg", "files": [
                    {"filename": "demo_pkg-9.9.tar.gz", "url": "https://files.example/packages/zz/demo_pkg-9.9.tar.gz",
                     "hashes": {"sha256": "evil"}}]})
        return httpx.Response(404)


@pytest.fixture
def proxied(hosted):
    up = Upstream()
    hosted.repo.create_repository("pypi", "proxy", "pypi", config={
        "upstream": "https://index.example/simple", "files_upstream": "https://files.example"})
    app = create_app(hosted.cfg, hosted.repo, resign_interval=0, upstream_transport=httpx.MockTransport(up.handler))
    hosted.tc = TestClient(app)
    hosted.up = up
    return hosted


def test_proxy_index_and_files(proxied):
    tc, up = proxied.tc, proxied.up
    r = tc.get("/pypi/pypi/simple/requests/", headers={"Accept": PIP_ACCEPT})
    assert r.status_code == 200 and r.headers["x-alloy-cache"] == "miss"
    d = r.json()
    whl, sdist = d["files"]
    assert whl["url"] == "/pypi/pypi/files/packages/ab/cd/requests-2.0-py3-none-any.whl"   # through Alloy
    assert sdist["url"] == "https://elsewhere.example/requests-2.0.tar.gz"             # not ours to proxy
    assert whl["core-metadata"] == {"sha256": "aa"} and d["versions"] == ["2.0"]
    assert tc.get("/pypi/pypi/simple/requests/").headers["x-alloy-cache"] == "hit"
    n = len(up.hits)

    f = tc.get(whl["url"])
    assert f.content == SMALL and f.headers["x-alloy-cache"] == "miss"
    assert tc.get(whl["url"]).headers["x-alloy-cache"] == "hit"
    assert tc.get(whl["url"] + ".metadata").content == b"Name: requests\n"
    assert len(up.hits) == n + 2

    # past the TTL: revalidated with the ETag; upstream down: served stale
    with proxied.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2000-01-01T00:00:00Z' WHERE path='simple/requests.json'")
    r = tc.get("/pypi/pypi/simple/requests/")
    assert r.headers["x-alloy-cache"] == "revalidated" and up.hits[-1][3].get("if-none-match") == '"v1"'
    with proxied.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2000-01-01T00:00:00Z' WHERE path='simple/requests.json'")
    up.down = True
    assert tc.get("/pypi/pypi/simple/requests/").headers["x-alloy-cache"] == "stale"
    assert tc.get("/pypi/pypi/simple/nothing-cached/").status_code == 502
    up.down = False

    assert tc.get("/pypi/pypi/simple/no-such-thing/").status_code == 404
    assert "requests" in tc.get("/pypi/pypi/simple/").text
    assert tc.get("/pypi/pypi/files/packages/../../etc/passwd").status_code == 404
    assert "requests-2.0-py3-none-any.whl" in tc.get("/browse/pypi/files/packages/ab/cd/").text
    assert 'href="/pypi/pypi/simple/requests/"' in tc.get("/browse/pypi/simple/").text


def test_proxy_html_upstream_and_big_files(proxied):
    tc, up = proxied.tc, proxied.up
    d = tc.get("/pypi/pypi/simple/torch/", headers={"Accept": PIP_ACCEPT}).json()
    (f,) = d["files"]
    assert f["url"] == "/pypi/pypi/files/packages/ee/ff/torch-2.0%2Bcpu-cp312-none-linux_x86_64.whl"
    assert f["hashes"] == {"sha256": "cc"} and d["versions"] == ["2.0+cpu"]
    r = tc.get(f["url"], follow_redirects=False)
    assert r.status_code == 302 and r.headers["x-alloy-cache"] == "redirect"
    assert r.headers["location"] == "https://files.example/packages/ee/ff/torch-2.0%2Bcpu-cp312-none-linux_x86_64.whl"
    assert up.hits[-1][2] == "/packages/ee/ff/torch-2.0%2Bcpu-cp312-none-linux_x86_64.whl"  # encoding kept


def test_group_first_member_wins(proxied):
    tc = proxied.tc
    twine(tc, proxied.demo, "python", "demo_pkg-1.0.tar.gz", b"ours")
    proxied.repo.create_repository("pip", "group", "pypi", config={"members": ["python", "pypi"]})
    # demo-pkg exists in both; the hosted copy answers whole, PyPI's 9.9 never shows up
    d = tc.get("/pypi/pip/simple/demo-pkg/", headers={"Accept": PIP_ACCEPT}).json()
    assert [f["filename"] for f in d["files"]] == ["demo_pkg-1.0.tar.gz"]
    assert tc.get(d["files"][0]["url"]).content == b"ours"
    # anything else comes from the proxy
    d = tc.get("/pypi/pip/simple/requests/", headers={"Accept": PIP_ACCEPT}).json()
    assert d["files"][0]["url"].startswith("/pypi/pypi/files/packages/")
    assert tc.get("/pypi/pip/files/packages/ab/cd/requests-2.0-py3-none-any.whl").content == SMALL
    names = [p["name"] for p in tc.get("/pypi/pip/simple/", headers={"Accept": PIP_ACCEPT}).json()["projects"]]
    assert names == ["demo-pkg", "requests"]
    assert tc.get("/pypi/pip/simple/nope/").status_code == 404
    page = tc.get("/pypi/pip/").text
    assert "/pypi/python/" in page and "/pypi/pypi/" in page
    # uploads go to hosted repositories only
    assert twine(tc, proxied.admin, "pip", "demo_pkg-2.0.tar.gz", b"x", version="2.0").status_code == 400
    assert "python" in tc.get("/").text


def test_admin_form_default_upstream(proxied):
    from alloy.server.service import REPO_KINDS

    assert ("proxy", "pypi") in REPO_KINDS
    proxied.repo.create_repository("pypi2", "proxy", "pypi", config={"upstream": "https://pypi.org/simple"})
    assert json.loads(proxied.repo.db.connect().execute(
        "SELECT config FROM repositories WHERE name='pypi2'").fetchone()["config"])["upstream"] == "https://pypi.org/simple"
