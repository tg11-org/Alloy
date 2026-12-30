"""Files are never pages: see alloy.server.contentguard. Also the limits that go with it."""

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.client.api import Client
from alloy.client.trust import TrustError
from alloy.server import auth
from alloy.server.app import create_app
from alloy.server.contentguard import POLICY, passive_type

from conftest import upload

MARKUP = b"<html><body><h1>docs</h1></body></html>"
DRAWING = b'<svg xmlns="http://www.w3.org/2000/svg"/>'


def test_passive_type():
    assert passive_type("text/html; charset=utf-8") == "text/plain; charset=utf-8"
    assert passive_type("application/xhtml+xml") == "text/plain; charset=utf-8"
    assert passive_type("image/svg+xml") == "text/plain; charset=utf-8"
    assert passive_type("TEXT/XML") == "text/plain; charset=utf-8"
    assert passive_type("application/x-shockwave-flash") == "application/octet-stream"
    assert passive_type(None) == passive_type("") == "application/octet-stream"
    for ok in ("application/json", "text/plain", "application/java-archive", "image/png",
               "application/vnd.oci.image.manifest.v1+json"):
        assert passive_type(ok) == ok


def test_pages_are_pages_and_the_rest_is_not(env):
    upload(env.tc, env.build, "misery-demo", "1.0", {"readme.html": MARKUP})
    for page in ("/", "/about", "/support", "/browse/"):
        r = env.tc.get(page)
        assert r.status_code == 200 and "content-security-policy" not in r.headers, page
        assert r.headers["x-content-type-options"] == "nosniff"
    assert "content-security-policy" not in env.tc.get("/static/alloy.css").headers
    for path in ("/files/misery-demo/1.0/readme.html", "/v1/metadata/timestamp.json", "/v1/packages", "/nope"):
        r = env.tc.get(path)
        assert r.headers["content-security-policy"] == POLICY, path
        assert r.headers["x-content-type-options"] == "nosniff"
    assert not env.tc.get("/files/misery-demo/1.0/readme.html").headers["content-type"].startswith("text/html")


def test_maven_files_have_passive_types(env):
    files = {"org/example/demo/1.0/demo-1.0-docs.html": MARKUP, "org/example/demo/1.0/demo-1.0.svg": DRAWING,
             "org/example/demo/1.0/demo-1.0.xhtml": MARKUP, "org/example/demo/1.0/demo-1.0.pom": b"<project/>"}

    def handler(request):
        body = files.get(request.url.path.removeprefix("/m2/"))
        return httpx.Response(200, stream=httpx.ByteStream(body)) if body else httpx.Response(404)

    env.repo.create_repository("central", "proxy", "maven", config={"upstream": "https://maven.example/m2/"})
    tc = TestClient(create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(handler)))
    for path, body in files.items():
        for note in ("miss", "hit"):
            r = tc.get("/maven/central/" + path)
            assert r.status_code == 200 and r.content == body and r.headers["x-alloy-cache"] == note
            assert r.headers["content-type"] == "text/plain; charset=utf-8", path
            assert r.headers["content-security-policy"] == POLICY
    assert "content-security-policy" not in tc.get("/maven/central/").headers  # Alloy's own page about the repository


@pytest.fixture
def hub(env):
    env.hits = []

    def handler(request):
        env.hits.append(str(request.url))
        if request.url.path == "/org/tiny/resolve/main/page.html":
            return httpx.Response(200, stream=httpx.ByteStream(b"" if request.method == "HEAD" else MARKUP), headers={
                "Content-Type": "text/html; charset=utf-8", "X-Repo-Commit": "a" * 40, "ETag": '"e"',
                "Content-Length": str(len(MARKUP))})
        if request.url.path == "/api/models/org/tiny":
            return httpx.Response(200, json={"id": "org/tiny", "q": request.url.query.decode()})
        return httpx.Response(404)

    env.repo.create_repository("huggingface", "proxy", "hf", config={"upstream": "https://hub.example"})
    env.htc = TestClient(create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(handler)))
    return env


def cache_rows(env):
    with env.repo.db.connect() as conn:
        return [(x["path"], x["size"]) for x in conn.execute("SELECT path, size FROM proxy_cache ORDER BY path")]


def test_hf_files_have_passive_types_and_one_copy(hub):
    for q in ("", "?download=true", "?x=1", "?x=2"):
        for method in ("GET", "HEAD"):
            r = hub.htc.request(method, "/hf/huggingface/org/tiny/resolve/main/page.html" + q)
            assert r.status_code == 200 and r.headers["content-type"] == "text/plain; charset=utf-8", (q, method)
            assert r.headers["content-security-policy"] == POLICY
    assert cache_rows(hub) == [("org/tiny/resolve/main/page.html", len(MARKUP))]
    assert all("?" not in u for u in hub.hits)
    # An entry kept by an older version, with the Hub's type in its stored headers, is served the same way.
    with hub.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET headers=?, content_type=?", ('{"content-type": "text/html"}', "text/html"))
    r = hub.htc.get("/hf/huggingface/org/tiny/resolve/main/page.html")
    assert r.headers["x-alloy-cache"] == "hit" and r.headers["content-type"] == "text/plain; charset=utf-8"


def test_hf_api_queries_still_count(hub):
    assert hub.htc.get("/hf/huggingface/api/models/org/tiny?blobs=true").json()["q"] == "blobs=true"
    assert hub.htc.get("/hf/huggingface/api/models/org/tiny").json()["q"] == ""
    assert hub.htc.get("/hf/huggingface/api/models/org/tiny?x=" + "y" * 600).status_code == 404


def test_cache_limit_holds_between_prunes(hub):
    hub.cfg.proxy_max_cache_bytes = len(MARKUP) + 10
    hub.htc.get("/hf/huggingface/org/tiny/resolve/main/page.html")
    assert cache_rows(hub) == [("org/tiny/resolve/main/page.html", len(MARKUP))]
    hub.htc.get("/hf/huggingface/api/models/org/tiny")  # over the limit now: the older entry goes at once
    assert [p for p, _ in cache_rows(hub)] == ["api/models/org/tiny"]


# --- the timestamp lists private packages only for their readers ----------------------------------

def set_visibility(env, visibility, name):
    with env.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET visibility=? WHERE name=?", (visibility, name))


def listed(tc, token=None):
    r = tc.get("/v1/metadata/timestamp.json", headers={"Authorization": f"Bearer {token}"} if token else {})
    assert r.status_code == 200
    return r, sorted(r.json()["signed"]["manifests"])


def test_timestamp_by_reader(env):
    env.repo.create_repository("inner")
    upload(env.tc, env.build, "misery-open", "1.0", {"a.txt": b"a"})
    upload(env.tc, env.admin, "misery-inner", "1.0", {"a.txt": b"b"}, repository="inner")
    upload(env.tc, env.admin, "other-inner", "1.0", {"a.txt": b"c"}, repository="inner")
    r, names = listed(env.tc)
    assert names == ["misery-inner", "misery-open", "other-inner"] and r.headers["cache-control"] == "public, max-age=30"
    version = r.json()["signed"]["version"]

    set_visibility(env, "private", "inner")
    r, names = listed(env.tc)
    assert names == ["misery-open"] and r.headers["cache-control"] == "private, max-age=30"
    public = r.json()["signed"]
    assert public["version"] == version + 1  # signed anew when the repository changed
    assert listed(env.tc)[0].json()["signed"]["version"] == version + 1  # and only then
    assert listed(env.tc, "alloy_wrong")[1] == ["misery-open"]

    r, names = listed(env.tc, env.admin)
    assert names == ["misery-inner", "misery-open", "other-inner"] and r.headers["cache-control"] == "private, max-age=30"
    mine = r.json()["signed"]
    assert (mine["version"], mine["expires"]) == (public["version"], public["expires"])
    assert listed(env.tc, env.admin)[0].content == r.content  # kept, not signed again
    with env.repo.db.connect() as conn:
        some = auth.create_token(conn, "reader", ["read:misery-*"])
    assert listed(env.tc, some)[1] == ["misery-inner", "misery-open"]

    # "No such package" and "not yours to read" look the same.
    answers = {env.tc.get(f"/v1/metadata/packages/{n}.json").text for n in ("misery-inner", "never-published")}
    assert {a.replace("misery-inner", "X").replace("never-published", "X") for a in answers} == {'{"error":"no package X"}'}

    set_visibility(env, "public", "inner")
    r, names = listed(env.tc)
    assert names == ["misery-inner", "misery-open", "other-inner"] and r.headers["cache-control"] == "public, max-age=30"


def test_client_reads_private_package_with_its_token(env, tmp_path):
    env.repo.create_repository("inner")
    upload(env.tc, env.admin, "misery-inner", "1.0", {"a.txt": b"b"}, repository="inner")
    set_visibility(env, "private", "inner")

    def client(name, token):
        c = Client("http://testserver", state_dir=tmp_path / name, transport=env.transport, token=token)
        c.trust.bootstrap(env.root)
        return c

    assert client("with", env.admin).manifest("misery-inner")["name"] == "misery-inner"
    with pytest.raises(TrustError):
        client("without", None).manifest("misery-inner")
