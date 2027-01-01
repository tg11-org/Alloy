import hashlib

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.server.app import create_app

YEAR = "public, max-age=31536000, immutable"
DIR = "org/example/demo"
JAR = f"{DIR}/1.0/demo-1.0.jar"
SNAP = f"{DIR}/2.0-SNAPSHOT/demo-2.0-SNAPSHOT.jar"
BODY = b"PK\x03\x04" + b"classes " * 1000


def sha1(b):
    return hashlib.sha1(b).hexdigest()


class Upstream:
    def __init__(self):
        self.hits = []
        self.down = False
        self.status = None
        self.header = True  # send X-Checksum-SHA1, as Central does
        self.sha1 = {}
        self.files = {
            JAR: BODY, f"{DIR}/1.0/demo-1.0.pom": b"<project/>", f"{DIR}/1.0/demo-1.0.jar.asc": b"signature",
            f"{DIR}/maven-metadata.xml": b"<metadata>1.0</metadata>", SNAP: b"snapshot 1",
            f"{DIR}/2.0-SNAPSHOT/demo-2.0-20260101.120000-1.jar": b"stamped",
            f"{DIR}/2.0-SNAPSHOT/maven-metadata.xml": b"<metadata/>", "archetype-catalog.xml": b"<archetype-catalog/>"}

    def handler(self, request):
        path = request.url.path.removeprefix("/m2/")
        self.hits.append(path)
        if self.down:
            raise httpx.ConnectError("down")
        if self.status:
            return httpx.Response(self.status, text="slow down")
        if path in (DIR + "/1.0", DIR):
            return httpx.Response(302, headers={"Location": f"/m2/{path}/"})
        if path.endswith("/"):
            return httpx.Response(200, html="<h1>listing</h1>")
        if path.endswith(".sha1") and path[:-5] in self.files:
            return httpx.Response(200, text=self.sha1.get(path[:-5]) or sha1(self.files[path[:-5]]))
        body = self.files.get(path)
        if body is None:
            return httpx.Response(404, html="<h1>404</h1>")
        h = {"Content-Length": str(len(body))}
        if self.header:
            h["X-Checksum-SHA1"] = self.sha1.get(path) or sha1(body)
        return httpx.Response(200, stream=httpx.ByteStream(body), headers=h)


@pytest.fixture
def mvn(env):
    env.up = Upstream()
    env.repo.create_repository("central", "proxy", "maven", config={"upstream": "https://maven.example/m2/"})
    env.app = create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(env.up.handler))
    env.tc = TestClient(env.app, follow_redirects=False)
    env.get = lambda p, **kw: env.tc.get("/maven/central/" + p, **kw)
    return env


def expire(env):
    with env.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2020-01-01T00:00:00Z'")


def test_release_files_are_kept(mvn):
    for note in ("miss", "hit"):
        r = mvn.get(JAR)
        assert (r.status_code, r.content, r.headers["x-alloy-cache"]) == (200, BODY, note)
        assert r.headers["x-checksum-sha1"] == sha1(BODY)
        assert r.headers["cache-control"] == YEAR and r.headers["content-type"] == "application/java-archive"
    assert mvn.get(JAR + ".sha1").text == sha1(BODY)
    assert mvn.up.hits == [JAR]  # Central's header saved the .sha1 request too
    assert mvn.get(JAR + ".asc").content == b"signature"
    expire(mvn)
    mvn.up.down = True
    assert mvn.get(JAR).content == BODY
    assert mvn.get(f"{DIR}/1.0/demo-1.0.pom").status_code == 502


def test_file_that_contradicts_the_header(mvn):
    mvn.up.sha1[JAR] = "0" * 40
    with pytest.raises(ValueError, match="sha1"):  # a broken download for the client
        mvn.get(JAR)
    del mvn.up.sha1[JAR]
    assert mvn.get(JAR).headers["x-alloy-cache"] == "miss"
    r = mvn.get(JAR)
    assert r.headers["x-alloy-cache"] == "hit" and r.headers["x-checksum-sha1"] == sha1(BODY)


def test_upstream_without_the_header(mvn):
    mvn.up.header = False
    mvn.up.sha1[JAR] = f"{sha1(BODY).upper()}  demo-1.0.jar\n"
    assert mvn.get(JAR).content == BODY
    assert mvn.get(JAR).headers["x-alloy-cache"] == "hit"
    pom = f"{DIR}/1.0/demo-1.0.pom"
    mvn.up.sha1[pom] = "0" * 40  # passed on as it is, but not kept
    for _ in range(2):
        r = mvn.get(pom)
        assert (r.content, r.headers["x-alloy-cache"]) == (b"<project/>", "miss")


@pytest.mark.parametrize("path", [f"{DIR}/maven-metadata.xml", f"{DIR}/2.0-SNAPSHOT/maven-metadata.xml",
                                  "archetype-catalog.xml", SNAP])
def test_what_changes_is_refreshed_with_its_checksums(mvn, path):
    old = mvn.get(path)
    assert old.status_code == 200 and old.headers["cache-control"] == "public, no-cache"
    mvn.up.files[path] = b"newer"
    assert mvn.get(path).headers["x-alloy-cache"] == "hit"
    assert mvn.get(path + ".sha1").text == sha1(old.content)  # fits the copy Alloy gives out
    expire(mvn)
    assert mvn.get(path).content == b"newer"
    assert mvn.get(path + ".sha1").text == sha1(b"newer")
    assert mvn.get(path + ".sha256").text == hashlib.sha256(b"newer").hexdigest()
    expire(mvn)
    for mvn.up.down, mvn.up.status in ((True, None), (False, 500)):
        r = mvn.get(path)
        assert (r.content, r.headers["x-alloy-cache"]) == (b"newer", "stale")


def test_stamped_snapshots_dont_change(mvn):
    assert mvn.get(f"{DIR}/2.0-SNAPSHOT/demo-2.0-20260101.120000-1.jar").headers["cache-control"] == YEAR


def test_directories_are_not_files(mvn):
    """Central redirects them to a listing; kept as a file it would stand in the way of the real files."""
    for path in (DIR + "/1.0", DIR):
        assert mvn.get(path).status_code == 404
        assert mvn.get(path + ".sha1").status_code == 404
    assert mvn.get(JAR).status_code == 200
    assert mvn.get(JAR).headers["x-alloy-cache"] == "hit"


@pytest.mark.parametrize("path", [".index/nexus-maven-repository-index.gz", "org/example/demo.jar", DIR + "/", "a/b/.c/d",
                                  f"{DIR}/maven-metadata.xml.asc", "org/%2e%2e/x/y/z.jar"])
def test_nothing_else_is_fetched(mvn, path):
    r = mvn.tc.get(httpx.URL("http://testserver", raw_path=("/maven/central/" + path).encode()))
    assert r.status_code == 404
    assert mvn.up.hits == []


def test_rate_limited_upstream(mvn):
    """Central's 429 must not look like a missing artifact. Maven tries a 503 again."""
    mvn.up.status = 429
    assert mvn.get(JAR).status_code == mvn.get(f"{DIR}/maven-metadata.xml").status_code == 503
    mvn.up.status = None
    assert mvn.get(f"{DIR}/9/demo-9.jar").status_code == 404


def test_missing_files_stay_missing_while_the_upstream_is_down(mvn):
    """Gradle asks for the jar of a plugin marker, which has only a POM: a 502 there stops a build that is all cached."""
    pom, jar = "com/example/plug/plug.gradle.plugin/1.0/plug.gradle.plugin-1.0.pom", \
        "com/example/plug/plug.gradle.plugin/1.0/plug.gradle.plugin-1.0.jar"
    mvn.up.files[pom] = b"<project/>"
    assert mvn.get(pom).status_code == 200
    for path in (jar, pom + ".asc"):
        assert mvn.tc.head("/maven/central/" + path).status_code == 404
    for mvn.up.down, mvn.up.status in ((True, None), (False, 500), (False, 429)):
        assert mvn.get(pom).headers["x-alloy-cache"] == "hit"
        assert mvn.tc.head("/maven/central/" + jar).status_code == mvn.get(pom + ".asc").status_code == 404
        assert mvn.get(jar.replace(".jar", "-sources.jar")).status_code in (502, 503)  # never asked: not known
    mvn.up.down, mvn.up.status = False, None
    mvn.up.files[jar] = BODY  # the upstream is asked again as soon as it answers
    assert mvn.get(jar).content == BODY


def test_missing_releases_are_not_remembered(mvn):
    """Without its POM, a release may not be out yet; a snapshot can still get the file."""
    new, snap = f"{DIR}/9/demo-9.jar", SNAP.replace(".jar", "-sources.jar")
    mvn.up.files[SNAP.replace(".jar", ".pom")] = b"<project/>"
    assert mvn.get(SNAP.replace(".jar", ".pom")).status_code == 200
    assert mvn.get(new).status_code == mvn.get(snap).status_code == 404
    mvn.up.down = True
    assert mvn.get(new).status_code == mvn.get(snap).status_code == 502


def test_remembered_names_are_limited(mvn, monkeypatch):
    monkeypatch.setattr("alloy.server.maven.MAX_MISSING", 2)
    mvn.get(f"{DIR}/1.0/demo-1.0.pom")
    for x in "abc":
        assert mvn.get(f"{DIR}/1.0/demo-1.0-{x}.jar").status_code == 404
    mvn.up.down = True
    assert [mvn.get(f"{DIR}/1.0/demo-1.0-{x}.jar").status_code for x in "abc"] == [404, 404, 502]


def test_big_files_redirect(mvn):
    mvn.cfg.maven_max_file_bytes = 100
    r = mvn.get(JAR)
    assert r.status_code == 302 and r.headers["location"] == "https://maven.example/m2/" + JAR


def test_pages(mvn):
    mvn.get(JAR)
    page = mvn.tc.get("/maven/central/").text
    assert "org.example:demo" in page and "http://testserver/maven/central/" in page
    files = mvn.tc.get(f"/browse/central/{DIR}/1.0/?format=json").json()["entries"]
    assert mvn.tc.get(next(f["url"] for f in files if f["name"].endswith(".jar"))).content == BODY


def test_private(mvn):
    with mvn.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET visibility='private' WHERE name='central'")
    r = mvn.get(JAR)  # Maven and Gradle send credentials only after a 401
    assert r.status_code == 401 and r.headers["www-authenticate"].startswith("Basic")
    assert mvn.tc.get("/maven/nope/" + JAR).status_code == 401
    assert mvn.get(JAR, auth=("token", mvn.admin)).headers["cache-control"].startswith("private")
    assert "alloy_YOUR_TOKEN" in mvn.tc.get("/maven/central/", headers={"Authorization": f"Bearer {mvn.admin}"}).text
