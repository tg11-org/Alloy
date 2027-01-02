"""Shared caches (Cloudflare) must never keep what only some people may read."""

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.server import auth
from alloy.server.app import create_app
from alloy.server.cachecontrol import make_private

import test_apt
import test_cargo
import test_conda
import test_docker_hosted
import test_github
import test_go
import test_hf
import test_maven
import test_npm
import test_nuget
import test_pypi
import test_snap
from conftest import upload
from test_accounts import ISSUER, FakeProvider, sign_in

GH = "/github/github/Example-Org/tool"
PUBLIC_YEAR = "public, max-age=31536000, immutable"


@pytest.fixture
def every(env):
    """One repository per format with something in it; env.admin_web is a signed-in site admin, env.guest nobody."""
    ups = {"hub.example": test_hf.Hub(), "cdn.example": None, "gh.example": test_github.GitHub()}
    ups["cdn.example"] = ups["hub.example"]
    ups["api.example"] = ups["objects.example"] = ups["gh.example"]
    ups["go.example"], ups["maven.example"] = test_go.Upstream(), test_maven.Upstream()
    ups["conda.example"] = test_conda.Upstream()
    snap_up, apt_up = test_snap.Store(), test_apt.Upstream()

    def handler(request):
        if request.url.path == "/librepcb_77.snap":
            return snap_up.handler(request)
        up = ups.get(request.url.host) or (snap_up if "snap" in request.url.host else apt_up)
        return up.handler(request)

    a = env.cfg.accounts
    a.issuer, a.client_id, a.client_secret, a.admin_subjects = ISSUER, "alloy", "s3cret", ["u-123"]
    env.idp = FakeProvider()
    env.idp.claims = {"sub": "u-123", "preferred_username": "gage"}
    make = env.repo.create_repository
    make("tg11", "hosted", "apt")
    make("python", "hosted", "pypi")
    make("js", "hosted", "npm")
    make("crates", "hosted", "cargo")
    make("win", "hosted", "nuget")
    make("images", "hosted", "docker")
    make("ubuntu", "proxy", "apt", config={"upstream": "https://archive.example/ubuntu"})
    make("huggingface", "proxy", "hf", config={"upstream": "https://hub.example"})
    make("snapcraft", "proxy", "snap", config={"upstream": "https://snap.example"})
    make("github", "proxy", "github", config={"upstream": "https://gh.example", "api_upstream": "https://api.example"})
    make("golang", "proxy", "go", config={"upstream": "https://go.example"})
    make("central", "proxy", "maven", config={"upstream": "https://maven.example/m2"})
    make("conda-forge", "proxy", "conda", config={"upstream": "https://conda.example/cf"})
    env.repo.apt.generate_key("Alloy test")
    env.app = create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(handler),
                         oidc_transport=httpx.MockTransport(env.idp.handler))
    env.guest = TestClient(env.app, follow_redirects=False)
    env.admin_web = TestClient(env.app, follow_redirects=False)
    sign_in(env, env.admin_web)
    with env.repo.db.connect() as conn:
        t = auth.create_token(conn, "all", ["publish:*"])
    assert upload(env.guest, env.admin, "demo-raw", "1.0", {"demo.zip": b"z"}, repository="raw",
                  channel="stable").status_code == 201
    assert test_pypi.twine(env.guest, t, "python", "demo_pkg-1.0.tar.gz", b"sdist").status_code == 200
    assert test_pypi.twine(env.guest, t, "python", "demo_pkg-1.0-py3-none-any.whl", test_pypi.wheel()).status_code == 200
    assert env.guest.put("/npm/js/demo-pkg", json=test_npm.publish_doc(), headers=test_npm.bearer(t)).status_code == 200
    assert env.guest.put(test_cargo.NEW, content=test_cargo.body(), headers=test_cargo.tok(t)).status_code == 200
    assert test_nuget.push(env, token=t).status_code == 201
    test_docker_hosted.push(env.guest, t, name="images/team/demo")
    return env


def set_visibility(env, visibility, *names):
    with env.repo.db.connect() as conn:
        for n in names:
            assert conn.execute("UPDATE repositories SET visibility=? WHERE name=?", (visibility, n)).rowcount == 1


# (repository, path, Cache-Control while the repository is public; None = not set)
CONTENT = [
    ("raw", "/files/demo-raw/1.0/demo.zip", PUBLIC_YEAR),
    ("raw", "/v1/metadata/packages/demo-raw.json", "public, max-age=30"),
    ("raw", "/v1/metadata/packages/demo-raw/1.json", "public, max-age=86400"),
    ("raw", "/v1/demo-raw/stable/latest", "public, max-age=30"),
    ("python", "/pypi/python/simple/", "public, max-age=60"),
    ("python", "/pypi/python/simple/demo-pkg/", "public, max-age=60"),
    ("python", "/pypi/python/simple/demo-pkg", None),
    ("python", "/pypi/python/packages/demo-pkg/demo_pkg-1.0.tar.gz", PUBLIC_YEAR),
    ("python", "/pypi/python/packages/demo-pkg/demo_pkg-1.0-py3-none-any.whl.metadata", PUBLIC_YEAR),
    ("js", "/npm/js/demo-pkg", "public, max-age=60"),
    ("js", "/npm/js/demo-pkg/1.0.0", None),
    ("js", "/npm/js/-/v1/search?text=demo", None),
    ("js", "/npm/js/-/package/demo-pkg/dist-tags", None),
    ("js", "/npm/js/demo-pkg/-/demo-pkg-1.0.0.tgz", PUBLIC_YEAR),
    ("crates", "/cargo/crates/config.json", "public, no-cache"),
    ("crates", "/cargo/crates/de/mo/demo-crate", "public, no-cache"),
    ("crates", "/cargo/crates/api/v1/crates?q=demo", None),
    ("crates", "/cargo/crates/crates/demo-crate/1.0.0/download", PUBLIC_YEAR),
    ("win", "/nuget/win/v3/index.json", "public, no-cache"),
    ("win", "/nuget/win/v3/registration/demo.tool/index.json", "public, no-cache"),
    ("win", "/nuget/win/v2/FindPackagesById()?id='demo.tool'", "public, no-cache"),
    ("win", "/nuget/win/v3/flat/demo.tool/1.0.0/demo.tool.1.0.0.nupkg", PUBLIC_YEAR),
    ("win", "/nuget/win/v2/package/Demo.Tool/1.0.0", PUBLIC_YEAR),
    ("huggingface", "/hf/huggingface/org/tiny/resolve/main/small.bin", None),
    ("huggingface", "/hf/huggingface/api/models/org/tiny", None),
    ("snapcraft", "/snap/snapcraft/info/librepcb", "public, max-age=60"),
    ("snapcraft", "/snap/snapcraft/resolve/librepcb", None),
    ("snapcraft", f"/snap/snapcraft/download/{test_snap.SNAP_ID}_77.snap", None),
    ("ubuntu", "/apt/ubuntu/pool/main/h/hello/hello_2.10-3_amd64.deb", None),
    ("ubuntu", "/apt/ubuntu/dists/noble/InRelease", None),
    ("github", GH + "/releases/download/v1.0/huge.bin", None),
    ("github", GH + "/releases/latest/download/tool.zip", "public, max-age=60"),
    ("github", "/github/github/api/repos/Example-Org/tool/releases/latest", None),
    ("golang", f"/go/golang/{test_go.MOD}/@v/list", "public, no-cache"),
    ("golang", f"/go/golang/{test_go.MOD}/@v/v1.1.0.mod", PUBLIC_YEAR),
    ("golang", f"/go/golang/{test_go.MOD}/@v/v1.1.0.zip", PUBLIC_YEAR),
    ("central", f"/maven/central/{test_maven.DIR}/maven-metadata.xml", "public, no-cache"),
    ("central", f"/maven/central/{test_maven.JAR}", PUBLIC_YEAR),
    ("conda-forge", f"/conda/conda-forge/{test_conda.PKG}", "public, max-age=86400"),
    ("conda-forge", f"/conda/conda-forge/{test_conda.SHARDS}", "public, no-cache"),
    ("conda-forge", f"/conda/conda-forge/linux-64/{test_conda.SHA}.msgpack.zst", PUBLIC_YEAR),
    ("images", "/v2/images/team/demo/manifests/1.0", "public, no-cache"),
    ("images", "/v2/images/team/demo/tags/list", None),
    ("images", f"/v2/images/team/demo/blobs/{test_docker_hosted.sha(test_docker_hosted.LAYER)}", PUBLIC_YEAR),
]


@pytest.mark.parametrize("name", sorted({c[0] for c in CONTENT}))
def test_private_content_is_never_public(every, name):
    paths = [(p, cc) for n, p, cc in CONTENT if n == name]
    for path, cc in paths:
        r = every.guest.get(path)
        assert r.status_code < 400, (path, r.text)
        assert r.headers.get("cache-control") == cc, path
    set_visibility(every, "private", name)
    for path, cc in paths:
        for method in ("GET", "HEAD"):
            r = every.guest.request(method, path)
            assert r.status_code in (401, 404) and r.headers["cache-control"] == "no-store", path
    who = every.guest if name in ("raw", "python", "js", "crates", "win", "images") else every.admin_web
    h = {"Authorization": f"Bearer {every.admin}"} if who is every.guest else {}
    for path, cc in paths:
        for method in ("GET", "HEAD"):
            r = who.request(method, path, headers=h)
            assert r.status_code < 400, (path, r.text)
            assert r.headers["cache-control"].startswith("private"), (path, r.headers)
            assert "public" not in r.headers["cache-control"]
        if cc and "max-age" in cc:  # the client itself may still keep it as long as before
            assert cc.partition("max-age")[2] in r.headers["cache-control"]


def test_apt_and_cached_downloads(every, tmp_path):
    deb = test_apt.make_deb(tmp_path, "alloy-hello", "1.0-1")
    r = test_apt.apt_upload(every.guest, every.admin, "tg11", "stable", deb)
    assert r.status_code == 201, r.text
    paths = {"/apt/tg11/dists/stable/main/binary-amd64/Packages.gz": "public, max-age=60",
             "/apt/tg11/dists/stable/InRelease": "public, max-age=60",
             "/apt/tg11/pool/main/a/alloy-hello/alloy-hello_1.0-1_amd64.deb": PUBLIC_YEAR,
             GH + "/releases/download/v1.0/tool.zip": "public, max-age=86400",
             GH + "/archive/refs/tags/v1.0.tar.gz": "public, max-age=86400"}
    for path, cc in paths.items():
        every.guest.get(path)  # a proxied file's first answer streams through; the second comes from Alloy's cache
        assert every.guest.get(path).headers["cache-control"] == cc, path
    set_visibility(every, "private", "tg11", "github")
    for path in paths:
        assert every.guest.get(path).headers["cache-control"] == "no-store"
        assert every.admin_web.get(path).headers["cache-control"].startswith("private, max-age="), path
    # keys belong to no repository
    assert every.guest.get("/apt/keys/alloy.asc").headers["cache-control"] == "public, max-age=300"


def test_group_with_a_private_member(every):
    """What a group answers depends on which members the asker may read, so nothing from it may be shared."""
    every.repo.create_repository("pip", "group", "pypi", config={"members": ["python"]})
    path = "/pypi/pip/packages/demo-pkg/demo_pkg-1.0.tar.gz"
    assert every.guest.get(path).headers["cache-control"] == PUBLIC_YEAR
    set_visibility(every, "private", "python")
    h = {"Authorization": f"Bearer {every.admin}"}
    assert every.guest.get(path, headers=h).headers["cache-control"] == "private, max-age=31536000, immutable"
    assert every.guest.get(path).headers["cache-control"] == "no-store"
    # the group's own answer to a guest too: it would hide the private member from people who may read it
    assert every.guest.get("/pypi/pip/simple/").headers["cache-control"] == "private, max-age=60"


def test_hub_token_makes_the_answer_private(every):
    path = "/hf/huggingface/api/models/org/gated"
    r = every.guest.get(path, headers={"Authorization": "Bearer hf_x"})
    assert r.status_code == 200 and r.headers["cache-control"] == "private, no-cache"


def test_pages_errors_and_open_files(every):
    for path in ("/", "/browse/", "/browse/raw/", "/packages/demo-raw", "/pypi/python/", "/browse/raw/?format=json"):
        for who in (every.guest, every.admin_web):
            assert who.get(path).headers["cache-control"] == "private, no-cache", path
    assert every.guest.get("/browse/raw/nope.zip").headers["cache-control"] == "no-store"
    assert every.guest.get("/files/nope/1.0/x.zip").headers["cache-control"] == "no-store"
    assert every.admin_web.get("/admin").headers["cache-control"] == "no-store"
    assert "cache-control" not in every.guest.get("/static/logo.svg").headers  # stays cacheable
    for path in ("/v1/metadata/root.json", "/v1/metadata/1.root.json", "/v1/metadata/timestamp.json"):
        assert every.guest.get(path).headers["cache-control"].startswith("public"), path


def test_make_private():
    assert make_private(None) == make_private("") == "private, no-cache"
    assert make_private("public, max-age=60") == "private, max-age=60"
    assert make_private("Public, s-maxage=9, max-age=5, immutable") == "private, max-age=5, immutable"
    assert make_private("max-age=60") == "private, max-age=60"
    assert make_private("no-store") == "no-store"
