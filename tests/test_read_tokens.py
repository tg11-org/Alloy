"""Tokens with read:<glob> scopes: they download the packages they name from private repositories, and do nothing else."""

import base64
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.server import auth, personal
from alloy.server.apt import package_in_path
from alloy.server.app import create_app
from alloy.server.auth import Principal
from alloy.server.hf import repo_name

import test_apt
import test_cargo
import test_hf
import test_npm
import test_nuget
import test_pypi
import test_snap
from conftest import upload
from test_accounts import sign_in, site  # noqa: F401  (fixture)
from test_cachecontrol import CONTENT, every, set_visibility  # noqa: F401  (fixture)
from test_personal_tokens import csrf, make_token, owner, repo_id, run  # noqa: F401  (fixture)

GH = "/github/github/Example-Org/tool"


def basic(t):
    return {"Authorization": "Basic " + base64.b64encode(f"__token__:{t}".encode()).decode()}


def bearer(t):
    return {"Authorization": f"Bearer {t}"}


def server_token(env, *scopes):
    with env.repo.db.connect() as conn:
        return auth.create_token(conn, "t", list(scopes))


# --- the rules ---------------------------------------------------------------------------------

def test_scope_rules():
    r = Principal(1, "r", ["read:tg11-*"])
    assert r.read_only and r.limits_reads and r.may_read("tg11-tool") and not r.may_read("other")
    assert r.may_use_repo(1, "read") and not any(r.may_use_repo(1, a) for a in ("publish", "promote", "delete"))
    both = Principal(1, "b", ["read:tg11-*", "publish:my-app"])
    assert not both.read_only and both.limits_reads and both.may_read("my-app") and not both.allows("publish", "tg11-tool")
    assert not Principal(1, "p", ["publish:x"]).limits_reads and not Principal(1, "a", ["admin", "read:x"]).limits_reads
    # an owner's read token has the owner's role in the repository, and still can't manage it
    assert not Principal(1, "o", ["read:*"], "gage", {1: "owner"}).may_use_repo(1, "delete")
    assert Principal(1, "m", ["publish:*"], "bob", {1: "read"}).may_use_repo(1, "publish") is False


def test_names_in_paths():
    assert package_in_path("pool/main/h/hello/hello_2.10-3_amd64.deb") == "hello"
    assert package_in_path("dists/stable/main/binary-amd64/Packages.gz") is None
    assert package_in_path("dists/stable/extra/hello_1_amd64.deb") == "hello"
    assert repo_name("org/tiny/resolve/main/a.bin") == repo_name("api/models/org/tiny/tree/main") == "org/tiny"
    assert repo_name("datasets/org/data/resolve/main/a.bin") == "org/data"
    assert repo_name("api/models/org/tiny/xet-read-token/main") == "org/tiny" and repo_name("api/whoami-v2") is None


# --- every format ------------------------------------------------------------------------------

NAMES = {"raw": "demo-raw", "python": "demo-pkg", "js": "demo-pkg", "crates": "demo-crate", "win": "demo.tool",
         "huggingface": "org/tiny", "snapcraft": "librepcb", "ubuntu": "hello", "github": "example-org/tool",
         "golang": "example.com/example-org/tool", "central": "org.example/demo", "images": "team/demo",
         "conda-forge": "demo-pkg"}
# Lists and entry points: a token for other packages gets them too, without the names it may not read.
OPEN = {"/pypi/python/simple/", "/npm/js/-/v1/search?text=demo", "/cargo/crates/config.json",
        "/cargo/crates/api/v1/crates?q=demo", "/nuget/win/v3/index.json", "/apt/ubuntu/dists/noble/InRelease"}
# The index of a whole Conda channel, which clients need to solve an environment. Only its packages are limited.
WHOLE = {p for n, p, _ in CONTENT if n == "conda-forge" and p.endswith(".msgpack.zst")}


@pytest.mark.parametrize("name", sorted(NAMES))
def test_every_format(every, name):  # noqa: F811
    set_visibility(every, "private", *NAMES)
    good, wrong = server_token(every, f"read:{NAMES[name]}"), server_token(every, "read:something-else")
    paths = [p for n, p, _ in CONTENT if n == name]
    for path in paths:
        assert every.guest.get(path).status_code in (401, 404), path
        r = every.guest.get(path, headers=basic(wrong))
        if path in WHOLE:
            assert r.status_code == 200, path
        elif path in OPEN:
            assert r.status_code == 200 and "demo" not in r.text.lower().replace("text=demo", ""), path
        elif "FindPackagesById" in path:
            assert test_nuget.found(r) == []
        elif path.endswith("/simple/demo-pkg"):
            assert r.status_code == 301  # only adds the slash
        else:
            assert r.status_code == 404 and r.headers["cache-control"] == "no-store", (path, r.status_code)
    for path in paths:
        for h in (basic(good), bearer(good)):
            r = every.guest.get(path, headers=h)
            assert r.status_code < 400, (path, r.text)
            assert r.headers["cache-control"].startswith("private"), path
        if path in OPEN and name not in ("ubuntu",) and not path.endswith((".json",)):
            assert "demo" in r.text.lower(), path


@pytest.mark.parametrize("page", ["/pypi/python/", "/npm/js/", "/cargo/crates/", "/nuget/win/", "/github/github/",
                                  "/snap/snapcraft/", "/hf/huggingface/", "/apt/ubuntu/", "/go/golang/", "/maven/central/", "/conda/conda-forge/", "/docker/images/"])
def test_pages_list_everything_so_need_whole_access(every, page):  # noqa: F811
    set_visibility(every, "private", *NAMES)
    assert every.guest.get(page, headers=bearer(server_token(every, "read:demo-*"))).status_code == 404
    assert every.guest.get(page, headers=bearer(server_token(every, "read:*"))).status_code == 200


def test_missing_and_hidden_look_the_same(every):  # noqa: F811
    set_visibility(every, "private", *NAMES)
    h = basic(server_token(every, "read:something-else"))
    for there, not_there in (("/pypi/python/simple/demo-pkg/", "/pypi/python/simple/nope-pkg/"),
                             ("/npm/js/demo-pkg", "/npm/js/nope-pkg"),
                             ("/cargo/crates/de/mo/demo-crate", "/cargo/crates/no/pe/nope-crate"),
                             ("/nuget/win/v3/flat/demo.tool/index.json", "/nuget/win/v3/flat/nope.tool/index.json"),
                             ("/v1/demo-raw/stable/latest", "/v1/nope-raw/stable/latest")):
        a, b = every.guest.get(there, headers=h), every.guest.get(not_there, headers=h)
        assert (a.status_code, a.text.replace("demo", "nope")) == (404, b.text), there


def test_hosted_apt(every, tmp_path):  # noqa: F811
    debs = [test_apt.make_deb(tmp_path, n, "1.0-1") for n in ("alloy-hello", "secret-tool")]
    assert test_apt.apt_upload(every.guest, every.admin, "tg11", "stable", *debs).status_code == 201
    set_visibility(every, "private", "tg11")
    h = basic(server_token(every, "read:alloy-*"))
    get = lambda p, **kw: every.guest.get(f"/apt/tg11/{p}", **kw).status_code  # noqa: E731
    pool = "pool/main/{}/{}/{}_1.0-1_amd64.deb"
    hello, secret = (pool.format(n[0], n, n) for n in ("alloy-hello", "secret-tool"))
    assert get("dists/stable/InRelease") == get(hello) == 404
    assert get("dists/stable/InRelease", headers=h) == get(hello, headers=h) == 200
    assert get(secret, headers=h) == 404 and get(secret, headers=basic(every.admin)) == 200
    # the same through a group, which must not answer with less of a check
    every.repo.create_repository("deb", "group", "apt", config={"members": ["tg11", "ubuntu"]})
    assert every.guest.get(f"/apt/deb/{hello}", headers=h).status_code == 200
    assert every.guest.get(f"/apt/deb/{secret}", headers=h).status_code == 404


def test_snap_download_goes_by_the_name_behind_the_id(every):  # noqa: F811
    path = f"/snap/snapcraft/download/{test_snap.SNAP_ID}_77.snap"
    set_visibility(every, "private", "snapcraft")
    h = bearer(server_token(every, "read:librepcb"))
    assert every.guest.get(path, headers=h).status_code == 404  # an id nobody asked about yet
    assert every.guest.get("/snap/snapcraft/resolve/librepcb", headers=h).status_code == 200
    assert every.guest.get(path, headers=h).status_code == 200


def test_alloy_token_is_not_sent_to_hugging_face(every):  # noqa: F811
    hub = test_hf.Hub()
    app = create_app(every.cfg, every.repo, resign_interval=0, upstream_transport=httpx.MockTransport(hub.handler))
    tc = TestClient(app, follow_redirects=False)
    for h in (bearer(every.admin), basic(every.admin), bearer("alloy_revoked")):
        assert tc.get("/hf/huggingface/org/tiny/resolve/main/config.json", headers=h).status_code == 200
        assert tc.get("/hf/huggingface/api/models/org/tiny/xet-read-token/main", headers=h).status_code == 200
    assert hub.hits and not any("authorization" in x[4] for x in hub.hits)
    assert tc.get("/hf/huggingface/api/models/org/gated", headers=bearer("hf_x")).status_code == 200


# --- groups: a package that is hidden must not be replaced by a public one of the same name ---------

def test_pypi_group(env):
    up = test_pypi.Upstream()
    make = env.repo.create_repository
    make("python", "hosted", "pypi")
    make("pypi", "proxy", "pypi", config={"upstream": "https://index.example/simple", "files_upstream": "https://files.example"})
    make("pip", "group", "pypi", config={"members": ["python", "pypi"]})
    tc = TestClient(create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(up.handler)))
    assert test_pypi.twine(tc, server_token(env, "publish:*"), "python", "demo_pkg-1.0.tar.gz", b"ours").status_code == 200
    set_visibility(env, "private", "python")
    h = basic(server_token(env, "read:tg11-*"))
    assert tc.get("/pypi/pip/simple/demo-pkg/", headers=h).status_code == 404   # not PyPI's 9.9
    assert tc.get("/pypi/pip/packages/demo-pkg/demo_pkg-1.0.tar.gz", headers=h).status_code == 404
    assert tc.get("/pypi/pip/simple/requests/", headers=h).status_code == 200   # public packages still install
    # a private proxy: files are matched to their project through its index
    set_visibility(env, "private", "pypi", "pip")
    whl = "/pypi/pypi/files/packages/ab/cd/requests-2.0-py3-none-any.whl"
    for path in (whl, whl + ".metadata"):
        assert tc.get(path, headers=h).status_code == 404
        assert tc.get(path, headers=basic(server_token(env, "read:requests"))).status_code == 200
    big = "/pypi/pypi/files/packages/ee/ff/torch-2.0%2Bcpu-cp312-none-linux_x86_64.whl"
    assert tc.get(big, headers=basic(server_token(env, "read:torch")), follow_redirects=False).status_code == 302
    # a file name that starts like an allowed project isn't enough
    assert tc.get("/pypi/pypi/files/packages/ab/cd/torch-9.9-py3-none-any.whl",
                  headers=basic(server_token(env, "read:torch"))).status_code == 404


def test_npm_group(env):
    up = test_npm.Registry()
    make = env.repo.create_repository
    make("js", "hosted", "npm")
    make("npmjs", "proxy", "npm", config={"upstream": "https://reg.example"})
    make("npm", "group", "npm", config={"members": ["js", "npmjs"]})
    tc = TestClient(create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(up.handler)))
    pub = bearer(server_token(env, "publish:*"))
    assert tc.put("/npm/js/demo-pkg", json=test_npm.publish_doc(), headers=pub).status_code == 200
    set_visibility(env, "private", "js")
    h = bearer(server_token(env, "read:@tg11/*"))
    assert tc.get("/npm/npm/demo-pkg", headers=h).status_code == 404
    assert tc.get("/npm/npm/demo-pkg/-/demo-pkg-1.0.0.tgz", headers=h).status_code == 404
    assert tc.get("/npm/npm/left-pad/-/left-pad-1.3.0.tgz", headers=h).status_code == 200
    set_visibility(env, "private", "npmjs")
    for path in ("/npm/npm/left-pad", "/npm/npm/left-pad/-/left-pad-1.3.0.tgz"):
        assert tc.get(path, headers=h).status_code == 404
        assert tc.get(path, headers=bearer(server_token(env, "read:left-*"))).status_code == 200
    assert tc.get("/npm/npm/-/v1/search?text=", headers=h).json()["objects"] == []


def test_cargo_group(env):
    up = test_cargo.Upstream()
    make = env.repo.create_repository
    make("crates", "hosted", "cargo")
    make("crates-io", "proxy", "cargo", config={"upstream": "https://index.example"})
    make("rust", "group", "cargo", config={"members": ["crates", "crates-io"]})
    tc = TestClient(create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(up.handler)))
    pub = server_token(env, "publish:*")
    assert tc.put(test_cargo.NEW, content=test_cargo.body(), headers=test_cargo.tok(pub)).status_code == 200
    set_visibility(env, "private", "crates")
    h = test_cargo.tok(server_token(env, "read:tg11-*"))
    assert tc.get("/cargo/rust/config.json", headers=h).status_code == 200
    for path in ("de/mo/demo-crate", "crates/demo-crate/1.0.0/download", "crates/demo-crate/99.0.0/download",
                 "de/mo/demo_crate"):
        assert tc.get(f"/cargo/rust/{path}", headers=h).status_code == 404, path
    assert tc.get("/cargo/rust/se/rd/serde", headers=h).status_code == 200
    names = [c["name"] for c in tc.get("/cargo/rust/api/v1/crates?q=e", headers=h).json()["crates"]]
    assert names == ["serde"]  # neither the private demo-crate nor its public namesake


def test_nuget_group(env):
    up = test_nuget.Upstream()
    make = env.repo.create_repository
    make("win", "hosted", "nuget")
    make("nuget-org", "proxy", "nuget", config={"upstream": "https://nuget.example/v3/index.json"})
    make("chocolatey", "proxy", "nuget", config={"upstream": "https://choco.example/api/v2"})
    make("both", "group", "nuget", config={"members": ["win", "nuget-org", "chocolatey"]})
    env.tc = tc = TestClient(create_app(env.cfg, env.repo, resign_interval=0,
                                        upstream_transport=httpx.MockTransport(up.handler)))
    assert test_nuget.push(env, token=server_token(env, "publish:*")).status_code == 201
    set_visibility(env, "private", "win", "chocolatey")
    h, base = basic(server_token(env, "read:tg11.*")), "/nuget/both/"
    for path in ("v3/flat/demo.tool/index.json", "v3/flat/demo.tool/1.0.0/demo.tool.1.0.0.nupkg",
                 "v3/flat/demo.tool/1.0.0/demo.tool.nuspec", "v3/registration/demo.tool/index.json",
                 "v3/registration/demo.tool/1.0.0.json", "v3/autocomplete?id=demo.tool", "v2/package/Demo.Tool/1.0.0",
                 "v2/Packages(Id='Demo.Tool',Version='1.0.0')", "v2/package/git/2.1.0"):
        assert tc.get(base + path, headers=h).status_code == 404, path
        assert tc.get(base + path, headers=basic(env.admin)).status_code == 200, path
    assert test_nuget.found(tc.get(base + "v2/Packages()?$filter=Id eq 'Demo.Tool'", headers=h)) == []
    assert tc.get(base + test_nuget.NUPKG, headers=h).content == test_nuget.SERILOG  # public
    assert [x["id"] for x in tc.get(base + "v3/search?q=o", headers=h).json()["data"]] == ["Serilog"]
    assert test_nuget.found(tc.get(base + "v2/Search()?searchTerm='o'&$filter=IsLatestVersion", headers=h)) == [("Serilog", "3.0.0")]
    assert "Demo.Tool" not in tc.get(base + "v2/Packages()", headers=h).text


def test_hugging_face_group(env):
    hub = test_hf.Hub()
    make = env.repo.create_repository
    make("mine", "proxy", "hf", config={"upstream": "https://hub.example"})
    make("theirs", "proxy", "hf", config={"upstream": "https://hub.example"})
    make("models", "group", "hf", config={"members": ["mine", "theirs"]})
    tc = TestClient(create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(hub.handler)),
                    follow_redirects=False)
    set_visibility(env, "private", "mine")
    no, yes = (bearer(server_token(env, s)) for s in ("read:org/other", "read:org/*"))
    for path in ("org/tiny/resolve/main/small.bin", "api/models/org/tiny"):
        assert tc.get(f"/hf/models/{path}", headers=no).status_code == 404
        assert tc.get(f"/hf/models/{path}", headers=yes).status_code == 200
    assert tc.get("/hf/models/api/models/org/none", headers=no).status_code == 404


# --- read tokens change nothing ------------------------------------------------------------------

def test_writes_are_refused(every, tmp_path):  # noqa: F811
    admin = every.admin_web
    run(every, "repo", "set", "raw", "--owner", "gage")
    _, mine = make_token(every, admin, ["raw", "python", "js", "crates", "win", "tg11"], actions=("read",), days=0)
    tc = every.guest
    before = every.repo.db.connect().execute("SELECT count(*) FROM audit").fetchone()[0]
    deb = test_apt.make_deb(tmp_path, "alloy-hello", "1.0-1")
    for t in (mine, server_token(every, "read:*")):
        h = bearer(t)
        answers = [
            upload(tc, t, "demo-raw", "2.0", {"a": b"x"}),
            tc.put("/v1/packages/demo-raw/channels/stable", json={"version": "1.0"}, headers=h),
            tc.delete("/v1/packages/demo-raw/versions/1.0", headers=h),
            tc.post("/v1/uploads", headers=h),
            test_apt.apt_upload(tc, t, "tg11", "stable", deb),
            test_pypi.twine(tc, t, "python", "demo_pkg-2.0.tar.gz", b"x", version="2.0"),
            tc.delete("/v1/pypi/python/projects/demo-pkg/versions/1.0", headers=h),
            tc.put("/npm/js/demo-pkg", json=test_npm.publish_doc(version="2.0.0"), headers=h),
            tc.put("/npm/js/-/package/demo-pkg/dist-tags/beta", json="1.0.0", headers=h),
            tc.delete("/v1/npm/js/packages/demo-pkg/versions/1.0.0", headers=h),
            tc.put(test_cargo.NEW, content=test_cargo.body(version="2.0.0"), headers=h),
            tc.delete("/cargo/crates/api/v1/crates/demo-crate/1.0.0/yank", headers=h),
            tc.delete("/v1/cargo/crates/crates/demo-crate/versions/1.0.0", headers=h),
            test_nuget.push(every, version="2.0.0", token=t),
            tc.delete("/nuget/win/v2/package/Demo.Tool/1.0.0", headers={"X-NuGet-ApiKey": t}),
            tc.delete("/v1/nuget/win/packages/Demo.Tool/versions/1.0.0", headers={"X-NuGet-ApiKey": t}),
            tc.get("/v1/repositories/raw/webhooks", headers=h),
            tc.post("/v1/repositories/raw/webhooks", json={"url": "https://hooks.example/x", "events": ["publish"]}, headers=h),
            tc.get("/v1/ssh-keys", headers=h),
            tc.post("/v1/ssh-keys", json={"name": "x", "public_key": "ssh-ed25519 AAAA"}, headers=h),
        ]
        assert [r.status_code for r in answers] == [403] * len(answers), [r.text for r in answers if r.status_code != 403]
    made = every.repo.db.connect().execute("SELECT count(*) FROM audit").fetchone()[0]
    assert made == before
    # it can say what it is, and revoke itself
    assert tc.get("/v1/tokens/current", headers=bearer(mine)).json()["scopes"] == ["read:*"]
    assert tc.delete("/v1/tokens/current", headers=bearer(mine)).status_code == 200


# --- personal read tokens ------------------------------------------------------------------------

def test_member_with_read_makes_one(owner):  # noqa: F811
    up = lambda pkg, repo: upload(owner.tc, owner.admin, pkg, "1.0", {"f": b"x"}, repository=repo).status_code  # noqa: E731
    assert up("userpkg", "userpkg") == up("secret", "userpkg") == up("elsewhere", "other") == 201
    run(owner, "repo", "set", "userpkg", "--visibility", "private")
    run(owner, "repo", "set", "other", "--visibility", "private")
    bob = TestClient(owner.app, follow_redirects=False)
    owner.idp.claims = {"sub": "u-456", "preferred_username": "bob"}
    sign_in(owner, bob)
    assert make_token(owner, bob, ["userpkg"], actions=("read",))[0].status_code == 403  # not a member
    run(owner, "repo", "member", "userpkg", "bob", "read")
    assert "Private ones you can read" in bob.get("/account").text
    for actions in (("publish",), ("read", "publish")):
        r, token = make_token(owner, bob, ["userpkg"], actions=actions)
        assert r.status_code == 403 and token is None and "only has read" in r.text
    assert make_token(owner, bob, ["other"], actions=("read",))[0].status_code == 403

    _, token = make_token(owner, bob, ["userpkg"], actions=("read",), pattern="user*")
    guest = TestClient(owner.app)
    get = lambda pkg: guest.get(f"/files/{pkg}/1.0/f", headers=bearer(token)).status_code  # noqa: E731
    assert (get("userpkg"), get("secret"), get("elsewhere")) == (200, 404, 404)
    assert guest.get("/files/userpkg/1.0/f", headers=basic(token)).status_code == 200  # curl -u, .netrc
    # it follows bob's rights
    run(owner, "repo", "member", "userpkg", "bob", "write")
    assert upload(owner.tc, token, "userpkg", "2.0", {"f": b"x"}).status_code == 403
    run(owner, "repo", "member", "userpkg", "bob", "remove")
    assert get("userpkg") == 404


def test_choosing_a_group_includes_its_private_members(owner):  # noqa: F811
    make = owner.repo.create_repository
    make("python", "hosted", "pypi")
    make("hidden", "hosted", "pypi")
    make("pypi", "proxy", "pypi", config={"upstream": "https://index.example/simple"})
    make("pip", "group", "pypi", config={"members": ["python", "hidden", "pypi"]})
    for r in ("python", "pip"):
        run(owner, "repo", "set", r, "--owner", "gage", "--visibility", "private")
    run(owner, "repo", "set", "hidden", "--visibility", "private")
    r, token = make_token(owner, owner.web, ["pip"], actions=("read",))
    assert r.status_code == 200, r.text
    who = owner.tc.get("/v1/tokens/current", headers=bearer(token)).json()
    assert who["repositories"] == ["pip", "python"] and who["scopes"] == ["read:*"]  # not the one gage can't read


def test_patterns_with_a_slash(owner):  # noqa: F811
    r, token = make_token(owner, owner.web, ["userpkg"], actions=("read",), pattern="@tg11/*")
    assert token and "read:@tg11/*" in re.sub(r"&#\d+;", "", r.text)
    assert personal.PATTERN_RE.match("owner/name") and not personal.PATTERN_RE.match("a b")
