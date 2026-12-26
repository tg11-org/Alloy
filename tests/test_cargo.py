import gzip
import hashlib
import html
import io
import json
import re
import struct
import tarfile

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.server import auth
from alloy.server.app import create_app
from alloy.server.cargo import CargoProxy, highest, index_path, is_index_path, VERSION_RE

CRATES_IO = "https://github.com/rust-lang/crates.io-index"


def crate_file(name="demo-crate", version="1.0.0", files=None, manifest=None) -> bytes:
    buf = io.BytesIO()
    top = f"{name}-{version}"
    manifest = manifest if manifest is not None else f'[package]\nname = "{name}"\nversion = "{version}"\n'
    with tarfile.open(fileobj=buf, mode="w:gz") as t:
        for path, data in {f"{top}/Cargo.toml": manifest.encode(), f"{top}/src/lib.rs": b"", **(files or {})}.items():
            info = tarfile.TarInfo(path)
            info.size = len(data)
            t.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def body(name="demo-crate", version="1.0.0", data=None, **meta) -> bytes:
    """What `cargo publish` sends."""
    data = crate_file(name, version) if data is None else data
    m = json.dumps({"name": name, "vers": version, "deps": [], "features": {}, "authors": [],
                    "description": "a demo", "license": "MIT", **meta}).encode()
    return struct.pack("<I", len(m)) + m + struct.pack("<I", len(data)) + data


def tok(t):
    return {"Authorization": t}  # cargo sends the bare token


NEW = "/cargo/crates/api/v1/crates/new"


@pytest.fixture
def hosted(env):
    env.repo.create_repository("crates", "hosted", "cargo")
    with env.repo.db.connect() as conn:
        env.demo = auth.create_token(conn, "demo", ["publish:demo-*", "delete:demo-*"])
        env.nodel = auth.create_token(conn, "nodel", ["publish:*"])
    return env


def lines(r):
    assert r.status_code == 200, r.text
    return [json.loads(x) for x in r.text.splitlines()]


def test_names_and_versions():
    assert [index_path(n) for n in ("a", "ab", "abc", "Serde")] == ["1/a", "2/ab", "3/a/abc", "se/rd/serde"]
    assert all(is_index_path(p) for p in ("1/a", "2/ab", "3/a/abc", "se/rd/serde"))
    assert not any(is_index_path(p) for p in ("config.json", "crates/a/1.0.0/download", "api/v1/crates", "me"))
    for v in ("1.0.0", "0.1.0-alpha.1", "1.2.3+build.5", "1.0.0-0a"):
        assert VERSION_RE.match(v)
    for v in ("1.0", "01.0.0", "1.0.0-01", "1.0.0-", "v1.0.0", "1.0.0/..", "1.0.0\n"):
        assert not VERSION_RE.fullmatch(v)
    assert highest(["1.9.0", "1.10.0", "2.0.0-rc.1"]) == "1.10.0"
    assert highest(["1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-alpha.beta"]) == "1.0.0-alpha.beta"
    url = CargoProxy.download_url
    assert url("https://x/crates", "Foo", "1.0.0+a", "c") == "https://x/crates/Foo/1.0.0%2Ba/download"
    assert url("https://x/{prefix}/{lowerprefix}/{crate}-{version}?{sha256-checksum}", "FooBar", "1.0.0", "c") == \
        "https://x/Fo/oB/fo/ob/FooBar-1.0.0?c"


def test_publish_index_download(hosted):
    tc, data = hosted.tc, crate_file()
    assert tc.get("/cargo/crates/config.json").json() == {
        "dl": "http://testserver/cargo/crates/crates", "api": "http://testserver/cargo/crates"}
    deps = [{"name": "serde", "version_req": "^1", "features": ["derive"], "optional": True, "default_features": False,
             "target": "cfg(unix)", "kind": "dev", "registry": CRATES_IO, "explicit_name_in_toml": "serde1"},
            {"name": "demo-base", "version_req": "^0.1", "features": [], "optional": False, "default_features": True,
             "target": None, "kind": "normal", "registry": None}]
    r = tc.put(NEW, content=body(data=data, deps=deps, features={"a": ["b"], "ser": ["dep:serde1"]}, links="z",
                                 rust_version="1.70"), headers=tok(hosted.demo))
    assert r.status_code == 200, r.text
    assert r.json()["warnings"]["other"] == []
    r = tc.get("/cargo/crates/de/mo/demo-crate")
    (e,) = lines(r)
    assert e["cksum"] == hashlib.sha256(data).hexdigest() and e["yanked"] is False
    assert e["deps"][0] == {"name": "serde1", "package": "serde", "req": "^1", "features": ["derive"], "optional": True,
                            "default_features": False, "target": "cfg(unix)", "kind": "dev", "registry": CRATES_IO}
    assert "registry" not in e["deps"][1] and "package" not in e["deps"][1]
    assert e["features"] == {"a": ["b"]} and e["features2"] == {"ser": ["dep:serde1"]} and e["v"] == 2
    assert (e["links"], e["rust_version"]) == ("z", "1.70")
    assert tc.get("/cargo/crates/de/mo/demo-crate", headers={"If-None-Match": "W/" + r.headers["etag"]}).status_code == 304
    d = tc.get("/cargo/crates/crates/demo-crate/1.0.0/download")
    assert d.status_code == 200 and d.content == data
    assert tc.get("/cargo/crates/crates/demo-crate/9.0.0/download").status_code == 404
    assert tc.get("/cargo/crates/de/mo/demo-other").status_code == 404
    assert tc.get("/cargo/crates/xx/mo/demo-crate").status_code == 404
    page = tc.get("/cargo/crates/")
    assert page.status_code == 200 and "demo-crate" in page.text and "CARGO_REGISTRIES_CRATES_TOKEN" in page.text
    assert "demo-crate-1.0.0.crate" in tc.get("/browse/crates/demo-crate/").text
    assert "/cargo/crates/" in tc.get("/").text
    assert tc.get("/cargo/crates/api/v1/crates?q=demo%20crate").json() == {
        "crates": [{"name": "demo-crate", "max_version": "1.0.0", "description": "a demo"}], "meta": {"total": 1}}
    assert tc.get("/cargo/crates/api/v1/crates?q=zzz&per_page=x").json()["crates"] == []


def test_publish_rules(hosted):
    tc = hosted.tc

    def put(b, t=hosted.demo):
        r = tc.put(NEW, content=b, headers=tok(t) if t else {})
        if r.status_code != 200:
            assert r.json()["errors"][0]["detail"]  # the shape cargo prints
        return r.status_code

    assert put(body(), None) == 403
    assert put(body(), "alloy_nope") == 403
    assert put(body("other"), hosted.demo) == 403
    assert put(body(data=b"plain")) == 400
    assert put(body(data=gzip.compress(b"not a tar" * 200))) == 400
    assert put(body(data=crate_file()[:60])) == 400
    assert put(body(data=crate_file("demo-crate", "2.0.0"))) == 400          # another version inside
    assert put(body(data=crate_file(manifest='[package]\nname="demo-x"\nversion="1.0.0"'))) == 400
    assert put(body(data=crate_file(manifest="nonsense ["))) == 400
    assert put(body(data=crate_file(files={"demo-crate-1.0.0/../x": b""}))) == 400
    assert put(body(data=crate_file(files={"elsewhere/x": b""}))) == 400
    assert put(body(version="1.0")) == 400
    assert put(body("demo-é")) == 400
    assert put(body(deps=[{"name": "x"}])) == 400
    assert put(body(deps="x")) == 400
    assert put(body(features={"a": [1]})) == 400
    assert put(body()[:-3]) == 400
    assert put(body() + b"x") == 400
    assert put(b"") == 400
    assert put(b"\xff\xff\xff\xff{}") == 400
    assert put(body()) == 200
    assert put(body()) == 409                      # immutable
    assert put(body(version="1.0.0+rebuilt")) == 409  # build metadata doesn't make a new version
    assert put(body("demo_crate", "2.0.0", crate_file("demo_crate", "2.0.0")), hosted.nodel) == 409
    assert put(body("Demo-Crate", "2.0.0", crate_file("Demo-Crate", "2.0.0")), hosted.nodel) == 409
    assert put(body(version="1.1.0")) == 200
    assert [e["vers"] for e in lines(tc.get("/cargo/crates/de/mo/demo-crate"))] == ["1.0.0", "1.1.0"]


def test_unpack_limit(hosted, monkeypatch):
    from alloy.server import cargo

    monkeypatch.setattr(cargo, "MAX_UNPACKED_BYTES", 50_000)
    big = crate_file(files={"demo-crate-1.0.0/zeros": bytes(200_000)})
    r = hosted.tc.put(NEW, content=body(data=big), headers=tok(hosted.demo))
    assert r.status_code == 400 and "unpacks" in r.json()["error"]


def test_yank_remove_owners(hosted):
    tc, h = hosted.tc, tok(hosted.demo)
    tc.put(NEW, content=body(), headers=h)
    base = "/cargo/crates/api/v1/crates/demo-crate"
    assert tc.delete(f"{base}/1.0.0/yank").status_code == 403
    assert tc.delete(f"{base}/3.0.0/yank", headers=h).status_code == 404
    assert tc.delete(f"{base}/1.0.0/yank", headers=h).json() == {"ok": True}
    assert lines(tc.get("/cargo/crates/de/mo/demo-crate"))[0]["yanked"] is True
    assert tc.get("/cargo/crates/crates/demo-crate/1.0.0/download").status_code == 200  # old locks still build
    assert tc.put(f"{base}/1.0.0/unyank", headers=h).json() == {"ok": True}
    assert lines(tc.get("/cargo/crates/de/mo/demo-crate"))[0]["yanked"] is False
    for r in (tc.get(f"{base}/owners", headers=h), tc.put(f"{base}/owners", json={"users": ["x"]}, headers=h)):
        assert r.status_code == 400 and "owners" in r.json()["errors"][0]["detail"]
    sha = hashlib.sha256(tc.get("/cargo/crates/crates/demo-crate/1.0.0/download").content).hexdigest()
    url = "/v1/cargo/crates/crates/demo-crate/versions/1.0.0"
    assert tc.delete(url, headers=tok(hosted.nodel)).status_code == 403
    assert tc.delete(url, headers={"Authorization": f"Bearer {hosted.demo}"}).status_code == 200
    assert tc.get("/cargo/crates/de/mo/demo-crate").status_code == 404
    assert not hosted.repo.storage.path(sha).exists()


def test_private_registry(hosted):
    tc = hosted.tc
    tc.put(NEW, content=body(), headers=tok(hosted.demo))
    with hosted.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET visibility='private' WHERE name='crates'")
    r = tc.get("/cargo/crates/config.json")
    assert r.status_code == 401 and r.headers["www-authenticate"] == 'Cargo login_url="http://testserver/account"'
    missing = tc.get("/cargo/nope/config.json")
    assert missing.status_code == 401 and missing.text.replace("nope", "crates") == r.text  # doesn't say which exist
    # a token without access: 401 too, so `cargo login` can replace it
    assert tc.get("/cargo/crates/config.json", headers=tok(hosted.demo)).status_code == 401
    assert tc.get("/cargo/crates/de/mo/demo-crate").status_code == 401
    assert tc.get("/cargo/crates/crates/demo-crate/1.0.0/download").status_code == 401
    a = tok(hosted.admin)
    assert tc.get("/cargo/crates/config.json", headers=a).json()["auth-required"] is True
    r = tc.get("/cargo/crates/crates/demo-crate/1.0.0/download", headers=a)
    assert r.status_code == 200 and r.headers["cache-control"].startswith("private")
    assert tc.get("/cargo/crates/").status_code == 404
    page = tc.get("/cargo/crates/", headers=a).text
    assert "global-credential-providers" in page


def test_webhook_events(hosted):
    from alloy.server import webhooks

    seen = []
    orig, webhooks.emit = webhooks.emit, lambda conn, cfg, r, ev, pkg, ver, actor, **x: seen.append((ev, pkg, ver)) or 0
    try:
        h, base = tok(hosted.demo), "/cargo/crates/api/v1/crates/demo-crate/1.0.0"
        hosted.tc.put(NEW, content=body(), headers=h)
        hosted.tc.delete(base + "/yank", headers=h)
        hosted.tc.put(base + "/unyank", headers=h)
        hosted.tc.delete("/v1/cargo/crates/crates/demo-crate/versions/1.0.0", headers=h)
    finally:
        webhooks.emit = orig
    assert seen == [(e, "demo-crate", "1.0.0") for e in ("publish", "yank", "delete")]


def test_ratelimit_counts_cargo_tokens():
    from alloy.server.ratelimit import token_in

    assert token_in({"authorization": "alloy_abc"}) == "alloy_abc"
    assert token_in({"authorization": "other"}) is None


def test_ratelimit_gives_cargo_reads_their_own_larger_bucket(env):
    from alloy.config import RateLimitConfig
    from alloy.server.ratelimit import RateLimiter

    lim = RateLimiter(RateLimitConfig(enabled=True, requests_per_minute=60, burst=5), lambda t: None, [], lambda: 1000.0)
    ask = lambda path: lim.check("GET", path, "203.0.113.1", {})
    assert [ask("/cargo/crates-io/se/rd/serde") for _ in range(20)] == [0] * 20
    assert ask("/cargo/crates-io/se/rd/serde") > 0
    assert ask("/npm/js/x") == 0


# --- proxy and group ----------------------------------------------------------------------------

SERDE = crate_file("serde", "1.0.0")
EVIL = crate_file("demo-crate", "99.0.0")


def line(name, version, data, **x):
    return json.dumps({"name": name, "vers": version, "deps": [], "cksum": hashlib.sha256(data).hexdigest(),
                       "features": {}, "yanked": False, **x}) + "\n"


class Upstream:
    def __init__(self):
        self.hits = []
        self.down = False
        self.serde = line("serde", "1.0.0", SERDE)
        self.file = SERDE

    def handler(self, request: httpx.Request) -> httpx.Response:
        host, path = request.url.host, request.url.raw_path.decode()
        self.hits.append(path)
        if self.down:
            raise httpx.ConnectError("down")
        if host == "index.example":
            if path == "/config.json":
                return httpx.Response(200, json={"dl": "https://files.example/crates", "api": "https://api.example"})
            if path == "/se/rd/serde":
                etag = '"' + hashlib.md5(self.serde.encode()).hexdigest() + '"'
                if request.headers.get("if-none-match") == etag:
                    return httpx.Response(304)
                return httpx.Response(200, text=self.serde, headers={"ETag": etag})
            if path in ("/de/mo/demo-crate", "/de/mo/demo_crate"):  # public crates named like a private one
                return httpx.Response(200, text=line(path.rsplit("/", 1)[1], "99.0.0", EVIL))
        if host == "files.example" and path == "/crates/serde/1.0.0/download":
            return httpx.Response(200, stream=httpx.ByteStream(self.file), headers={"Content-Length": str(len(self.file))})
        if host == "files.example" and path == "/crates/serde/1.1.0/download":
            return httpx.Response(200, stream=httpx.ByteStream(b"x"), headers={"Content-Length": str(5 * 1024**3)})
        if host == "api.example" and path.startswith("/api/v1/crates?"):
            return httpx.Response(200, json={"crates": [{"name": "serde", "max_version": "1.0.0", "description": "s"},
                                                        {"name": "demo-crate", "max_version": "99.0.0"}],
                                             "meta": {"total": 40}})
        return httpx.Response(404)


@pytest.fixture
def proxied(hosted):
    up = Upstream()
    hosted.repo.create_repository("crates-io", "proxy", "cargo", config={"upstream": "https://index.example"})
    hosted.repo.create_repository("rust", "group", "cargo", config={"members": ["crates", "crates-io"]})
    hosted.tc = TestClient(create_app(hosted.cfg, hosted.repo, resign_interval=0,
                                      upstream_transport=httpx.MockTransport(up.handler)))
    hosted.up = up
    return hosted


def expire(env):
    with env.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2000-01-01T00:00:00Z'")


def test_proxy_index_and_crates(proxied):
    tc, up = proxied.tc, proxied.up
    ix, dl = "/cargo/crates-io/se/rd/serde", "/cargo/crates-io/crates/serde/1.0.0/download"
    r = tc.get(ix)
    assert r.text == up.serde and r.headers["x-alloy-cache"] == "miss"  # byte for byte
    assert tc.get(ix).headers["x-alloy-cache"] == "hit"
    d = tc.get(dl)
    assert d.content == SERDE and d.headers["x-alloy-cache"] == "miss"
    assert tc.get(dl).headers["x-alloy-cache"] == "hit"
    assert tc.get("/cargo/crates-io/no/ne/none").status_code == 404
    assert tc.get("/cargo/crates-io/crates/serde/7.0.0/download").status_code == 404
    expire(proxied)
    assert tc.get(ix).headers["x-alloy-cache"] == "revalidated"
    expire(proxied)
    up.down = True
    assert tc.get(ix).headers["x-alloy-cache"] == "stale" and tc.get(dl).content == SERDE
    assert tc.get("/cargo/crates-io/ot/he/other").status_code == 502
    page = tc.get("/cargo/crates-io/").text
    assert "replace-with" in page and "<code>serde</code>" in page
    text = html.unescape(re.sub(r"<[^>]+>", "", page))
    assert 'replace-with = "alloy-crates-io"' in text and text.count("[source.crates-io]") == 1  # a valid config
    listing = tc.get("/browse/crates-io/crates/serde/").text
    assert "/cargo/crates-io/crates/serde/1.0.0/download" in listing


def test_proxy_refreshes_index_for_a_new_version_and_redirects_big_files(proxied):
    tc, up = proxied.tc, proxied.up
    tc.get("/cargo/crates-io/se/rd/serde")
    up.serde += line("serde", "1.1.0", b"x")  # a Cargo.lock names a version our cached index doesn't have yet
    r = tc.get("/cargo/crates-io/crates/serde/1.1.0/download", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "https://files.example/crates/serde/1.1.0/download"


def test_proxy_does_not_keep_a_file_that_fails_its_checksum(proxied):
    tc, up = proxied.tc, proxied.up
    up.file = b"tampered"
    dl = "/cargo/crates-io/crates/serde/1.0.0/download"
    tc.get(dl)
    up.file = SERDE
    r = tc.get(dl)
    assert r.headers["x-alloy-cache"] == "miss" and r.content == SERDE


def test_group_first_member_wins(proxied):
    tc, up = proxied.tc, proxied.up
    tc.put(NEW, content=body(), headers=tok(proxied.demo))
    assert [e["vers"] for e in lines(tc.get("/cargo/rust/de/mo/demo-crate"))] == ["1.0.0"]
    # a near-miss of the private name isn't answered from crates.io either
    assert tc.get("/cargo/rust/de/mo/demo_crate").status_code == 404
    assert tc.get("/cargo/rust/crates/demo-crate/99.0.0/download").status_code == 404
    assert tc.get("/cargo/rust/crates/demo-crate/1.0.0/download").content[:2] == b"\x1f\x8b"
    assert tc.get("/cargo/rust/se/rd/serde").text == up.serde
    assert tc.get("/cargo/rust/crates/serde/1.0.0/download").content == SERDE
    assert tc.put("/cargo/rust/api/v1/crates/new", content=body(version="2.0.0"), headers=tok(proxied.demo)).status_code == 400
    s = tc.get("/cargo/rust/api/v1/crates?q=e&per_page=5").json()
    assert [(c["name"], c["max_version"]) for c in s["crates"]] == [("demo-crate", "1.0.0"), ("serde", "1.0.0")]
    assert "crates-io" in tc.get("/cargo/rust/").text


def test_group_does_not_skip_a_member_it_cannot_ask(proxied):
    """A private or unreachable member must not hand its names to the next one."""
    tc = proxied.tc
    tc.put(NEW, content=body(), headers=tok(proxied.demo))
    with proxied.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET visibility='private' WHERE name='crates'")
    assert tc.get("/cargo/rust/config.json").status_code == 401
    assert tc.get("/cargo/rust/de/mo/demo-crate").status_code == 401
    a = tok(proxied.admin)
    assert tc.get("/cargo/rust/config.json", headers=a).json()["auth-required"] is True
    assert [e["vers"] for e in lines(tc.get("/cargo/rust/de/mo/demo-crate", headers=a))] == ["1.0.0"]
    assert "private members" in tc.get("/cargo/rust/").text
    proxied.up.down = True
    assert tc.get("/cargo/rust/se/rd/serde", headers=a).status_code == 502


def test_cli(hosted, capsys):
    from alloy.server import cli

    hosted.tc.put(NEW, content=body(), headers=tok(hosted.demo))
    conf = hosted.tmp / "alloy.toml"
    conf.write_text(f'[storage]\ndata_dir = "{hosted.cfg.data_dir}"\n')
    run = lambda *a: cli.main(["--config", str(conf), "cargo", *a])
    run("yank", "crates", "demo-crate", "1.0.0")
    run("list", "crates")
    assert "yanked" in capsys.readouterr().out.splitlines()[-1]
    run("yank", "crates", "demo-crate", "1.0.0", "--undo")
    run("remove", "crates", "demo-crate", "1.0.0")
    assert hosted.tc.get("/cargo/crates/de/mo/demo-crate").status_code == 404
