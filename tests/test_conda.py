import asyncio
import hashlib
import json
import threading

import httpx
import pytest
import zstandard
from fastapi.testclient import TestClient

from alloy.server import conda
from alloy.server.app import create_app

PKG = "linux-64/demo-pkg-1.0-h0_0.conda"
BODY = b"PK\x03\x04" + b"conda " * 1000
IMMUTABLE = "public, max-age=31536000, immutable"
SHARD = zstandard.compress(b"what there is of demo-pkg")
SHA = hashlib.sha256(SHARD).hexdigest()
ZST, PLAIN, SHARDS = (f"linux-64/{n}" for n in ("repodata.json.zst", "repodata.json", conda.SHARDS))


def mp(v) -> bytes:
    """As much MessagePack as a shard index needs."""
    if v is None:
        return b"\xc0"
    if isinstance(v, int):
        return b"\xcd" + v.to_bytes(2, "big")
    if isinstance(v, str):
        v = v.encode()
        return (bytes([0xA0 | len(v)]) if len(v) < 32 else b"\xd9" + bytes([len(v)])) + v
    if isinstance(v, bytes):
        return b"\xc4" + bytes([len(v)]) + v
    return b"\xde" + len(v).to_bytes(2, "big") + b"".join(mp(k) + mp(x) for k, x in v.items())


def shard_index(base="", shards="", last=False) -> bytes:
    info = {"info": {"base_url": base, "subdir": "linux-64", "n": 300, "none": None, "shards_base_url": shards}}
    files = {"shards": {"demo-pkg": bytes.fromhex(SHA), "other": b"\0" * 32}}
    return zstandard.compress(mp({"version": 1, **(files | info if last else info | files)}))


def repodata(base=None, n=2000) -> bytes:
    info = {"subdir": "linux-64"} | ({"base_url": base} if base is not None else {})
    return json.dumps({"info": info, "packages": {f"p{i}-1-0.tar.bz2": {"name": f"p{i}", "sha256": hashlib.sha256(
        str(i).encode()).hexdigest()} for i in range(n)}}).encode()


class Upstream:
    def __init__(self):
        self.hits = []
        self.down = False
        self.status = None
        self.validators = True
        self.files = {"/cf/" + k: v for k, v in {
            PKG: BODY, PLAIN: repodata(), ZST: zstandard.compress(repodata()), SHARDS: shard_index(),
            f"linux-64/{SHA}.msgpack.zst": SHARD, "channeldata.json": b"{}"}.items()}

    def handler(self, request):
        path = request.url.path if request.url.host == "conda.example" else str(request.url)
        self.hits.append((request.method, path.removeprefix("/cf/")))
        if self.down:
            raise httpx.ConnectError("down")
        if self.status:
            return httpx.Response(self.status, text="no")
        body = self.files.get(path)
        if body is None:
            return httpx.Response(404, html="<h1>404</h1>")
        h = {"Content-Length": str(len(body))}
        if self.validators:
            h |= {"ETag": f'"{hashlib.md5(body).hexdigest()}"', "Last-Modified": "Fri, 01 Jan 2027 10:00:00 GMT"}
            if request.headers.get("if-none-match") == h["ETag"]:
                return httpx.Response(304)
        return httpx.Response(200, stream=httpx.ByteStream(b"" if request.method == "HEAD" else body), headers=h)


@pytest.fixture
def cf(env):
    env.up = Upstream()
    env.repo.create_repository("cf", "proxy", "conda", config={"upstream": "https://conda.example/cf/"})
    env.app = create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(env.up.handler))
    env.tc = TestClient(env.app, follow_redirects=False)
    env.get = lambda p, **kw: env.tc.get("/conda/cf/" + p, **kw)
    return env


def expire(env):
    with env.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2020-01-01T00:00:00Z'")


def note(r):
    return r.headers["x-alloy-cache"]


@pytest.mark.parametrize("path", [PLAIN, ZST, SHARDS, "channeldata.json"])
def test_indexes_are_refreshed(cf, path):
    old = cf.up.files["/cf/" + path]
    for want in ("miss", "hit"):
        r = cf.get(path)
        assert (r.status_code, r.content, note(r)) == (200, old, want)
        assert r.headers["cache-control"] == "public, no-cache" and r.headers["last-modified"]
    etag = r.headers["etag"]
    for tag in (etag, "W/" + etag, f'"x", {etag}'):
        assert cf.get(path, headers={"If-None-Match": tag}).status_code == 304
    assert cf.get(path, headers={"If-None-Match": '"x"', "If-Modified-Since": r.headers["last-modified"]}).status_code == 200
    assert cf.get(path, headers={"If-Modified-Since": r.headers["last-modified"]}).status_code == 304
    expire(cf)
    assert note(cf.get(path)) == "revalidated"
    assert note(cf.get(path)) == "hit"
    new = {SHARDS: shard_index(last=True), ZST: zstandard.compress(repodata(n=5)), PLAIN: repodata(n=5)}.get(path, b"[]")
    cf.up.files["/cf/" + path] = new
    expire(cf)
    assert cf.get(path).content == new
    expire(cf)
    for cf.up.down, cf.up.status in ((True, None), (False, 500), (False, 429), (False, 403)):
        r = cf.get(path)
        assert (r.content, note(r)) == (new, "stale")


def test_client_that_has_the_new_index_already(cf):
    etag = f'"{hashlib.md5(cf.up.files["/cf/" + ZST]).hexdigest()}"'
    r = cf.get(ZST, headers={"If-None-Match": etag})
    assert (r.status_code, r.headers["etag"], note(r)) == (304, etag, "miss")


def test_packages(cf):
    for want in ("miss", "hit"):
        r = cf.get(PKG)
        assert (r.content, note(r), r.headers["cache-control"]) == (BODY, want, "public, max-age=86400")
    expire(cf)
    assert note(cf.get(PKG)) == "revalidated"
    expire(cf)
    cf.up.down = True
    assert note(cf.get(PKG)) == "stale"
    assert cf.get("linux-64/gone-1-0.conda").status_code == 502
    cf.up.down = False
    cf.up.files["/cf/" + PKG] = b"uploaded again"
    assert cf.get(PKG).content == b"uploaded again"
    expire(cf)
    del cf.up.files["/cf/" + PKG]  # taken out of the channel
    assert cf.get(PKG).status_code == 404
    cf.up.down = True
    assert cf.get(PKG).status_code == 502


def test_package_from_an_upstream_without_etags(cf):
    cf.up.validators = False
    cf.get(PKG)
    expire(cf)
    assert note(cf.get(PKG)) == "hit"


def test_shards_are_checked_and_kept(cf):
    path = f"linux-64/{SHA}.msgpack.zst"
    cf.up.files["/cf/" + path] = b"something else"
    with pytest.raises(ValueError, match="sha256"):  # a broken download for the client
        cf.get(path)
    cf.up.files["/cf/" + path] = SHARD
    assert note(cf.get(path)) == "miss"
    expire(cf)
    cf.up.down = True
    r = cf.get(path)
    assert (r.content, note(r), r.headers["cache-control"]) == (SHARD, "hit", IMMUTABLE)


def test_head_fetches_nothing(cf):
    """mamba and pixi ask that way which kinds of index there are; a whole one has tens of megabytes."""
    r = cf.tc.head("/conda/cf/" + ZST)
    assert r.status_code == 200 and r.content == b"" and r.headers["etag"]
    assert r.headers["content-length"] == str(len(cf.up.files["/cf/" + ZST]))
    assert cf.up.hits == [("HEAD", ZST)]
    assert note(cf.get(ZST)) == "miss"
    assert note(cf.tc.head("/conda/cf/" + ZST)) == "hit"
    assert cf.tc.head("/conda/cf/noarch/repodata.json.zst").status_code == 404


def test_missing_indexes_are_remembered(cf):
    path = "noarch/" + conda.SHARDS
    for _ in range(2):
        assert cf.get(path).status_code == 404
    assert cf.up.hits == [("GET", path)]
    expire(cf)
    cf.up.down = True
    assert cf.get(path).status_code == 404  # a 502 would stop the client
    assert cf.get("noarch/repodata.json").status_code == 502
    assert "missing" not in cf.tc.get("/browse/cf/?format=json").text
    cf.up.down = False
    cf.up.files["/cf/" + path] = shard_index()
    assert cf.get(path).status_code == 200
    assert cf.repo.db.connect().execute("SELECT count(*) FROM proxy_cache WHERE path LIKE 'missing/%'").fetchone()[0] == 0


def test_notes_of_missing_indexes_are_limited(cf, monkeypatch):
    monkeypatch.setattr(conda, "MAX_MISSING", 3)
    for i in range(6):
        assert cf.get(f"linux-{i}/repodata.json").status_code == 404
    assert cf.repo.db.connect().execute("SELECT count(*) FROM proxy_cache").fetchone()[0] == 3


def test_another_kind_of_index_while_the_upstream_is_down(cf):
    cf.get(SHARDS)
    cf.up.down = True
    assert cf.get(ZST).status_code == 404  # so that the client goes on to one that is here


def test_s3_says_403_for_what_it_lacks(cf):
    cf.up.status = 403
    assert cf.get(SHARDS).status_code == cf.get(ZST).status_code == 404
    assert cf.get(PLAIN).status_code == cf.get(PKG).status_code == 502
    cf.up.status = 429
    assert cf.get(PLAIN).status_code == 503


OTHER = "https://files.example/there"


def test_shard_index_that_names_other_places(cf):
    for last in (False, True):
        cf.up.files["/cf/" + SHARDS] = shard_index(OTHER, "./shards/", last)
        expire(cf)
        for _ in range(2):
            raw = zstandard.decompress(cf.get(SHARDS).content, max_output_size=10**6)
            assert raw == zstandard.decompress(shard_index(last=last), max_output_size=10**6)
    cf.up.files = {f"/cf/linux-64/shards/{SHA}.msgpack.zst": SHARD, f"{OTHER}/demo-pkg-1.0-h0_0.conda": BODY}
    assert cf.get(f"linux-64/{SHA}.msgpack.zst").content == SHARD
    assert cf.get(PKG).content == BODY


@pytest.mark.parametrize("packed", [False, True])
@pytest.mark.parametrize("n", [1, 2000])
def test_repodata_that_names_another_place(cf, packed, n):
    path = ZST if packed else PLAIN
    pack = zstandard.compress if packed else bytes
    cf.up.files["/cf/" + path] = pack(repodata(OTHER, n))
    for want in ("miss", "hit"):
        r = cf.get(path)
        assert note(r) == want
        body = zstandard.ZstdDecompressor().decompressobj().decompress(r.content) if packed else r.content
        assert json.loads(body) == json.loads(repodata(n=n))
    cf.up.files[f"{OTHER}/demo-pkg-1.0-h0_0.conda"] = BODY + b"!"
    assert cf.get(PKG).content == BODY + b"!"
    cf.up.files["/cf/" + path] = pack(repodata(n=n))  # and back again
    expire(cf)
    assert cf.get(path).status_code == 200
    assert cf.get(PKG).content == BODY


def test_packed_index_cut_short(cf):
    cf.up.files["/cf/" + ZST] = zstandard.compress(repodata(OTHER))[:-50]
    with pytest.raises(ValueError, match="middle"):
        cf.get(ZST)
    assert cf.repo.db.connect().execute("SELECT count(*) FROM proxy_cache").fetchone()[0] == 0


@pytest.mark.parametrize("info", [b'{"base_url":"x"}', b'{"a":1,"base_url":"x"}', b'{"base_url" : "x" , "a":1}'])
def test_take_base_url(info):
    head = b'{"info":' + info + b',"packages":{}}'
    out, base = conda.take_base_url(head)
    assert base == "x" and len(out) == len(head) and "base_url" not in json.loads(out)["info"]
    assert conda.take_base_url(b'{"packages":{},"info":' + info + b"}")[1] is None


@pytest.mark.parametrize("body", [b"", b"junk", zstandard.compress(b"\xc0"), zstandard.compress(mp({"info": {}})),
                                  zstandard.compress(mp({"info": {}, "shards": {}})[:-3]), zstandard.compress(b"\xc1" * 9),
                                  shard_index()[:-20]])
def test_broken_shard_index(cf, body):
    cf.up.files["/cf/" + SHARDS] = body
    assert cf.get(SHARDS).status_code == 502
    assert cf.repo.db.connect().execute("SELECT count(*) FROM proxy_cache").fetchone()[0] == 0


def test_one_refresh_at_a_time(cf):
    """Somebody who asks while an index is being fetched gets the copy Alloy has."""
    cf.get(ZST)
    expire(cf)
    started, go_on = threading.Event(), threading.Event()
    new = zstandard.compress(repodata(n=3000))

    class Slow(httpx.AsyncByteStream):
        async def __aiter__(self):
            yield new[:-10]
            started.set()
            await asyncio.to_thread(go_on.wait, 10)
            yield new[-10:]

    async def handler(request):
        return httpx.Response(200, stream=Slow(), headers={"ETag": '"new"'})

    app = create_app(cf.cfg, cf.repo, resign_interval=0, upstream_transport=httpx.MockTransport(handler))
    with TestClient(app) as tc:
        out = []
        t = threading.Thread(target=lambda: out.append(tc.get("/conda/cf/" + ZST)))
        t.start()
        try:
            assert started.wait(10)
            assert note(tc.get("/conda/cf/" + ZST)) == "updating"
        finally:
            go_on.set()
            t.join()
        assert out[0].content == new
        assert note(tc.get("/conda/cf/" + ZST)) == "hit"


@pytest.mark.parametrize("path", ["linux-64/", "linux-64/index.html", "linux-64/repodata.json.bz2", "linux-64/repodata.jlap",
                                  "linux-64/demo.conda", "linux-64/demo-pkg-1.0-h0_0.exe", "x/linux-64/repodata.json",
                                  "missing/linux-64/repodata.json", "repodata.json", "linux-64/a%2fb-1-0.conda",
                                  "%2e%2e/linux-64/repodata.json", "label/%2e%2e/linux-64/repodata.json", "linux-64/a%3Fb-1-0.conda"])
def test_nothing_else_is_fetched(cf, path):
    r = cf.tc.get(httpx.URL("http://testserver", raw_path=("/conda/cf/" + path).encode()))
    assert r.status_code == 404
    assert cf.up.hits == []


def test_labels_and_epochs(cf):
    cf.up.files["/cf/label/dev/noarch/a_b.c-1!2.0+x-py_0.tar.bz2"] = b"BZh"
    assert cf.get("label/dev/noarch/a_b.c-1%212.0%2Bx-py_0.tar.bz2").content == b"BZh"


def test_big_packages_redirect(cf):
    cf.cfg.conda_max_file_bytes = 100
    r = cf.get(PKG)
    assert r.status_code == 302 and r.headers["location"] == "https://conda.example/cf/" + PKG
    assert cf.get(PLAIN).status_code == 200  # indexes have their own limit


def test_pages(cf):
    cf.get(PKG)
    page = cf.tc.get("/conda/cf/").text
    assert "demo-pkg" in page and "http://testserver/conda/cf" in page and ".netrc" not in page
    files = cf.tc.get("/browse/cf/linux-64/?format=json").json()["entries"]
    assert cf.tc.get(files[0]["url"]).content == BODY


def test_private(cf):
    with cf.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET visibility='private' WHERE name='cf'")
    r = cf.get(PLAIN)
    assert r.status_code == 401 and r.headers["www-authenticate"].startswith("Basic")
    assert cf.tc.get("/conda/nope/" + PLAIN).status_code == 401
    for path in (PLAIN, PKG):
        assert cf.get(path, auth=("token", cf.admin)).headers["cache-control"].startswith("private")
    page = cf.tc.get("/conda/cf/", headers={"Authorization": f"Bearer {cf.admin}"}).text
    assert "machine testserver login token" in page
