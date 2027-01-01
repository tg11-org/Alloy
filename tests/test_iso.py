import asyncio
import contextlib
import hashlib
import json
import os

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.config import from_dict
from alloy.openpgp import SigningKey
from alloy.server import iso as iso_mod
from alloy.server.app import create_app
from alloy.server.apt import AptProxy
from alloy.server.iso import parse_range
from alloy.server.iso_sources import SOURCES, Listing, dirs, sums
from alloy.server.pgp_verify import load_keys
from alloy.server.service import AlloyError

ISO = os.urandom(300_000)
KEY, OTHER = SigningKey.generate("Test distribution"), SigningKey.generate("Somebody else")
SIGNATURES = (".gpg", ".sign", ".sig", ".asc")


def sha(b):
    return hashlib.sha256(b).hexdigest()


def sums_file(files):
    return "".join(f"{sha(b)} *{n}\n" for n, b in files.items()).encode()


def listing(*names):
    return ('<a href="../">../</a>' + "".join(f'<a href="{n}/">{n}/</a>' for n in names)).encode()


class Upstream:
    """Serves self.files by URL without scheme; self.gone answers 403, as releases.ubuntu.com does."""

    def __init__(self):
        self.files, self.gone, self.hits = {}, set(), []
        self.down = False
        self.cut_after = []      # for the next downloads: how many bytes arrive before the connection breaks
        self.resumes = True
        self.signer = KEY        # signs every file whose signature is asked for; None: there are no signatures
        self.gate = None         # an asyncio.Event a download waits for halfway

    def handler(self, request):
        url = f"{request.url.host}{request.url.path}"
        self.hits.append((request.method, url, request.headers.get("range")))
        if self.down:
            raise httpx.ConnectError("down")
        if url in self.gone:
            return httpx.Response(403, content=b"<h1>Forbidden</h1>")
        signed, ext = os.path.splitext(url)
        if url not in self.files and ext in SIGNATURES and signed in self.files and self.signer:
            return httpx.Response(200, text=self.signer.detached(self.files[signed]))
        if url not in self.files:
            return httpx.Response(404)
        body = self.files[url]
        if not url.endswith(".iso"):
            return httpx.Response(200, content=body)
        size, first, rng = len(body), 0, request.headers.get("range")
        h = {}
        if rng and self.resumes:
            first = int(rng.removeprefix("bytes=").rstrip("-"))
            h["Content-Range"] = f"bytes {first}-{size - 1}/{size}"
        h["Content-Length"] = str(size - first)
        if request.method == "HEAD":
            return httpx.Response(200, headers=h)
        cut = self.cut_after.pop(0) if self.cut_after else None

        async def stream():
            part = body[first:] if cut is None else body[first:first + cut]
            half = len(part) // 2
            yield part[:half]
            if self.gate is not None:
                await self.gate.wait()
            yield part[half:]
            if cut is not None:
                raise httpx.ReadError("reset")

        return httpx.Response(206 if "Content-Range" in h else 200, headers=h, content=stream())

    def downloads(self):
        return [h for h in self.hits if h[0] == "GET" and h[1].endswith(".iso")]


def ubuntu(up):
    """24.04's list as it was on 2026-12-28: oldest first, withdrawn point releases still in it."""
    root = "releases.ubuntu.com"
    noble = {f"ubuntu-{v}-desktop-amd64.iso": f"noble {v}".encode() for v in ("24.04.3", "24.04.4", "24.04.10")}
    noble["ubuntu-24.04.5.1-desktop-amd64.iso"] = ISO
    noble["ubuntu-24.04.5-live-server-amd64.iso"] = b"server"
    noble["ubuntu-24.04.5-wsl-amd64.wsl"] = b"wsl"
    del noble["ubuntu-24.04.10-desktop-amd64.iso"]
    resolute = {"ubuntu-26.04-desktop-amd64.iso": b"r0", "ubuntu-26.04.1-desktop-amd64.iso": b"r1" * 50_000}
    stonking = {"ubuntu-26.10-beta-desktop-amd64.iso": b"beta", "ubuntu-26.10-desktop-amd64.iso": b"s" * 90_000}
    up.files[root + "/"] = listing("22.04", "24.04", "24.04.3", "26.04", "26.10", "27.04", "noble")
    up.files[root + "/27.04/SHA256SUMS"] = sums_file({"ubuntu-27.04-beta-desktop-amd64.iso": b"b"})
    for series, files in (("24.04", noble), ("26.04", resolute), ("26.10", stonking)):
        up.files[f"{root}/{series}/SHA256SUMS"] = sums_file(files)
        for n, b in files.items():
            up.files[f"{root}/{series}/{n}"] = b
    up.gone |= {f"{root}/24.04/ubuntu-24.04.{n}-desktop-amd64.iso" for n in (3, 4)}


@pytest.fixture
def iso(env, monkeypatch):
    monkeypatch.setattr(iso_mod, "RETRY_SECONDS", 0)
    for src in SOURCES.values():
        monkeypatch.setattr(src, "signers", {KEY.fingerprint: "Test distribution"})
        monkeypatch.setitem(src.__dict__, "keys", load_keys(KEY.armored_certificate(), src.signers))
    env.up = Upstream()
    ubuntu(env.up)
    env.cfg.iso.min_free_bytes = 0
    env.repo.create_repository("iso", "proxy", "iso")
    app = create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(env.up.handler))
    env.proxy = app.state.iso
    env.app = app
    with TestClient(app) as env.tc:   # one event loop for all requests, as in the server
        yield env


NOBLE = "/iso/iso/ubuntu/ubuntu-24.04.5.1-desktop-amd64.iso"


# --- which image is newest -------------------------------------------------------------------

def test_newest_by_version_not_by_list_order(iso):
    r = iso.tc.get("/iso/iso/ubuntu/desktop/latest.iso?release=24.04", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == NOBLE
    assert r.headers["cache-control"] == "no-store" and r.headers["x-alloy-sha256"] == sha(ISO)
    j = iso.tc.get("/iso/iso/ubuntu/desktop/latest.json?release=24.04").json()
    assert j == {"distro": "ubuntu", "edition": "desktop", "arch": "amd64", "version": "24.04.5.1",
                 "file": "ubuntu-24.04.5.1-desktop-amd64.iso", "size": len(ISO), "sha256": sha(ISO),
                 "url": "http://testserver" + NOBLE, "cached": False,
                 "upstream_url": "https://releases.ubuntu.com/24.04/ubuntu-24.04.5.1-desktop-amd64.iso",
                 "signature": {"status": "verified", "signs": "checksums", "key": KEY.fingerprint, "signer": "Test distribution"}}
    r = iso.tc.get("/iso/iso/ubuntu/desktop/latest.iso.sha256?release=24.04")
    assert r.text == f"{sha(ISO)}  ubuntu-24.04.5.1-desktop-amd64.iso\n"
    assert iso.up.downloads() == []


def test_betas_are_skipped_and_lts(iso):
    def version(q=""):
        return iso.tc.get("/iso/iso/ubuntu/desktop/latest.json" + q).json()["version"]

    assert version() == "26.10"  # 27.04 only has a beta
    assert version("?release=lts") == "26.04.1"
    assert version("?release=26.04") == "26.04.1"


def test_withdrawn_images_are_passed_over(iso):
    iso.up.gone.add("releases.ubuntu.com/26.04/ubuntu-26.04.1-desktop-amd64.iso")
    assert iso.tc.get("/iso/iso/ubuntu/desktop/latest.json?release=26.04").json()["version"] == "26.04"
    r = iso.tc.get("/iso/iso/ubuntu/ubuntu-24.04.3-desktop-amd64.iso")  # what the project chat's download ran into
    assert r.status_code == 404 and "no longer has" in r.json()["error"]
    assert iso.tc.get("/iso/iso/ubuntu/desktop/latest.iso?release=24.04.3").status_code == 404


def test_upstream_trouble_never_makes_an_older_image_the_newest(iso):
    real = iso.up.handler
    iso.proxy._transport = httpx.MockTransport(
        lambda q: httpx.Response(500) if q.url.path.endswith("ubuntu-26.04.1-desktop-amd64.iso") else real(q))
    assert iso.tc.get("/iso/iso/ubuntu/desktop/latest.iso?release=26.04").status_code == 502


def test_another_mirror_may_answer(iso):
    real, tries = iso.up.handler, []

    def handler(q):
        if q.method == "HEAD" and not tries:
            tries.append(q)
            raise httpx.ConnectError("this mirror is down")
        return real(q)

    iso.proxy._transport = httpx.MockTransport(handler)
    assert iso.tc.get("/iso/iso/ubuntu/desktop/latest.json?release=24.04").json()["version"] == "24.04.5.1" and tries


@pytest.mark.parametrize("path", ["debian2/desktop/latest.iso", "ubuntu/kde/latest.iso", "ubuntu/desktop/latest.iso?arch=mips",
                                  "ubuntu/desktop/latest.iso?release=../x", "ubuntu/desktop/latest.iso?release=noble",
                                  "ubuntu/SHA256SUMS", "ubuntu/ubuntu-24.04.5-wsl-amd64.wsl", "ubuntu/ubuntu-19.04-desktop-amd64.iso",
                                  "mint/cinnamon/latest.iso?release=lts", "ubuntu/ubuntu-26.10-beta-desktop-amd64.iso"])
def test_nothing_else_is_reachable(iso, path):
    r = iso.tc.get("/iso/iso/" + path, follow_redirects=False)
    assert r.status_code == 404 and "error" in r.json()
    assert iso.up.downloads() == []


# --- downloads ---------------------------------------------------------------------------------

def test_download_is_cached_and_checked(iso):
    r = iso.tc.get("/iso/iso/ubuntu/desktop/latest.iso?release=24.04")
    assert r.status_code == 200 and r.content == ISO
    assert r.headers["x-alloy-cache"] == "miss" and r.headers["cache-control"] == "no-store"
    assert r.headers["content-length"] == str(len(ISO)) and r.headers["content-disposition"] == \
        'attachment; filename="ubuntu-24.04.5.1-desktop-amd64.iso"'  # the form curl -OJ reads
    r2 = iso.tc.get(NOBLE)
    assert r2.content == ISO and r2.headers["x-alloy-cache"] == "hit" and r2.headers["cache-control"] == "public, max-age=86400"
    assert r2.headers["etag"] == r.headers["etag"] == f'"{sha(ISO)}"'
    assert len(iso.up.downloads()) == 1
    assert not list((iso.cfg.cache_dir / "iso" / ".partial").iterdir())
    page = iso.tc.get("/iso/iso/").text
    assert "ubuntu-24.04.5.1-desktop-amd64.iso" in page and sha(ISO) in page and "Linux Mint" in page
    entry = iso.tc.get("/browse/iso/ubuntu/?format=json")
    assert NOBLE in entry.text
    assert "releases.ubuntu.com" in iso.tc.get("/third-party-services").text and "releases.ubuntu.com" in iso.tc.get("/").text


def test_cached_image_outlives_the_upstream(iso):
    iso.tc.get(NOBLE)
    iso.up.down = True
    iso.proxy.probes.clear()
    with iso.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2020-01-01T00:00:00Z'")
    assert iso.tc.get("/iso/iso/ubuntu/desktop/latest.iso?release=24.04").content == ISO
    assert iso.tc.get("/iso/iso/ubuntu/desktop/latest.json?release=26.04").status_code in (404, 502)
    iso.up.down = False
    iso.up.files["releases.ubuntu.com/24.04/SHA256SUMS"] = b""  # taken off the list: still here by name
    assert iso.tc.get(NOBLE).content == ISO


def test_wrong_file_never_completes(iso):
    iso.up.files["releases.ubuntu.com/24.04/ubuntu-24.04.5.1-desktop-amd64.iso"] = ISO[:-1] + b"?"
    got = b""
    with pytest.raises(Exception):
        with iso.tc.stream("GET", NOBLE) as r:
            assert r.status_code == 200
            for c in r.iter_raw():
                got += c
    assert len(got) < len(ISO)
    r = iso.tc.get(NOBLE)
    assert r.status_code == 502 and "SHA-256" in r.json()["error"]
    assert len(iso.up.downloads()) == 1
    assert not list((iso.cfg.cache_dir / "iso" / ".partial").iterdir())


@pytest.mark.parametrize("resumes", [True, False])
def test_broken_upstream_connections_are_continued(iso, resumes):
    iso.up.cut_after, iso.up.resumes = [70_000, 0, 100_000], resumes
    r = iso.tc.get(NOBLE)
    assert r.content == ISO
    assert [h[2] for h in iso.up.downloads()][:3] == [None, "bytes=70000-", "bytes=70000-"]


def test_gives_up_when_nothing_arrives_and_continues_later(iso):
    iso.up.cut_after = [70_000] + [0] * 5
    with pytest.raises(Exception):
        iso.tc.get(NOBLE)
    assert [p.stat().st_size for p in (iso.cfg.cache_dir / "iso" / ".partial").iterdir()] == [70_000]
    assert iso.tc.get(NOBLE).content == ISO
    assert iso.up.downloads()[-1][2] == "bytes=70000-"


def test_ranges(iso):
    for _ in ("miss", "hit"):
        r = iso.tc.get(NOBLE, headers={"Range": "bytes=1000-1999"})
        assert r.status_code == 206 and r.content == ISO[1000:2000]
        assert r.headers["content-range"] == f"bytes 1000-1999/{len(ISO)}"
        r = iso.tc.get(NOBLE, headers={"Range": f"bytes={len(ISO)}-"})
        assert r.status_code == 416
    r = iso.tc.get(NOBLE, headers={"Range": "bytes=250000-", "If-Range": f'"{sha(ISO)}"'})
    assert r.status_code == 206 and r.content == ISO[250_000:]


def test_parse_range():
    assert parse_range("bytes=0-", 10) == (0, 9) and parse_range("bytes=2-3", 10) == (2, 3)
    assert parse_range("bytes=-4", 10) == (6, 9) and parse_range("bytes=5-99", 10) == (5, 9)
    for h in (None, "", "bytes=-", "bytes=0-1,3-4", "items=0-1", "bytes=5-2"):
        assert parse_range(h, 10) is None
    for h in ("bytes=10-", "bytes=-0"):
        with pytest.raises(ValueError):
            parse_range(h, 10)


def test_head_starts_no_download(iso):
    r = iso.tc.head(NOBLE)
    assert r.status_code == 200 and r.headers["content-length"] == str(len(ISO)) and r.headers["accept-ranges"] == "bytes"
    assert iso.up.downloads() == [] and iso.proxy.downloads == {}



@contextlib.asynccontextmanager
async def started(iso):
    """The proxy inside a test's own event loop."""
    iso.proxy = iso.app.state.iso
    iso.proxy._client = None
    iso.up.gate = asyncio.Event()
    try:
        yield iso.proxy, iso.repo.db.connect().execute("SELECT * FROM repositories WHERE name='iso'").fetchone()
    finally:
        await iso.proxy.close()


class Req:
    def __init__(self, method="GET", **headers):
        self.method, self.headers = method, headers


async def body(resp):
    return b"".join([c async for c in resp.body_iterator])


async def until(cond):
    for _ in range(500):
        if cond():
            return
        await asyncio.sleep(0.01)
    raise AssertionError("timed out")


def test_clients_share_one_download_and_leaving_does_not_stop_it(iso, monkeypatch):
    monkeypatch.setattr(iso_mod, "PIECE", 50_000)
    monkeypatch.setattr(iso_mod, "AHEAD", 1000)

    async def go():
        async with started(iso) as (proxy, r):
            img = await proxy.latest(r, "ubuntu", "desktop", None, "24.04")
            first, second = await proxy.serve(Req(), r, img), await proxy.serve(Req(), r, img)
            it = first.body_iterator
            assert ISO.startswith(await it.__anext__())  # arrives before the download is complete
            await it.aclose()                            # and this client leaves
            await until(lambda: next(iter(proxy.downloads.values())).have == 150_000)
            resumed = await proxy.serve(Req(range="bytes=100000-"), r, img)
            ahead = await proxy.serve(Req(range="bytes=290000-"), r, img)
            assert ahead.status_code == 302 and ahead.headers["location"] == img.url
            iso.up.gate.set()
            assert await body(second) == ISO and await body(resumed) == ISO[100_000:]
            assert proxy.cached_image(r, img) is not None and proxy.downloads == {}

    asyncio.run(go())
    assert len(iso.up.downloads()) == 1


def test_restart_keeps_what_has_arrived(iso, monkeypatch):
    monkeypatch.setattr(iso_mod, "PIECE", 50_000)
    monkeypatch.setattr(iso_mod, "AHEAD", 1000)

    async def go():
        async with started(iso) as (proxy, r):
            img = await proxy.latest(r, "ubuntu", "desktop", None, "24.04")
            resp = await proxy.serve(Req(), r, img)
            await until(lambda: next(iter(proxy.downloads.values())).have == 150_000)
            await proxy.close()
            with pytest.raises(AlloyError):
                await body(resp)
            assert proxy.downloads == {}
            iso.up.gate.set()
            # The rest of an interrupted client's download, asked for while what's on disk is still being hashed.
            assert await body(await proxy.serve(Req(range="bytes=149000-"), r, img)) == ISO[149_000:]

    asyncio.run(go())
    assert [h[2] for h in iso.up.downloads()] == [None, "bytes=150000-"]


# --- disk space ----------------------------------------------------------------------------------

def cached(iso):
    return sorted(x["path"].split("/")[1] for x in iso.repo.db.connect().execute(
        "SELECT path FROM proxy_cache WHERE path LIKE 'ubuntu/%'"))


def test_least_recently_used_image_makes_room(iso):
    iso.cfg.iso.max_cache_bytes = 420_000
    old, other = "/iso/iso/ubuntu/ubuntu-26.10-desktop-amd64.iso", "/iso/iso/ubuntu/ubuntu-26.04.1-desktop-amd64.iso"
    iso.tc.get(old), iso.tc.get(other)
    with iso.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET last_access='2026-01-01T00:00:00Z' WHERE path LIKE '%26.10-desktop%'")
    assert iso.tc.get(NOBLE).headers["x-alloy-cache"] == "miss"
    assert cached(iso) == ["ubuntu-24.04.5.1-desktop-amd64.iso", "ubuntu-26.04.1-desktop-amd64.iso"]
    assert not (iso.cfg.cache_dir / "iso" / "iso" / "ubuntu" / "ubuntu-26.10-desktop-amd64.iso").exists()


@pytest.mark.parametrize("limit", ["max_cache_bytes", "max_file_bytes", "min_free_bytes", "max_downloads"])
def test_what_does_not_fit_is_a_redirect(iso, limit):
    small = "/iso/iso/ubuntu/ubuntu-26.04.1-desktop-amd64.iso"
    iso.tc.get(small)
    setattr(iso.cfg.iso, limit, {"max_cache_bytes": 200_000, "max_file_bytes": 200_000, "min_free_bytes": 1 << 60,
                                 "max_downloads": 0}[limit])
    r = iso.tc.get(NOBLE, follow_redirects=False)
    assert r.status_code == 302 and r.headers["x-alloy-cache"] == "redirect" and r.headers["x-alloy-sha256"] == sha(ISO)
    assert r.headers["location"] == "https://releases.ubuntu.com/24.04/ubuntu-24.04.5.1-desktop-amd64.iso"
    assert iso.tc.get(small).headers["x-alloy-cache"] == "hit"  # nothing was dropped for it


def test_isos_and_packages_have_separate_limits(iso):
    iso.tc.get(NOBLE)
    iso.repo.create_repository("deb", "proxy", "apt", config={"upstream": "http://deb.example/debian"})
    p = iso.cfg.cache_dir / "apt" / "deb" / "pool" / "a.deb"
    p.parent.mkdir(parents=True)
    p.write_bytes(b"x" * 1000)
    with iso.repo.db.connect() as conn:
        conn.execute("INSERT INTO proxy_cache (repository_id, path, size, fetched, last_access) SELECT id, 'pool/a.deb', 1000,"
                     " '2099-01-01T00:00:00Z', '2099-01-01T00:00:00Z' FROM repositories WHERE name='deb'")
    prune = AptProxy(iso.repo).prune
    iso.cfg.proxy_max_cache_bytes = 2000
    assert prune() == (0, 0)
    iso.cfg.iso.max_cache_bytes = 100_000
    assert prune()[1] >= len(ISO) and cached(iso) == [] and p.exists()
    assert prune(max_bytes=0)[0] >= 1 and not p.exists()


# --- repositories --------------------------------------------------------------------------------

def test_allow_mirrors_and_bad_config(iso):
    make = iso.repo.create_repository
    make("few", "proxy", "iso", config={"allow": ["alpine", "mint"], "mirrors": {"mint": "https://mint.example/stable/"}})
    assert "alpine" in iso.tc.get("/iso/few/ubuntu/desktop/latest.iso").json()["error"]
    f = {"linuxmint-22.3-cinnamon-64bit.iso": b"mint"}
    iso.up.files.update({"mint.example/stable/": listing("22.3", "9"), "mint.example/stable/22.3/sha256sum.txt": sums_file(f),
                         "mint.example/stable/22.3/linuxmint-22.3-cinnamon-64bit.iso": b"mint"})
    assert iso.tc.get("/iso/few/mint/cinnamon/latest.iso").content == b"mint"
    for bad in ({"allow": ["windows"]}, {"mirrors": {"nope": "https://x.example"}}, {"mirrors": {"mint": "ftp://x"}},
                {"mirrors": {"mint": "http://127.0.0.1/"}}, {"upstream": "https://x.example"}):
        with pytest.raises(AlloyError):
            make("bad", "proxy", "iso", config=bad)


def test_private_repository_and_read_tokens(iso):
    from alloy.server import auth

    iso.tc.get(NOBLE)
    with iso.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET visibility='private' WHERE name='iso'")
        good, wrong = auth.create_token(conn, "a", ["read:ubuntu"]), auth.create_token(conn, "b", ["read:debian"])
    latest = "/iso/iso/ubuntu/desktop/latest.json?release=24.04"
    for path in (NOBLE, latest, NOBLE + ".sha256", "/iso/iso/"):
        assert iso.tc.get(path).status_code == 404
        assert iso.tc.get(path, headers={"Authorization": f"Bearer {wrong}"}).status_code == 404
    r = iso.tc.get(NOBLE, headers={"Authorization": f"Bearer {good}"})
    assert r.content == ISO and r.headers["cache-control"].startswith("private")
    assert iso.tc.get(latest, headers={"Authorization": f"Bearer {good}"}).status_code == 200


# --- signatures ------------------------------------------------------------------------------------

LATEST = "/iso/iso/ubuntu/desktop/latest.json?release=24.04"
SUMS = "releases.ubuntu.com/24.04/SHA256SUMS"
ALPINE = "dl-cdn.alpinelinux.org/alpine"
VIRT = "/iso/iso/alpine/alpine-virt-3.25.1-x86_64.iso"


def alpine(up, body=ISO):
    file = "alpine-virt-3.25.1-x86_64.iso"
    up.files[f"{ALPINE}/latest-stable/releases/x86_64/latest-releases.yaml"] = up.files[
        f"{ALPINE}/v3.25/releases/x86_64/latest-releases.yaml"] = (
        f"---\n-\n  branch: v3.25\n  file: {file}\n  sha256: {sha(body)}\n").encode()
    up.files[f"{ALPINE}/v3.25/releases/x86_64/{file}"] = body


def everything_expires(iso):
    with iso.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2020-01-01T00:00:00Z'")


@pytest.mark.parametrize("signer, why", [(None, "has no signature"), (OTHER, "doesn't know")])
def test_unsigned_lists_give_no_image(iso, signer, why):
    iso.up.signer = signer
    for path in (LATEST, NOBLE, NOBLE + ".sha256", LATEST.replace(".json", ".iso")):
        r = iso.tc.get(path, follow_redirects=False)
        assert r.status_code == 502 and why in r.json()["error"] and "Ubuntu" in r.json()["error"], path
    assert iso.up.downloads() == []
    iso.cfg.iso.require_signatures = False  # then it is there, and says so
    j = iso.tc.get(LATEST).json()["signature"]
    assert j["status"] == "unverified" and j["key"] is None and why in j["problem"]
    for _ in ("miss", "hit"):
        r = iso.tc.get(NOBLE)
        assert r.content == ISO and r.headers["x-alloy-signature"] == "unverified"
    assert "Not verified" in iso.tc.get("/iso/iso/").text
    iso.cfg.iso.require_signatures = True   # what was kept unverified doesn't count any more
    assert iso.tc.get(NOBLE).status_code == 502


@pytest.mark.parametrize("require", [True, False])
def test_changed_lists_are_always_refused(iso, require):
    iso.cfg.iso.require_signatures = require
    evil = b"evil" * 1000
    iso.up.files[SUMS + ".gpg"] = KEY.detached(iso.up.files[SUMS]).encode()
    iso.up.files[SUMS] = iso.up.files[SUMS].replace(sha(ISO).encode(), sha(evil).encode())
    iso.up.files["releases.ubuntu.com/24.04/ubuntu-24.04.5.1-desktop-amd64.iso"] = evil
    for _ in range(3):
        for path in (LATEST, NOBLE):
            r = iso.tc.get(path, follow_redirects=False)
            assert r.status_code == 502 and "does not match" in r.json()["error"]
    assert iso.up.downloads() == []
    assert len([h for h in iso.up.hits if h[1] == SUMS]) == 2  # asked for once more, but not for every request


def test_list_that_is_newer_than_the_kept_signature(iso):
    assert iso.tc.get(LATEST).status_code == 200
    iso.up.files[SUMS] += f"{sha(b'new')} *ubuntu-24.04.6-desktop-amd64.iso\n".encode()
    iso.up.files["releases.ubuntu.com/24.04/ubuntu-24.04.6-desktop-amd64.iso"] = b"new"
    with iso.repo.db.connect() as conn:  # only the list is due for another look
        conn.execute("UPDATE proxy_cache SET fetched='2020-01-01T00:00:00Z' WHERE path LIKE '%SHA256SUMS'")
    assert iso.tc.get(LATEST).json()["version"] == "24.04.6"


def test_a_verified_image_stays_when_the_list_goes_bad(iso):
    iso.tc.get(NOBLE)
    iso.up.signer = None
    everything_expires(iso)
    j = iso.tc.get(LATEST).json()
    assert j["cached"] and j["signature"]["status"] == "verified"
    r = iso.tc.get(NOBLE)
    assert r.content == ISO and r.headers["x-alloy-signature"] == "verified" and len(iso.up.downloads()) == 1
    assert "Test distribution" in iso.tc.get("/iso/iso/").text


def test_images_kept_before_signatures_were_checked(iso):
    alpine(iso.up)
    iso.tc.get(NOBLE), iso.tc.get(VIRT)
    with iso.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET headers=NULL")
    assert iso.tc.get(NOBLE).headers["x-alloy-cache"] == "hit"   # on a signed list: that settles it
    assert iso.tc.get(VIRT).headers["x-alloy-cache"] == "miss"   # its own signature was never checked
    assert iso.tc.get(VIRT).headers["x-alloy-cache"] == "hit"
    iso.up.files[SUMS] = b""
    everything_expires(iso)
    assert iso.tc.get(NOBLE).content == ISO                      # and it is remembered


def test_image_with_its_own_signature(iso):
    alpine(iso.up)
    sig = "https://" + ALPINE + "/v3.25/releases/x86_64/alpine-virt-3.25.1-x86_64.iso.asc"
    j = iso.tc.get("/iso/iso/alpine/virt/latest.json").json()
    assert j["signature"] == {"status": "pending", "signs": "image", "key": None, "url": sig}
    assert iso.tc.get(VIRT + ".sha256").headers["x-alloy-signature"] == "pending"  # that hash isn't signed
    assert iso.tc.get(NOBLE + ".sha256").headers["x-alloy-signature"] == "verified"
    iso.up.cut_after = [70_000]
    r = iso.tc.get(VIRT)
    assert r.content == ISO and r.headers["x-alloy-signature"] == "pending"
    assert iso.tc.get(VIRT).headers["x-alloy-signature"] == "verified"
    assert iso.tc.get("/iso/iso/alpine/virt/latest.json").json()["signature"]["key"] == KEY.fingerprint


def test_image_with_a_wrong_signature_never_completes(iso):
    alpine(iso.up)
    iso.up.files[f"{ALPINE}/v3.25/releases/x86_64/alpine-virt-3.25.1-x86_64.iso.asc"] = KEY.detached(b"the real one").encode()
    iso.cfg.iso.require_signatures = False  # refused all the same
    got = b""
    with pytest.raises(Exception):
        with iso.tc.stream("GET", VIRT) as r:
            for c in r.iter_raw():
                got += c
    assert len(got) < len(ISO)
    r = iso.tc.get(VIRT)
    assert r.status_code == 502 and "signature" in r.json()["error"] and len(iso.up.downloads()) == 1
    assert not list((iso.cfg.cache_dir / "iso" / ".partial").iterdir())


@pytest.mark.parametrize("signer", [None, OTHER])
def test_image_without_a_signature(iso, signer):
    alpine(iso.up)
    iso.up.signer = signer
    assert iso.tc.get(VIRT).status_code == 502 and iso.up.downloads() == []
    iso.cfg.iso.require_signatures = False
    for _ in ("miss", "hit"):
        r = iso.tc.get(VIRT)
        assert r.content == ISO and r.headers["x-alloy-signature"] == "unverified"


def test_redirect_to_an_image_with_its_own_signature_is_not_verified(iso):
    alpine(iso.up)
    iso.cfg.iso.max_file_bytes = 1000
    r = iso.tc.get(VIRT, follow_redirects=False)
    assert r.status_code == 302 and r.headers["x-alloy-signature"] == "unverified"
    assert iso.tc.get(NOBLE, follow_redirects=False).headers["x-alloy-signature"] == "verified"


def test_config():
    assert from_dict({}).iso.require_signatures is True and from_dict({"iso": {"require_signatures": False}}).iso.require_signatures is False
    cfg = from_dict({"iso": {"max_cache_bytes": 5, "max_downloads": 1}})
    assert (cfg.iso.max_cache_bytes, cfg.iso.max_downloads, cfg.iso.max_file_bytes) == (5, 1, 8 * 1024**3)


# --- the other distributions -----------------------------------------------------------------------

def newest(distro, edition, files, arch="amd64", release=None):
    async def go():
        async def get(url, sig_url=None):
            text = files.get(url)
            return Listing(text, "FPR") if sig_url and text is not None else text

        return [i async for i in SOURCES[distro].images(get, SOURCES[distro].upstreams, edition, arch, release)]

    return asyncio.run(go())


H = [c * 64 for c in "abcdef"]


def test_ubuntu_arm64_comes_from_cdimage():
    base = "https://cdimage.ubuntu.com/releases"
    files = {base + "/": listing("24.04", "26.04").decode(), base + "/26.04/release/SHA256SUMS":
             f"{H[0]} *ubuntu-26.04.1-live-server-arm64+largemem.iso\n{H[1]} *ubuntu-26.04.1-live-server-arm64.iso\n"}
    got = newest("ubuntu", "server", files, "arm64")
    assert [(i.url, i.sha256) for i in got] == [(base + "/26.04/release/ubuntu-26.04.1-live-server-arm64.iso", H[1])]


def test_debian():
    base = "https://cdimage.debian.org/debian-cd/current/amd64/iso-cd"
    text = f"{H[0]}  debian-13.6.0-amd64-netinst.iso\n{H[1]}  debian-edu-13.6.0-amd64-netinst.iso\n{H[2]}  debian-mac-13.6.0-amd64-netinst.iso\n"
    got = newest("debian", "netinst", {base + "/SHA256SUMS": text})
    assert [(i.version, i.url, i.sha256) for i in got] == [("13.6.0", base + "/debian-13.6.0-amd64-netinst.iso", H[0])]


def test_fedora():
    mirror = "https://download.fedoraproject.org/pub/fedora/linux/releases"

    def e(version, link, digest):
        return {"version": version, "arch": "x86_64", "link": f"{mirror}/{link}", "variant": "x", "sha256": digest}

    data = [e("45 Beta", "test/45_Beta/Fedora-Workstation-Live-45_Beta-1.3.x86_64.iso", H[0]),
            e("45 Beta", "45/Fedora-Workstation-Live-45-1.1.x86_64.iso", H[0]),
            e("44", "44/Fedora-Workstation-Live-44-1.7.x86_64.iso", H[1]), e("45", "45/Fedora-Workstation-Live-45-1.5.x86_64.iso", H[2]),
            e("45", "45/Fedora-Workstation-Live-45-1.5.aarch64.iso", H[3]), e("45", "45/Fedora-Server-dvd-x86_64-45-1.5.iso", H[4]),
            e("42", "42/Fedora-Workstation-Live-x86_64-42-1.1.iso", H[5]), "junk", {}]
    files = {"https://fedoraproject.org/releases.json": json.dumps(data)}

    def signed(where, name, *images):
        files[f"{mirror}/{where}/{name}-CHECKSUM"] = "".join(f"# {f}: 5 bytes\nSHA256 ({f}) = {h}\n" for f, h in images)

    signed("44", "Fedora-Workstation-44-1.7-x86_64", ("Fedora-Workstation-Live-44-1.7.x86_64.iso", H[1]))
    signed("45", "Fedora-Workstation-45-1.5-x86_64", ("Fedora-Workstation-Live-45-1.5.x86_64.iso", H[2]))
    signed("45", "Fedora-Workstation-45-1.5-aarch64", ("Fedora-Workstation-Live-45-1.5.aarch64.iso", H[3]))
    signed("45", "Fedora-Server-45-1.5-x86_64", ("Fedora-Server-dvd-x86_64-45-1.5.iso", H[4]))
    signed("42", "Fedora-Workstation-42-1.1-x86_64", ("Fedora-Workstation-Live-x86_64-42-1.1.iso", H[0]))  # not the JSON's hash
    assert [(i.version, i.sha256) for i in newest("fedora", "workstation", files)] == [("45", H[2]), ("44", H[1]), ("42", H[0])]
    assert [i.sha256 for i in newest("fedora", "workstation", files, "arm64")] == [H[3]]
    assert [i.file for i in newest("fedora", "server", files, release="45")] == ["Fedora-Server-dvd-x86_64-45-1.5.iso"]
    assert {i.signer for i in newest("fedora", "workstation", files)} == {"FPR"}
    del files[f"{mirror}/45/Fedora-Workstation-45-1.5-x86_64-CHECKSUM"]
    signed("44", "Fedora-Workstation-44-1.7-x86_64", ("another.iso", H[1]))
    assert [(i.signer, bool(i.problem)) for i in newest("fedora", "workstation", files)] == [(None, True), (None, True), ("FPR", False)]


def test_arch_mint_alpine():
    files = {"https://geo.mirror.pkgbuild.com/iso/latest/sha256sums.txt":
             f"{H[0]}  archlinux-2026.12.01-x86_64.iso\n{H[0]}  archlinux-x86_64.iso\n{H[1]}  archlinux-bootstrap-2026.12.01-x86_64.tar.zst\n"}
    assert [(i.file, i.signer, i.sig_url) for i in newest("arch", "base", files)] == [
        ("archlinux-2026.12.01-x86_64.iso", None, "https://geo.mirror.pkgbuild.com/iso/latest/archlinux-2026.12.01-x86_64.iso.sig")]
    m = "https://mirrors.edge.kernel.org/linuxmint/stable"
    files = {m + "/": listing("20", "22.3", "27").decode(), m + "/27/sha256sum.txt": f"{H[0]} *linuxmint-27-xfce-64bit.iso\n",
             m + "/22.3/sha256sum.txt": f"{H[1]} *linuxmint-22.3-xfce-64bit.iso\n"}
    assert [i.version for i in newest("mint", "xfce", files)] == ["27", "22.3"]
    a = "https://dl-cdn.alpinelinux.org/alpine"
    text = "---\n" + "".join(
        f'-\n  title: "{t}"\n  desc: |\n    Text\n    file: no\n\n  branch: v3.25\n  file: alpine-{t}-3.25.1-x86_64.{x}\n'
        f'  iso: alpine-{t}-3.25.1-x86_64.{x}\n  sha256: {h}\n  sha512: ff\n'
        for t, x, h in (("minirootfs", "tar.gz", H[0]), ("standard", "iso", H[1]), ("virt", "iso", H[2])))
    got = newest("alpine", "virt", {a + "/latest-stable/releases/x86_64/latest-releases.yaml": text})
    assert got[0].sig_url == got[0].url + ".asc" and got[0].signer is None
    assert [(i.url, i.sha256) for i in got] == [(a + "/v3.25/releases/x86_64/alpine-virt-3.25.1-x86_64.iso", H[2])]


def test_helpers():
    assert sums(f"{H[0]} *a.iso\n{H[1]}  ./b.iso\nnope c.iso\n") == {"a.iso": H[0], "b.iso": H[1]}
    assert dirs(listing("9.10", "9.9", "noble", "10").decode()) == ["10", "9.10", "9.9"]
