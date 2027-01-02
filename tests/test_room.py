"""The disk space the proxies' caches leave free, and what they keep."""
import asyncio
import os
import shutil
import time
from collections import namedtuple

import pytest
from fastapi.testclient import TestClient

from alloy.config import Config, from_dict
from alloy.server import room as room_mod
from alloy.server.app import create_app
from alloy.server.apt import AptProxy
from alloy.server.maven import MavenProxy
from alloy.server.room import CacheRoom, Incoming

GIB = 1024**3
Disk = namedtuple("Disk", "total used free")


@pytest.fixture
def disk(monkeypatch):
    """A disk with as much free space as the test says."""
    state = {"total": 1000 * GIB, "free": 500 * GIB}
    monkeypatch.setattr(shutil, "disk_usage", lambda p: Disk(state["total"], state["total"] - state["free"], state["free"]))
    return state


@pytest.fixture
def maven(env):
    env.repo.create_repository("m", "proxy", "maven", config={"upstream": "https://maven.example"})
    env.r = env.repo.db.connect().execute("SELECT * FROM repositories WHERE name='m'").fetchone()
    env.proxy = MavenProxy(env.repo)
    return env


class Resp:
    def __init__(self, *chunks, length=True):
        self.chunks = chunks
        self.headers = {"content-length": str(sum(map(len, chunks)))} if length else {}

    async def aiter_raw(self):
        for c in self.chunks:
            yield c

    async def aclose(self):
        pass


def fetch(env, key, resp, limit=10 * GIB):
    async def go():
        return b"".join([c async for c in env.proxy.tee(env.r, key, resp, "x/y", limit)])
    return asyncio.run(go())


def kept(env):
    return [x["path"] for x in env.repo.db.connect().execute("SELECT path FROM proxy_cache ORDER BY path")]


def last_used(env, key, when):
    with env.repo.db.connect() as c:
        c.execute("UPDATE proxy_cache SET last_access=? WHERE path=?", (when, key))


def test_floor(tmp_path, disk):
    room = CacheRoom(Config(data_dir=tmp_path))
    disk["free"] = 16 * GIB
    assert not room.short() and not room.short(GIB) and room.short(GIB + 1)
    room.expect(tmp_path / "a", 2 * GIB)
    assert room.short() and not room.short(running=False)
    room.done(tmp_path / "a")
    assert not room.short()
    disk.update(total=40 * GIB, free=5 * GIB)   # a small disk: a tenth of it
    assert not room.short(GIB) and room.short(GIB + 1)


def test_no_copy_while_the_disk_is_short(maven, disk):
    disk["free"] = 14 * GIB
    assert fetch(maven, "a.jar", Resp(b"abc", b"def")) == b"abcdef"
    assert kept(maven) == [] and list(maven.proxy.tmpdir().iterdir()) == []
    disk["free"] = 16 * GIB
    assert fetch(maven, "a.jar", Resp(b"abc", b"def")) == b"abcdef"
    assert kept(maven) == ["a.jar"] and maven.repo.room._coming == {}


def test_running_downloads_count(maven, disk):
    disk["free"] = 15 * GIB + 10

    async def go():
        first = maven.proxy.tee(maven.r, "1", Resp(b"12345678", b"9"), "x/y", GIB)
        assert await first.__anext__() == b"12345678"
        second = [c async for c in maven.proxy.tee(maven.r, "2", Resp(b"abcdefgh"), "x/y", GIB)]
        assert second == [b"abcdefgh"]
        async for _ in first:
            pass
    asyncio.run(go())
    assert kept(maven) == ["1"]


def test_stops_keeping_when_the_disk_gets_short(tmp_path, disk, monkeypatch):
    monkeypatch.setattr(room_mod, "CHECK_BYTES", 4)
    room = CacheRoom(Config(data_dir=tmp_path))
    copy = Incoming(room, tmp_path, None)
    copy.write(b"12345")
    assert copy.keeping
    disk["free"] = GIB
    copy.write(b"12345")
    assert not copy.keeping and copy.finish() is None and list(tmp_path.iterdir()) == [] and room._coming == {}


def test_limit_without_a_length(maven):
    assert fetch(maven, "a", Resp(b"abc", b"def", length=False), limit=5) == b"abcdef"
    assert fetch(maven, "b", Resp(b"abc", b"de", length=False), limit=5) == b"abcde"
    assert kept(maven) == ["b"]


def test_small_documents_replace_old_files_while_short(maven, disk):
    for k in ("old", "used"):
        maven.proxy.store_bytes(maven.r, k, b"x" * 10)
    last_used(maven, "old", "2026-12-31T00:00:00Z")
    disk["free"] = GIB
    maven.proxy.store_bytes(maven.r, "new", b"y")
    assert kept(maven) == ["new", "used"]


def test_number_of_files(maven):
    maven.cfg.proxy_max_files = 20
    for i in range(21):
        maven.proxy.store_bytes(maven.r, f"f{i:02}", b"")
        last_used(maven, f"f{i:02}", f"2027-01-01T00:00:{i:02}Z") if i < 20 else None
        if i == 19:
            assert len(kept(maven)) == 20
    assert kept(maven) == [f"f{i:02}" for i in range(2, 21)]   # one in twenty less than the limit
    assert AptProxy(maven.repo).prune(max_files=5, unused_days=10**4)[0] == 14


def test_leftovers_go(maven):
    d = maven.proxy.tmpdir()
    old, new, running = d / "old", d / "new", d / "running"
    for p in (old, new, running):
        p.write_bytes(b"x")
    for p in (old, running):
        os.utime(p, (1, 1))
    maven.repo.room.expect(running, 5)
    with TestClient(create_app(maven.cfg, maven.repo, resign_interval=3600)):
        for _ in range(100):
            if not old.exists():
                break
            time.sleep(0.05)
    assert not old.exists() and new.exists() and running.exists()


def test_settings():
    cfg = from_dict({"proxy": {"max_files": 7, "min_free_bytes": 8, "max_file_bytes": 9}})
    assert (cfg.proxy_max_files, cfg.proxy_min_free_bytes, cfg.proxy_max_file_bytes) == (7, 8, 9)


def test_the_other_proxies_too(maven, disk):
    """apt (also snaps), Hugging Face and PyPI have a download loop of their own."""
    from alloy.server.hf import HfProxy
    from alloy.server.pypi import PypiProxy

    async def go(chunks):
        return b"".join([c async for c in chunks])

    def all_three(resp=lambda: Resp(b"abc", b"de")):
        r = maven.r
        for chunks in (AptProxy(maven.repo)._tee(r, "pool/a.deb", resp(), "x/y", 5),
                       HfProxy(maven.repo)._tee(r, "a/b/resolve/main/c", resp(), {}, True),
                       PypiProxy(maven.repo)._tee(r, "files/a.whl", resp(), "x/y")):
            assert asyncio.run(go(chunks)) in (b"abcde", b"abcdef")

    disk["free"] = GIB
    all_three()
    assert kept(maven) == [] and maven.repo.room._coming == {}
    disk["free"] = 100 * GIB
    asyncio.run(go(AptProxy(maven.repo)._tee(maven.r, "big.deb", Resp(b"abcdef"), "x/y", 5)))
    assert kept(maven) == []
    all_three()
    assert len(kept(maven)) == 3 and not [p for p in maven.cfg.cache_dir.glob("*/.tmp/*")]


def test_conda(maven, disk):
    """Packages pass through while the disk is short, also those of a channel that keeps them somewhere else."""
    import httpx
    from test_conda import BODY, PKG, PLAIN, ZST, Upstream, repodata

    up = Upstream()
    up.files["/cf/" + PLAIN] = repodata(base="https://files.example/x/")
    up.files["https://files.example/x/demo-pkg-1.0-h0_0.conda"] = up.files.pop("/cf/" + PKG)
    maven.repo.create_repository("cf", "proxy", "conda", config={"upstream": "https://conda.example/cf/"})
    tc = TestClient(create_app(maven.cfg, maven.repo, resign_interval=0, upstream_transport=httpx.MockTransport(up.handler)))
    disk["free"] = GIB
    for path in (ZST, PLAIN, PKG):
        assert tc.get("/conda/cf/" + path).status_code == 200
    assert tc.get("/conda/cf/" + PKG).content == BODY
    assert kept(maven) == [PLAIN]
    disk["free"] = 100 * GIB
    tc.get("/conda/cf/" + PKG)
    assert kept(maven) == sorted([PLAIN, PKG])
