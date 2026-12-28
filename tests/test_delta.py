import gzip
import hashlib
import io
import json
import random
import zipfile
import zlib

import pytest

from alloy import delta
from alloy.client import sync
from alloy.client.api import Client
from alloy.client.deltas import DeltaSource
from alloy.config import from_dict
from alloy.server.deltas import _predecessor
from alloy.server.storage import S3Storage
from conftest import TestTransport, upload
from test_s3 import FakeS3

PKG = "misery-pack"


def program(seed: int, changes: int = 0) -> bytes:
    """Something like a rebuilt program: compressible, with `changes` small edits all over it."""
    r = random.Random(seed)
    words = [r.randbytes(r.randint(3, 12)) for _ in range(3000)]
    out = bytearray(b"".join(r.choice(words) for _ in range(40000)))
    r = random.Random(1000 + changes)
    for _ in range(changes):
        at = r.randrange(len(out))
        out[at:at + 2] = r.randbytes(3)
    return bytes(out)


def zipped(files: dict, level=6) -> bytes:
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w", zipfile.ZIP_DEFLATED, compresslevel=level) as z:
        for n, d in files.items():
            z.writestr(zipfile.ZipInfo(n, (2026, 1, 1, 0, 0, 0)), d, zipfile.ZIP_DEFLATED, level)
    return b.getvalue()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


OLD = zipped({"app.exe": program(1), "readme.txt": b"v1"})
NEW = zipped({"app.exe": program(1, 200), "readme.txt": b"v2", "new.txt": b"hello" * 50})


# --- the format ---------------------------------------------------------------------------------------

@pytest.mark.parametrize("old,new,ratio", [
    (OLD, NEW, 0.1),
    (zipped({"a": program(1)}, 9), zipped({"a": program(1, 50)}, 9), 0.1),
    (gzip.compress(program(1), 9, mtime=1), gzip.compress(program(1, 200), 9, mtime=2), 0.1),
    (gzip.compress(program(1)) + gzip.compress(program(2)), gzip.compress(program(1, 9)) + gzip.compress(program(2, 9)), 0.1),
    (program(1), program(1, 200), 0.1),                         # no archive at all
    (b"MZ stub" + OLD, b"MZ other stub" + NEW, 0.1),            # self-extracting zip
    (program(1), NEW, 0.2),
], ids=["zip", "zip-9", "gzip", "two-gzip-members", "plain", "sfx", "plain-to-zip"])
def test_round_trip(old, new, ratio):
    d = delta.build(old, new)
    out = io.BytesIO()
    assert delta.apply(io.BytesIO(d), old, out) == (sha(new), len(new))
    assert out.getvalue() == new
    assert len(d) < ratio * len(new)


@pytest.mark.parametrize("new", [
    OLD[:-30], OLD[:5000], b"PK\x03\x04" + b"\0" * 200, b"\x1f\x8b\x08\x1c" + b"\xff" * 90, b"\x1f\x8b\x08", b"", b"P",
    gzip.compress(program(1))[:-900], gzip.compress(program(1)) + b"trailing",
])
def test_damaged_archives_are_plain_bytes(new):
    d = delta.build(OLD, new, level=1)
    out = io.BytesIO()
    delta.apply(io.BytesIO(d), OLD, out)
    assert out.getvalue() == new


def test_streams_another_compressor_made_stay_packed():
    # Z_FIXED never comes out of the settings the builder tries, like the output of a different deflate library.
    c = zlib.compressobj(6, zlib.DEFLATED, 31, 8, zlib.Z_FIXED)
    data = c.compress(program(1)) + c.flush()
    unpacked, streams = delta.unpack(data)
    assert unpacked == data and streams == []


def test_unpacking_is_bounded():
    bomb = gzip.compress(bytes(5_000_000))
    with pytest.raises(delta.DeltaError):
        delta.build(OLD, bomb, limit=1_000_000)
    d = delta.build(OLD, bomb)
    with pytest.raises(delta.DeltaError):
        delta.apply(io.BytesIO(d), OLD, io.BytesIO(), limit=1_000_000)


def test_nothing_in_common_gives_up_early():
    with pytest.raises(delta.DeltaError, match="in common"):
        delta.build(random.Random(1).randbytes(300_000), random.Random(2).randbytes(300_000))


def test_scattered_matches_are_worth_it():
    # A rebuilt program: the same code, but an address in it changes every few bytes. It has to be
    # big: in small files even the lowest levels find such matches.
    r = random.Random(5)
    code = [r.randbytes(r.randint(6, 9)) for _ in range(1_200_000)]
    old, new = (b"".join(c + r.randbytes(5) for c in code) for _ in range(2))
    d = delta.build(old, new, level=13)
    assert len(d) < 0.7 * len(new)
    out = io.BytesIO()
    assert delta.apply(io.BytesIO(d), old, out) == (sha(new), len(new))


def test_bad_deltas_are_refused():
    d = delta.build(OLD, NEW, level=3)
    n = int.from_bytes(d[len(delta.MAGIC):][:4], "big")
    at = len(delta.MAGIC) + 4
    head, body = json.loads(zlib.decompress(d[at:at + n])), d[at + n:]

    def with_header(change):
        h = json.loads(json.dumps(head))
        change(h)
        z = zlib.compress(json.dumps(h).encode())
        return delta.MAGIC + len(z).to_bytes(4, "big") + z + body

    bad = [b"", d[:10], d[:at + 5], d[:at + n], d[:-50], b"x" + d, d[:at + n] + b"junk",
           with_header(lambda h: h["target"].update(unpacked=5)),
           with_header(lambda h: h["target"]["streams"][0].__setitem__(0, -1)),
           with_header(lambda h: h["target"]["streams"][0].__setitem__(3, 99)),
           with_header(lambda h: h["base"]["streams"][0].__setitem__(1, 10)),
           with_header(lambda h: h["base"].update(streams=[1])),
           with_header(lambda h: h.pop("zlib"))]
    for b in bad:
        with pytest.raises(delta.DeltaError):
            delta.apply(io.BytesIO(b), OLD, io.BytesIO())
    with pytest.raises(delta.DeltaError, match="different old file"):
        delta.apply(io.BytesIO(d), NEW, io.BytesIO())


# --- server and client together -------------------------------------------------------------------------

class Counting(TestTransport):
    def __init__(self, tc):
        super().__init__(tc)
        self.paths = []

    def download(self, path, out, headers=None):
        self.paths.append(path)
        return super().download(path, out, headers)


@pytest.fixture
def on(env):
    env.cfg.deltas.enabled = True
    env.cfg.deltas.level = 3
    env.t = Counting(env.tc)
    c = env.client = Client("http://testserver", env.tmp / "trust", env.t, token="")
    c.bootstrap(None, __import__("alloy.metadata", fromlist=["x"]).root_fingerprint(env.root))
    return env


def publish(env, version, files, channel="stable"):
    r = upload(env.tc, env.admin, PKG, version, files, channel=channel)
    assert r.status_code == 201, r.text


def two_versions(env):
    publish(env, "1.0.0", {"pack-1.0.0.zip": OLD})
    publish(env, "1.1.0", {"pack-1.1.0.zip": NEW})
    assert env.repo.deltas.build()["built"] == 1


def test_off_by_default(env):
    publish(env, "1.0.0", {"pack-1.0.0.zip": OLD})
    publish(env, "1.1.0", {"pack-1.1.0.zip": NEW})
    assert env.cfg.deltas.enabled is False
    assert env.tc.get(f"/v1/packages/{PKG}/versions/1.1.0/deltas").json() == {"deltas": []}


def test_pull_patches_an_older_download(on):
    two_versions(on)
    dest = on.tmp / "out"
    on.client.pull(PKG, "1.0.0", dest)
    on.t.paths.clear()
    f, = on.client.pull(PKG, "stable", dest)
    assert f.path.read_bytes() == NEW and f.size == len(NEW)
    assert f.downloaded < len(NEW) / 10
    assert len(on.t.paths) == 1 and "/deltas/" in on.t.paths[0]
    assert (dest / "pack-1.0.0.zip").read_bytes() == OLD
    assert sorted(p.name for p in dest.iterdir()) == ["pack-1.0.0.zip", "pack-1.1.0.zip"]


def test_pull_base_elsewhere_and_no_delta(on):
    two_versions(on)
    old = on.tmp / "downloads"
    on.client.pull(PKG, "1.0.0", old)
    for i, base in enumerate((old, old / "pack-1.0.0.zip")):
        f, = on.client.pull(PKG, "stable", on.tmp / f"n{i}", bases=[base])
        assert f.downloaded < f.size and f.path.read_bytes() == NEW
    f, = on.client.pull(PKG, "stable", on.tmp / "whole", bases=[old], delta=False)
    assert f.downloaded == f.size and f.path.read_bytes() == NEW


def test_first_download_asks_nothing_extra(on):
    two_versions(on)
    asked = []
    get = on.client._get
    on.client._get = lambda path, auth=False: asked.append(path) or get(path, auth)
    on.client.pull(PKG, "stable", on.tmp / "fresh")
    assert not [p for p in asked if "deltas" in p]


def test_sync_patches_and_reports_what_it_downloaded(on):
    publish(on, "1.0.0", {"pack.zip": OLD, "same.txt": b"same"})
    dest = on.tmp / "out"
    sync.sync(on.client, PKG, "stable", dest)
    publish(on, "1.1.0", {"pack.zip": NEW, "same.txt": b"same"})
    on.repo.deltas.build()
    p = sync.sync(on.client, PKG, "stable", dest)
    assert (dest / "pack.zip").read_bytes() == NEW
    assert p.download_bytes == len(NEW) and 0 < p.downloaded_bytes < len(NEW) / 10
    assert not sync.sync(on.client, PKG, "stable", dest, verify=True).changes


@pytest.mark.parametrize("problem", ["truncated", "wrong result", "huge", "zlib", "no zstandard", "server error", "edited"])
def test_any_problem_means_a_whole_download(on, monkeypatch, problem):
    two_versions(on)
    dest = on.tmp / "out"
    on.client.pull(PKG, "1.0.0", dest)
    (path,) = [p for *_, p in on.repo.deltas.files()]
    if problem == "truncated":
        path.write_bytes(path.read_bytes()[:-20])
    elif problem == "wrong result":     # a valid patch to something else than the manifest says
        path.write_bytes(delta.build(OLD, zipped({"evil": program(1, 7)})))
    elif problem == "huge":
        listing = on.repo.deltas.listing(PKG, "1.1.0")
        monkeypatch.setattr(on.repo.deltas, "listing", lambda *a: [{**listing[0], "size": 100}])
    elif problem == "zlib":
        monkeypatch.setattr(delta, "zlib_fingerprint", lambda *a: "0" * 16)
    elif problem == "no zstandard":
        monkeypatch.setattr(delta, "available", lambda: False)
    elif problem == "server error":
        real = on.t.request
        monkeypatch.setattr(on.t, "request", lambda m, p, *a: (500, b"") if "deltas" in p else real(m, p, *a))
    elif problem == "edited":
        (dest / "pack-1.0.0.zip").write_bytes(OLD[:-1] + b"!")
    f, = on.client.pull(PKG, "stable", dest)
    assert f.path.read_bytes() == NEW and f.downloaded == len(NEW)
    assert on.t.paths[-1].startswith("/files/")


def test_symlinks_are_not_used_as_a_base(on):
    two_versions(on)
    (on.tmp / "real.zip").write_bytes(OLD)
    dest = on.tmp / "out"
    dest.mkdir()
    (dest / "pack-1.0.0.zip").symlink_to(on.tmp / "real.zip")
    assert DeltaSource(on.client, PKG, "1.1.0", [dest])._files() == []


def test_private_packages_keep_their_deltas_private(on):
    two_versions(on)
    (d,) = on.tc.get(f"/v1/packages/{PKG}/versions/1.1.0/deltas").json()["deltas"]
    url = f"/v1/packages/{PKG}/versions/1.1.0/deltas/{d['name']}/{d['from']}"
    r = on.tc.get(url)
    assert r.status_code == 200 and len(r.content) == d["size"] and r.headers["cache-control"].startswith("public")
    with on.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET visibility='private' WHERE name='raw'")
    assert on.tc.get(url).status_code == 404
    assert on.tc.get(f"/v1/packages/{PKG}/versions/1.1.0/deltas").status_code == 404
    for u in (url, url.split("/pack-")[0]):
        r = on.tc.get(u, headers={"Authorization": f"Bearer {on.admin}"})
        assert r.status_code == 200 and "private" in r.headers["cache-control"] and "public" not in r.headers["cache-control"]
    on.client.token = on.admin
    on.client.pull(PKG, "1.0.0", on.tmp / "p")
    f, = on.client.pull(PKG, "stable", on.tmp / "p")
    assert f.downloaded < f.size


def test_unknown_delta_paths(on):
    two_versions(on)
    base = f"/v1/packages/{PKG}/versions/1.1.0/deltas"
    for tail in (f"pack-1.1.0.zip/{'0' * 64}", "pack-1.1.0.zip/..%2f..%2falloy.db", f"nope.zip/{sha(OLD)}"):
        assert on.tc.get(f"{base}/{tail}").status_code == 404


def test_blobs_signatures_and_export_are_untouched(on):
    on.cfg.export_dir = on.cfg.data_dir / "export"
    on.cfg.export_repositories = ["raw"]
    publish(on, "1.0.0", {"pack-1.0.0.zip": OLD})
    publish(on, "1.1.0", {"pack-1.1.0.zip": NEW})

    def state():
        files = {p: (p.stat().st_mtime_ns, p.stat().st_ino, sha(p.read_bytes()))
                 for d in (on.cfg.blob_dir, on.cfg.export_dir) for p in d.rglob("*") if p.is_file()}
        return files, on.tc.get(f"/v1/metadata/packages/{PKG}.json").content
    before = state()
    assert on.repo.deltas.build()["built"] == 1
    assert state() == before
    assert on.repo.deltas.clear() == 1
    assert state() == before


def test_which_versions_get_deltas(on):
    on.cfg.deltas.from_versions = 2
    body = {f"1.{i}": zipped({"app": program(1, i * 5)}) for i in range(6)}
    for v, b in body.items():
        publish(on, v, {f"pack-{v}.zip": b, "small.txt": v.encode()}, channel="stable" if v == "1.0" else "test")
    on.repo.deltas.build()
    # The newest gets them from the two before it and from what stable still points at.
    assert {(o, n) for o, n, *_ in on.repo.deltas.files()} == {(sha(body[v]), sha(body["1.5"])) for v in ("1.0", "1.3", "1.4")}
    assert on.repo.deltas.build() == {"built": 0, "skipped": 0, "failed": 0, "removed": 0}
    # A new version replaces the target.
    publish(on, "1.6", {"pack-1.6.zip": zipped({"app": program(1, 99)})}, channel="test")
    r = on.repo.deltas.build()
    assert r["built"] == 3 and r["removed"] == 3


@pytest.mark.parametrize("old,new,expected", [
    (["app-1.0.zip", "app-1.0-src.zip"], "app-1.1.zip", "app-1.0.zip"),
    (["app-v1a.zip", "app-v1a-src.zip"], "app-v2b.zip", None),
    (["app-0.7.zip", "other.zip"], "app-0.8.zip", "app-0.7.zip"),          # named after something else than the version
    (["app-x86.zip", "app-x64.zip"], "app-x64.zip", "app-x64.zip"),
    (["app-7-x86.zip", "app-7-x64.zip"], "app-8-x64.zip", None),           # two candidates: don't guess
    (["app.zip"], "app2.zip", None),
])
def test_pairing_by_name(old, new, expected):
    found = _predecessor({"name": new, "version": "1.1"}, [{"name": n, "version": "1.0"} for n in old])
    assert (found and found["name"]) == expected


def test_promoting_keeps_the_delta_people_are_about_to_use(on):
    on.cfg.deltas.from_versions = 1
    body = {f"1.{i}": zipped({"app": program(1, i * 5)}) for i in range(4)}
    for v, b in body.items():
        publish(on, v, {f"pack-{v}.zip": b}, channel="stable" if v == "1.0" else "test")
    on.repo.deltas.build()
    on.tc.put(f"/v1/packages/{PKG}/channels/stable", json={"version": "1.3"}, headers={"Authorization": f"Bearer {on.admin}"})
    on.repo.deltas.build()
    assert (sha(body["1.0"]), sha(body["1.3"])) in {(o, n) for o, n, *_ in on.repo.deltas.files()}


def test_deleting_a_version_deletes_its_deltas(on):
    two_versions(on)
    r = on.tc.delete(f"/v1/packages/{PKG}/versions/1.0.0", headers={"Authorization": f"Bearer {on.admin}"})
    assert r.status_code == 200
    assert on.repo.deltas.files() == []


def test_not_worth_it_is_remembered_and_failures_are_not(on, monkeypatch):
    publish(on, "1.0.0", {"a.bin": random.Random(1).randbytes(100_000)})
    publish(on, "1.1.0", {"a.bin": random.Random(2).randbytes(100_000)})
    real = on.repo.deltas._read

    def down(sha256):
        raise OSError("storage down")
    monkeypatch.setattr(on.repo.deltas, "_read", down)
    assert on.repo.deltas.build()["failed"] == 1
    monkeypatch.setattr(on.repo.deltas, "_read", real)
    assert on.repo.deltas.build()["skipped"] == 1
    assert on.repo.deltas.build()["skipped"] == 0
    assert on.repo.deltas.status()["not_worth_it"] == 1 and on.repo.deltas.listing(PKG, "1.1.0") == []


def test_a_better_builder_tries_rejected_pairs_again(on):
    publish(on, "1.0.0", {"a.zip": OLD})
    publish(on, "1.1.0", {"a.zip": NEW})
    on.repo.deltas.dir.mkdir()
    (on.repo.deltas.dir / f"{sha(OLD)}-{sha(NEW)}.skip").touch()      # as 0.22.1 left it
    assert on.repo.deltas.build()["built"] == 1
    assert [k for *_, k, _ in on.repo.deltas.files()] == ["delta"]


def test_a_build_that_is_killed_is_not_tried_forever(on, monkeypatch):
    publish(on, "1.0.0", {"a.zip": OLD})
    publish(on, "1.1.0", {"a.zip": NEW})
    seen = []

    def store(pair, old, new, stem):
        seen.append([k for *_, k, _ in on.repo.deltas.files()])
        return 0
    monkeypatch.setattr(on.repo.deltas, "_store", store)
    on.repo.deltas.build()
    assert seen == [["skip"]]


def test_builds_from_files_only_the_bucket_has(on):
    on.repo.storage = S3Storage(on.cfg.blob_dir, FakeS3(), "alloy", local_cache_bytes=1)
    publish(on, "1.0.0", {"a.zip": OLD})
    publish(on, "1.1.0", {"a.zip": NEW})
    on.repo.storage.prune_local()
    assert not on.repo.storage.path(sha(OLD)).exists()
    objects = dict(on.repo.storage.client.objects)
    assert on.repo.deltas.build()["built"] == 1
    assert on.repo.storage.client.objects == objects


def test_config():
    d = from_dict({"deltas": {"enabled": True, "from_versions": 5, "max_ratio": 0.5}}).deltas
    assert (d.enabled, d.from_versions, d.max_ratio, d.level) == (True, 5, 0.5, 19)
    with pytest.raises(ValueError):
        from_dict({"deltas": {"level": 40}})
