import os
import random
import threading
import time
from types import SimpleNamespace

import pytest

from alloy import delta
from alloy.config import from_dict
from alloy.server import cli, packing
from alloy.server.packing import Packer
from alloy.server.storage import S3Storage, StorageUnavailable
from conftest import upload
from test_delta import program, sha, zipped
from test_s3 import FakeS3

PKG = "misery-pack"
BODY = {f"1.{i}": zipped({"app.exe": program(1, 20 * i), "v.txt": f"{i}".encode()}) for i in range(5)}


@pytest.fixture
def on(env):
    p = env.cfg.packing
    p.enabled, p.after_days, p.level, p.min_file_bytes = True, 0, 3, 100
    env.packed = env.repo.storage.packed
    return env


def publish(env, version, body, channel=None, name="app-{}.zip", package=PKG):
    r = upload(env.tc, env.admin, package, version, {name.format(version): body}, **({"channel": channel} if channel else {}))
    assert r.status_code == 201, r.text


def publish_all(env, n=5):
    for v in list(BODY)[:n]:
        publish(env, v, BODY[v])


def pack(env):
    r = Packer(env.repo).pack()
    assert r["failed"] == 0
    return r


def get(env, version, name="app-{}.zip", **kw):
    return env.tc.get(f"/files/{PKG}/{version}/{name.format(version)}", **kw)


def delete(env, version):
    r = env.tc.delete(f"/v1/packages/{PKG}/versions/{version}", headers={"Authorization": f"Bearer {env.admin}"})
    assert r.status_code == 200, r.text


def whole(env):
    return {p.name for p in env.repo.storage.local_files()}


def pairs(env):
    return {(s, b) for s, b, _ in env.packed.files()}


def h(*versions):
    return {sha(BODY[v]) for v in versions}


def everything_downloads(env, versions):
    for v in versions:
        r = get(env, v)
        assert r.status_code == 200 and r.content == BODY[v]


def test_old_versions_become_patches_and_download_the_same(on):
    publish_all(on)
    before = [(get(on, v).content, dict(get(on, v).headers)) for v in BODY]
    meta = on.tc.get(f"/v1/metadata/packages/{PKG}.json").content
    r = pack(on)
    assert r["packed"] == 4 and r["saved"] > 0.8 * sum(len(BODY[v]) for v in list(BODY)[:4])
    assert whole(on) == h("1.4")
    assert pairs(on) == {(sha(BODY[v]), sha(BODY["1.4"])) for v in ("1.0", "1.1", "1.2", "1.3")}
    for v, (body, headers) in zip(BODY, before):
        r = get(on, v)
        assert r.status_code == 200 and r.content == body == BODY[v]
        for k in ("content-length", "x-alloy-sha256", "cache-control", "content-disposition"):
            assert r.headers[k] == headers[k]
    r = get(on, "1.0", headers={"Range": "bytes=10-19"})
    assert r.status_code == 206 and r.content == BODY["1.0"][10:20]
    assert on.tc.get(f"/v1/metadata/packages/{PKG}.json").content == meta
    assert pack(on) == {"packed": 0, "skipped": 0, "failed": 0, "unpacked": 0, "saved": 0, "out_of_time": False}
    assert Packer(on.repo).check(None) == (5, 0)


def test_off_by_default(env):
    assert env.cfg.packing.enabled is False
    with pytest.raises(SystemExit, match="off"):
        run_cli(env, "pack")


def test_later_versions_reuse_the_base(on):
    publish_all(on, 3)
    pack(on)
    publish(on, "1.3", BODY["1.3"])
    pack(on)
    publish(on, "1.4", BODY["1.4"])
    pack(on)
    assert whole(on) == h("1.2", "1.4")         # the base and the newest, however many versions there are
    everything_downloads(on, BODY)


def test_what_stays_whole(on):
    on.cfg.packing.after_days = 7
    publish_all(on)
    with on.repo.db.connect() as conn:
        conn.execute("UPDATE versions SET created='2020-01-01T00:00:00Z' WHERE version IN ('1.0', '1.1', '1.4')")
    on.tc.put(f"/v1/packages/{PKG}/channels/stable", json={"version": "1.1"}, headers={"Authorization": f"Bearer {on.admin}"})
    pack(on)
    assert whole(on) == h("1.1", "1.2", "1.3", "1.4")   # on a channel, young, young, newest
    # A channel moves back to a packed version: it becomes whole again.
    on.tc.put(f"/v1/packages/{PKG}/channels/stable", json={"version": "1.0"}, headers={"Authorization": f"Bearer {on.admin}"})
    assert pack(on)["unpacked"] == 1
    assert h("1.0") <= whole(on)
    everything_downloads(on, BODY)


def test_the_same_file_in_the_newest_version_stays_whole(on):
    publish(on, "1.0", BODY["1.0"])
    publish(on, "1.1", BODY["1.1"])
    publish(on, "1.2", BODY["1.0"])
    pack(on)
    assert whole(on) == h("1.0")
    publish(on, "1.3", BODY["1.1"])    # packed, and now published again as the newest
    pack(on)
    assert h("1.1") <= whole(on)
    everything = {"1.0": "1.0", "1.1": "1.1", "1.2": "1.0", "1.3": "1.1"}
    for v, same_as in everything.items():
        assert get(on, v).content == BODY[same_as]


def test_exported_files_stay_whole(on):
    on.cfg.export_dir = on.cfg.data_dir / "export"
    on.cfg.export_repositories = ["raw"]
    publish_all(on, 3)
    assert pack(on)["packed"] == 0
    # Packed first, exported later.
    on.cfg.export_repositories = []
    pack(on)
    assert whole(on) == h("1.2")
    on.cfg.export_repositories = ["raw"]
    on.repo.refresh_export(force=True, strict=True)
    f = on.cfg.export_dir / "current" / PKG / "versions" / "1.0" / "app-1.0.zip"
    assert f.read_bytes() == BODY["1.0"]
    pack(on)
    assert whole(on) == h("1.0", "1.1", "1.2")
    assert f.stat().st_ino == on.repo.storage.path(sha(BODY["1.0"])).stat().st_ino     # shared again, not stored twice


def test_files_of_other_formats_stay_whole(on):
    publish_all(on, 3)
    with on.repo.db.connect() as conn:
        conn.execute("INSERT INTO npm_versions (repository_id, package, version, manifest, filename, size, sha256, integrity,"
                     " shasum, published, published_by) VALUES (1,'x','1','{}','x',1,?,'','','','')", (sha(BODY["1.0"]),))
    pack(on)
    assert whole(on) == h("1.0", "1.2")


def test_deleting_packed_versions(on):
    publish_all(on, 3)
    pack(on)
    get(on, "1.0")
    delete(on, "1.0")
    assert get(on, "1.0").status_code == 404
    assert pairs(on) == {(sha(BODY["1.1"]), sha(BODY["1.2"]))}
    assert not (on.packed.cache / sha(BODY["1.0"])).exists()
    everything_downloads(on, ["1.1", "1.2"])


def test_deleting_the_base_keeps_the_others(on):
    publish_all(on, 4)
    pack(on)
    publish(on, "1.4", BODY["1.4"])
    delete(on, "1.3")                                    # what the patches of 1.0 to 1.2 build on
    assert get(on, "1.3").status_code == 404
    assert h("1.3") <= whole(on)
    everything_downloads(on, ["1.0", "1.1", "1.2", "1.4"])
    pack(on)
    assert whole(on) == h("1.4") and {b for _, b in pairs(on)} == h("1.4")
    assert on.packed.deleted_bases() == []
    on.packed.expire(0)
    everything_downloads(on, ["1.0", "1.1", "1.2", "1.4"])


def test_deleting_the_base_then_the_rest_leaves_nothing(on):
    publish_all(on, 4)
    pack(on)
    publish(on, "1.4", BODY["1.4"])
    for v in ("1.3", "1.0", "1.1", "1.2"):
        delete(on, v)
    assert whole(on) == h("1.4") and pairs(on) == set() and on.packed.deleted_bases() == []


def test_deleting_the_package_leaves_nothing(on):
    publish_all(on, 4)
    pack(on)
    get(on, "1.0")
    on.repo.delete_package(PKG)
    assert whole(on) == set() and pairs(on) == set()
    assert list(on.packed.cache.glob("*")) == [] and on.packed.deleted_bases() == []


def test_a_deleted_base_published_again(on):
    publish_all(on, 3)
    pack(on)
    publish(on, "1.3", BODY["1.3"])
    delete(on, "1.2")
    publish(on, "1.4", BODY["1.2"])
    pack(on)
    assert h("1.2") <= whole(on) and on.packed.deleted_bases() == []
    assert get(on, "1.4").content == BODY["1.2"]
    everything_downloads(on, ["1.0", "1.1", "1.3"])


def test_the_whole_file_goes_only_after_the_patch_worked(on, monkeypatch):
    publish_all(on, 2)
    real = delta.build
    monkeypatch.setattr(delta, "build", lambda base, target, *a: real(base, BODY["1.3"], *a))   # rebuilds something else
    assert Packer(on.repo).pack()["failed"] == 1
    assert whole(on) == h("1.0", "1.1") and pairs(on) == set() and on.packed.files("skip") == []
    monkeypatch.setattr(delta, "build", real)
    assert pack(on)["packed"] == 1


def test_a_base_deleted_while_packing(on, monkeypatch):
    publish_all(on, 2)
    real = on.packed.run

    def run(*a):
        out = real(*a)
        publish(on, "1.4", BODY["1.4"])
        delete(on, "1.1")                     # nothing depends on it yet, so its file goes at once
        return out
    monkeypatch.setattr(on.packed, "run", run)
    Packer(on.repo).pack()
    assert whole(on) == h("1.0", "1.4") and pairs(on) == set()
    everything_downloads(on, ["1.0", "1.4"])


def test_a_damaged_base_is_never_served(on):
    publish_all(on, 2)
    pack(on)
    p = on.repo.storage.path(sha(BODY["1.1"]))
    p.write_bytes(BODY["1.1"][:-1] + b"!")
    r = get(on, "1.0")
    assert r.status_code == 503 and "retry-after" in r.headers
    problems = []
    assert Packer(on.repo).check(lambda s, why: problems.append(s)) == (2, 2)
    p.write_bytes(BODY["1.1"])
    everything_downloads(on, ["1.0", "1.1"])


def test_a_damaged_file_is_not_packed(on):
    publish_all(on, 2)
    on.repo.storage.path(sha(BODY["1.0"])).write_bytes(b"x" * 500)
    assert Packer(on.repo).pack()["failed"] == 1
    assert pairs(on) == set()


def test_other_zlib_is_an_error_not_a_wrong_file(on, monkeypatch, tmp_path):
    publish_all(on, 2)
    pack(on)
    (_, _, patch), = on.packed.files()
    monkeypatch.setattr(delta, "zlib_fingerprint", lambda *a: "0" * 16)
    with pytest.raises(delta.DeltaError, match="zlib"), open(tmp_path / "o", "wb") as out:
        delta.apply_files(patch, on.repo.storage.path(sha(BODY["1.1"])), out)


def test_not_worth_it_is_remembered(on):
    noise = [random.Random(i).randbytes(50_000) for i in range(3)]
    for i, b in enumerate(noise):
        publish(on, f"1.{i}", b)
    assert pack(on)["skipped"] == 3          # 1.1 from 1.2, then 1.0 from both
    assert pack(on)["skipped"] == 0
    assert len(whole(on)) == 3
    delete(on, "1.1")
    pack(on)
    assert len(on.packed.files("skip")) == 1


def test_a_file_that_can_not_be_packed_serves_as_the_next_base(on):
    a, b = zipped({"x": program(5)}), zipped({"x": program(5, 9)})
    for v, body in (("1.0", a), ("1.1", b), ("1.2", random.Random(1).randbytes(50_000))):
        publish(on, v, body)
    assert pack(on)["packed"] == 1
    assert pairs(on) == {(sha(a), sha(b))}


def test_rebuilt_copies_expire(on):
    publish_all(on, 2)
    pack(on)
    get(on, "1.0")
    copy = on.packed.cache / sha(BODY["1.0"])
    assert copy.exists() and on.packed.expire(1) == (0, 0)
    os.utime(copy, (time.time() - 7200,) * 2)
    get(on, "1.0")                                                      # used again: stays
    assert on.packed.expire(1) == (0, 0)
    os.utime(copy, (time.time() - 7200,) * 2)
    assert on.packed.expire(1) == (1, len(BODY["1.0"])) and not copy.exists()


def test_many_downloads_at_once_rebuild_once_and_some_are_turned_away(on, monkeypatch):
    publish_all(on, 2)
    pack(on)
    real, runs = on.packed.run, []
    go = threading.Event()

    def run(*a):
        runs.append(a)
        go.wait(10)
        return real(*a)
    monkeypatch.setattr(on.packed, "run", run)
    results = []

    def one():
        try:
            results.append(on.packed.rebuild(sha(BODY["1.0"])).read_bytes() == BODY["1.0"])
        except StorageUnavailable:
            results.append("busy")
    threads = [threading.Thread(target=one) for _ in range(packing.MAX_WAITING + 2)]
    for t in threads:
        t.start()
    while results.count("busy") < 2:
        time.sleep(0.01)
    go.set()
    for t in threads:
        t.join()
    assert len(runs) == 1 and results.count(True) == packing.MAX_WAITING and results.count("busy") == 2


def test_interrupted_between_patch_and_removal(on):
    publish_all(on, 2)
    pack(on)
    on.repo.storage.path(sha(BODY["1.0"])).write_bytes(BODY["1.0"])      # both the patch and the whole file are there
    pack(on)
    assert whole(on) == h("1.1") and len(pairs(on)) == 1
    everything_downloads(on, ["1.0", "1.1"])


def test_download_patches_still_build_from_packed_versions(on):
    on.cfg.deltas.enabled, on.cfg.deltas.level = True, 3
    publish_all(on, 3)
    pack(on)
    assert on.repo.deltas.build()["built"] == 2


def run_cli(env, *args):
    conf = env.tmp / "alloy.toml"
    p = env.cfg.packing
    conf.write_text(f'[storage]\ndata_dir = "{env.cfg.data_dir}"\n[packing]\nenabled = {str(p.enabled).lower()}\n'
                    f"after_days = {p.after_days}\nlevel = {p.level}\nmin_file_bytes = {p.min_file_bytes}\n")
    cli.main(["--config", str(conf), "storage", *args])


def test_cli(on, capsys):
    publish_all(on, 3)
    run_cli(on, "pack")
    assert "2 packed" in capsys.readouterr().out
    run_cli(on, "status")
    assert "packed_files       2" in capsys.readouterr().out
    with pytest.raises(SystemExit) as e:
        run_cli(on, "check")
    assert e.value.code == 0 and "3 files checked, 0 problems" in capsys.readouterr().out
    with pytest.raises(SystemExit) as e:
        run_cli(on, "unpack")
    assert e.value.code == 0
    assert whole(on) == h("1.0", "1.1", "1.2") and pairs(on) == set()


def test_time_limit(on):
    publish_all(on, 3)
    r = Packer(on.repo).pack(max_seconds=1e-9)
    assert r["out_of_time"] and r["packed"] == 0


def test_backup_and_restore(on, capsys):
    publish_all(on, 3)
    pack(on)
    cli.cmd_backup(SimpleNamespace(config=conf(on, "a", on.cfg.data_dir), dest=str(on.tmp / "bak"), include_keys=False))
    new = on.tmp / "restored"
    args = SimpleNamespace(config=conf(on, "b", new), src=str(on.tmp / "bak"), force=False)
    cli.cmd_restore(args)
    assert "restore verified" in capsys.readouterr().out
    (new / "blobs" / "sha256" / sha(BODY["1.2"])[:2] / sha(BODY["1.2"])[2:4] / sha(BODY["1.2"])).write_bytes(b"damaged")
    (on.tmp / "bak" / "blobs" / "sha256" / sha(BODY["1.2"])[:2] / sha(BODY["1.2"])[2:4] / sha(BODY["1.2"])).write_bytes(b"damaged")
    args.force = True
    with pytest.raises(SystemExit, match="3 blobs are missing or corrupt"):
        cli.cmd_restore(args)


def conf(env, name, data_dir):
    p = env.tmp / f"{name}.toml"
    p.write_text(f'[storage]\ndata_dir = "{data_dir}"\n')
    return str(p)


def test_config():
    p = from_dict({"packing": {"enabled": True, "after_days": 3, "max_ratio": 0.4}}).packing
    assert (p.enabled, p.after_days, p.max_ratio, p.level) == (True, 3, 0.4, 19)
    with pytest.raises(ValueError):
        from_dict({"packing": {"enabled": True}, "storage": {"backend": "s3"}})
    assert from_dict({"packing": {"enabled": True}, "storage": {"backend": "s3", "local_cache_bytes": 0}}).packing.enabled


# --- with a bucket: everything is in it, and a full mirror on local disk ---------------------------------

@pytest.fixture(params=[False, True], ids=["send", "redirect"])
def mirror(on, request):
    on.s3 = FakeS3()
    on.repo.storage = S3Storage(on.cfg.blob_dir, on.s3, "alloy", redirect=request.param, local_cache_bytes=0)
    on.packed = on.repo.storage.packed
    return on


def key(v):
    return ("alloy", f"sha256/{sha(BODY[v])[:2]}/{sha(BODY[v])[2:4]}/{sha(BODY[v])}")


def test_mirror_packs_only_local_copies(mirror):
    publish_all(mirror, 3)
    objects = dict(mirror.s3.objects)
    assert pack(mirror)["packed"] == 2
    assert whole(mirror) == h("1.2") and mirror.s3.objects == objects and len(objects) == 3
    r = get(mirror, "1.0", follow_redirects=False)
    if mirror.repo.storage.redirect:
        assert r.status_code == 302 and sha(BODY["1.0"]) in r.headers["location"]
    else:
        assert r.content == BODY["1.0"]
    # The bucket is down: the server still has everything.
    mirror.s3.down = True
    mirror.packed.expire(0)
    everything_downloads(mirror, ["1.0", "1.1", "1.2"])
    # The bucket lost a file: still there, and a push puts it back.
    mirror.s3.down = False
    mirror.packed.expire(0)
    del mirror.s3.objects[key("1.0")]
    everything_downloads(mirror, ["1.0"])
    assert mirror.repo.storage.push() == (1, 3) and mirror.s3.objects == objects
    assert whole(mirror) == h("1.2")
    assert Packer(mirror.repo).unpack_all() == (2, 0)
    assert whole(mirror) == h("1.0", "1.1", "1.2")


def test_mirror_waits_for_queued_uploads(mirror):
    mirror.s3.down = True
    publish(mirror, "1.0", BODY["1.0"])
    mirror.s3.down = False
    publish(mirror, "1.1", BODY["1.1"])
    assert pack(mirror)["packed"] == 0
    assert mirror.repo.storage.flush_pending() == (1, 0) and mirror.s3.objects[key("1.0")] == BODY["1.0"]
    assert pack(mirror)["packed"] == 1


def test_mirror_bucket_down_while_packing(mirror):
    publish_all(mirror, 2)
    mirror.s3.down = True
    assert Packer(mirror.repo).pack()["failed"] == 1
    assert whole(mirror) == h("1.0", "1.1")


def test_mirror_deleting_a_base(mirror):
    publish_all(mirror, 3)
    pack(mirror)
    publish(mirror, "1.3", BODY["1.3"])
    delete(mirror, "1.2")
    assert key("1.2") not in mirror.s3.objects
    mirror.s3.down = True
    everything_downloads(mirror, ["1.0", "1.1", "1.3"])
    mirror.s3.down = False
    pack(mirror)
    assert whole(mirror) == h("1.3") and set(mirror.s3.objects) == {key(v) for v in ("1.0", "1.1", "1.3")}
