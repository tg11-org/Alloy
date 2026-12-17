"""alloyctl sync: a local folder that matches one verified release, over the existing HTTPS API."""

import json
import os

import pytest

from alloy.client import cli, sync
from alloy.client.api import Client
from alloy.client.trust import TrustError

from conftest import upload

PKG = "example-pkg"


def client(env, token=None, sub="c1"):
    c = Client("http://testserver", state_dir=env.tmp / sub, transport=env.transport, token=token)
    c.trust.bootstrap(env.root)
    return c


def publish(env, version, files, channel="stable"):
    r = upload(env.tc, env.admin, PKG, version, files, channel=channel)
    assert r.status_code == 201, r.text


def kinds(p):
    return {a.name: a.kind for a in p.actions}


@pytest.fixture
def released(env):
    publish(env, "1.0.0", {"app.bin": b"A" * 5000, "README.txt": b"hello", "with space (1).txt": b"s"})
    return env


def test_first_sync_downloads_everything(released):
    env = released
    dest = env.tmp / "out"
    p = sync.sync(client(env), PKG, "stable", dest)
    assert p.version == "1.0.0"
    assert kinds(p) == {"app.bin": "add", "README.txt": "add", "with space (1).txt": "add"}
    assert (dest / "app.bin").read_bytes() == b"A" * 5000
    assert (dest / "with space (1).txt").read_bytes() == b"s"
    st = json.loads((dest / sync.STATE_NAME).read_text())
    assert st["version"] == "1.0.0" and st["package"] == PKG and set(st["files"]) == {"app.bin", "README.txt",
                                                                                       "with space (1).txt"}
    assert not [f for f in os.listdir(dest) if f.endswith(sync.TEMP_SUFFIX)]
    assert (dest / "app.bin").stat().st_mode & 0o777 != 0o600  # not mkstemp's private mode


def test_second_sync_is_a_no_op(released):
    env = released
    dest = env.tmp / "out"
    c = client(env)
    sync.sync(c, PKG, "stable", dest)
    p = sync.plan(c, PKG, "stable", dest)
    assert set(kinds(p).values()) == {"keep"} and not p.changes and p.download_bytes == 0


def test_dry_run_writes_nothing(released):
    env = released
    dest = env.tmp / "out"
    p = sync.sync(client(env), PKG, "stable", dest, dry_run=True)
    assert p.download_bytes == 5000 + 5 + 1
    assert not dest.exists()


def test_new_release_updates_only_what_changed_and_delete_is_opt_in(released):
    env = released
    dest = env.tmp / "out"
    c = client(env)
    sync.sync(c, PKG, "stable", dest)
    publish(env, "1.1.0", {"app.bin": b"B" * 5000, "README.txt": b"hello", "new.cfg": b"x=1"})
    (dest / "mine.txt").write_text("local notes")

    p = sync.sync(c, PKG, "stable", dest)
    assert kinds(p) == {"app.bin": "update", "README.txt": "keep", "new.cfg": "add",
                        "with space (1).txt": "stale", "mine.txt": "extra"}
    assert (dest / "with space (1).txt").exists()  # no --delete: kept

    p = sync.sync(c, PKG, "stable", dest, delete=True)
    assert kinds(p)["with space (1).txt"] == "delete"
    assert not (dest / "with space (1).txt").exists()
    assert (dest / "mine.txt").read_text() == "local notes"  # never written by sync: never deleted
    assert json.loads((dest / sync.STATE_NAME).read_text())["version"] == "1.1.0"


def test_delete_spares_files_changed_locally(released):
    env = released
    dest = env.tmp / "out"
    c = client(env)
    sync.sync(c, PKG, "stable", dest)
    (dest / "README.txt").write_bytes(b"edited")
    publish(env, "2.0.0", {"app.bin": b"A" * 5000})
    p = sync.sync(c, PKG, "stable", dest, delete=True)
    assert kinds(p)["README.txt"] == "extra" and (dest / "README.txt").read_bytes() == b"edited"
    assert kinds(p)["with space (1).txt"] == "delete"


def test_local_corruption_is_found_and_repaired(released):
    env = released
    dest = env.tmp / "out"
    c = client(env)
    sync.sync(c, PKG, "stable", dest)
    f = dest / "app.bin"
    before = f.stat()
    f.write_bytes(b"Z" * 5000)  # same size
    os.utime(f, ns=(before.st_atime_ns, before.st_mtime_ns))  # and the old mtime: only a hash notices
    assert kinds(sync.plan(c, PKG, "stable", dest))["app.bin"] == "keep"
    p = sync.sync(c, PKG, "stable", dest, verify=True)
    assert kinds(p)["app.bin"] == "update"
    assert f.read_bytes() == b"A" * 5000


def test_exact_version_pin(released):
    env = released
    publish(env, "1.1.0", {"app.bin": b"new"})
    p = sync.sync(client(env), PKG, "1.0.0", env.tmp / "out")
    assert p.version == "1.0.0" and (env.tmp / "out" / "app.bin").read_bytes() == b"A" * 5000


def test_channel_resolved_once_no_mixed_release(released):
    """The channel moves after planning: every file still comes from the version resolved at the start."""
    env = released
    c = client(env)
    p = sync.plan(c, PKG, "stable", env.tmp / "out")
    publish(env, "1.1.0", {"app.bin": b"B" * 5000, "README.txt": b"other", "with space (1).txt": b"t"})
    sync.apply(c, p)
    assert (env.tmp / "out" / "app.bin").read_bytes() == b"A" * 5000
    assert (env.tmp / "out" / "README.txt").read_bytes() == b"hello"


# --- negative cases --------------------------------------------------------------------------------

def test_tampered_server_file_is_rejected_and_old_file_kept(released):
    env = released
    dest = env.tmp / "out"
    c = client(env)
    sync.sync(c, PKG, "stable", dest)
    publish(env, "1.1.0", {"app.bin": b"C" * 5000, "README.txt": b"hello", "with space (1).txt": b"s"})
    a, path = env.repo.asset(PKG, "1.1.0", "app.bin")
    path.chmod(0o644)
    path.write_bytes(b"E" * 5000)
    with pytest.raises(TrustError, match="SHA-256"):
        sync.sync(c, PKG, "stable", dest)
    assert (dest / "app.bin").read_bytes() == b"A" * 5000  # untouched, no partial file
    assert not [f for f in os.listdir(dest) if f.endswith(sync.TEMP_SUFFIX)]
    assert json.loads((dest / sync.STATE_NAME).read_text())["version"] == "1.0.0"


@pytest.mark.parametrize("bad", ["../escape", "/etc/passwd", "a/b", "..", ".hidden", "a\\b", "x\x00y", ""])
def test_unsafe_names_from_server_are_refused(bad):
    with pytest.raises(sync.SyncError):
        sync.check_name(bad)


def test_hostile_manifest_names_refused(released, monkeypatch):
    env = released
    c = client(env)
    real = c.manifest

    def evil(package, refreshed=None):
        m = real(package, refreshed)
        m["versions"]["1.0.0"]["assets"][0]["name"] = "../../outside"
        return m

    monkeypatch.setattr(c, "manifest", evil)
    with pytest.raises(sync.SyncError, match="unsafe"):
        sync.sync(c, PKG, "stable", env.tmp / "out" / "inner")
    assert not (env.tmp / "outside").exists() and not (env.tmp / "out").exists()


def test_case_collisions_refused(released, monkeypatch):
    env = released
    c = client(env)
    real = c.manifest

    def evil(package, refreshed=None):
        m = real(package, refreshed)
        a = dict(m["versions"]["1.0.0"]["assets"][0])
        a["name"] = a["name"].upper()
        m["versions"]["1.0.0"]["assets"].append(a)
        return m

    monkeypatch.setattr(c, "manifest", evil)
    with pytest.raises(sync.SyncError, match="case"):
        sync.plan(c, PKG, "stable", env.tmp / "out")


def test_symlink_in_destination_is_replaced_not_followed(released, tmp_path):
    env = released
    dest = env.tmp / "out"
    dest.mkdir()
    victim = tmp_path / "victim.txt"
    victim.write_text("do not touch")
    (dest / "README.txt").symlink_to(victim)
    p = sync.sync(client(env), PKG, "stable", dest)
    assert kinds(p)["README.txt"] == "update"
    assert victim.read_text() == "do not touch"
    assert not (dest / "README.txt").is_symlink() and (dest / "README.txt").read_bytes() == b"hello"


def test_delete_never_follows_symlinks(released, tmp_path):
    env = released
    dest = env.tmp / "out"
    c = client(env)
    sync.sync(c, PKG, "stable", dest)
    victim = tmp_path / "victim.txt"
    victim.write_bytes(b"s")
    (dest / "with space (1).txt").unlink()
    (dest / "with space (1).txt").symlink_to(victim)
    publish(env, "2.0.0", {"app.bin": b"A" * 5000})
    p = sync.sync(c, PKG, "stable", dest, delete=True)
    assert kinds(p)["with space (1).txt"] == "extra"
    assert victim.read_bytes() == b"s"


def test_folder_with_release_file_name_refused(released):
    env = released
    dest = env.tmp / "out"
    (dest / "app.bin").mkdir(parents=True)
    with pytest.raises(sync.SyncError, match="is a folder"):
        sync.plan(client(env), PKG, "stable", dest)


def test_folder_synced_from_another_package_refused(released):
    env = released
    dest = env.tmp / "out"
    sync.sync(client(env), PKG, "stable", dest)
    upload(env.tc, env.admin, "other-pkg", "1.0.0", {"o.txt": b"o"}, channel="stable")
    with pytest.raises(sync.SyncError, match="another folder"):
        sync.plan(client(env), "other-pkg", "stable", dest)


def test_unknown_ref_refused(released):
    with pytest.raises(TrustError, match="no channel or version"):
        sync.plan(client(released), PKG, "nightly", released.tmp / "out")


def test_private_package_needs_a_token_that_may_read_it(released):
    env = released
    with env.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET visibility='private' WHERE name='raw'")
    with pytest.raises(TrustError):
        sync.sync(client(env, sub="anon"), PKG, "stable", env.tmp / "dest-anon")
    assert not (env.tmp / "dest-anon").exists()
    with pytest.raises(TrustError):  # a token for other packages does not unlock this one
        sync.sync(client(env, token=env.build, sub="other"), PKG, "stable", env.tmp / "dest-other")
    p = sync.sync(client(env, token=env.admin, sub="adm"), PKG, "stable", env.tmp / "dest-adm")
    assert (env.tmp / "dest-adm" / "app.bin").read_bytes() == b"A" * 5000 and p.version == "1.0.0"


def test_cli_dry_run_and_json(released, monkeypatch, capsys):
    env = released
    c = client(env)
    monkeypatch.setattr(cli, "Client", lambda *a, **k: c)
    dest = env.tmp / "cli"
    cli.main(["sync", f"{PKG}@stable", str(dest), "--dry-run"])
    out = capsys.readouterr().out
    assert "would add" in out and "dry run: 3 added" in out and not dest.exists()
    cli.main(["sync", f"{PKG}@stable", str(dest), "--json"])
    data = json.loads(capsys.readouterr().out)
    assert data["version"] == "1.0.0" and {a["action"] for a in data["actions"]} == {"add"}
    cli.main(["sync", f"{PKG}@1.0.0", str(dest)])
    assert "0 added, 0 updated, 3 unchanged" in capsys.readouterr().out
