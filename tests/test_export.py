"""The read-only export tree that rsync/SFTP clients would read."""

import os
import shutil

import pytest

from alloy.client import sync
from alloy.client.api import Client
from alloy.server import export, orgs

from conftest import upload

PKG = "example-pkg"


@pytest.fixture
def ex(env):
    env.repo.cfg.export_dir = env.tmp / "export"
    env.repo.cfg.export_repositories = ["raw"]
    env.repo.cfg.export_keep_hours = 6
    return env


def publish(env, version, files, channel="stable", package=PKG):
    r = upload(env.tc, env.admin, package, version, files, channel=channel)
    assert r.status_code == 201, r.text


def cur(env):
    return env.repo.cfg.export_dir / export.CURRENT


def gens(env):
    return sorted(p for p in os.listdir(env.repo.cfg.export_dir) if p.startswith(export.GEN_PREFIX))


def test_off_by_default(env):
    publish(env, "1.0.0", {"a.bin": b"a"})
    assert env.repo.refresh_export() is None
    assert not (env.tmp / "export").exists()


def test_publish_builds_tree_of_hard_links(ex):
    publish(ex, "1.0.0", {"app.bin": b"A" * 100, "README.txt": b"hi"})
    rel = cur(ex) / PKG / "stable"
    assert (rel / "app.bin").read_bytes() == b"A" * 100
    assert (cur(ex) / PKG / "versions" / "1.0.0" / "README.txt").read_bytes() == b"hi"
    sums = (rel / ".SHA256SUMS").read_text()
    a, _ = ex.repo.asset(PKG, "1.0.0", "app.bin")
    assert f"{a['sha256']}  app.bin\n" in sums
    blob = ex.repo.storage.path(a["sha256"])
    assert os.stat(rel / "app.bin").st_ino == os.stat(blob).st_ino  # no extra disk
    assert (rel / "app.bin").stat().st_mode & 0o777 == 0o644
    assert (cur(ex) / "README.txt").exists() and os.path.islink(cur(ex))


def test_unchanged_refresh_is_a_no_op(ex):
    publish(ex, "1.0.0", {"a.bin": b"a"})
    assert ex.repo.refresh_export() is None
    assert len(gens(ex)) == 1


def test_channel_move_publishes_new_generation_and_keeps_old_intact(ex):
    publish(ex, "1.0.0", {"a.bin": b"one"})
    old = os.path.realpath(cur(ex))
    publish(ex, "2.0.0", {"a.bin": b"two"})
    assert (cur(ex) / PKG / "stable" / "a.bin").read_bytes() == b"two"
    # a transfer that started on the old generation still sees one whole release
    assert open(os.path.join(old, PKG, "stable", "a.bin"), "rb").read() == b"one"
    assert len(gens(ex)) == 2


def test_old_generations_expire(ex):
    ex.repo.cfg.export_keep_hours = 0
    publish(ex, "1.0.0", {"a.bin": b"one"})
    publish(ex, "2.0.0", {"a.bin": b"two"})
    assert len(gens(ex)) == 1


def test_private_repository_is_never_exported_and_old_copies_are_purged(ex):
    publish(ex, "1.0.0", {"a.bin": b"one"})
    publish(ex, "1.1.0", {"a.bin": b"two"})
    assert len(gens(ex)) == 2
    with ex.repo.db.connect() as conn:
        r = conn.execute("SELECT * FROM repositories WHERE name='raw'").fetchone()
        orgs.set_repo_visibility(conn, r, "private", "test")
    ex.repo.refresh_export()
    assert not (cur(ex) / PKG).exists()
    assert len(gens(ex)) == 1  # no older generation still holds the now-private files


def test_admin_visibility_change_refreshes_export(ex, monkeypatch):
    calls = []
    monkeypatch.setattr(ex.repo, "refresh_export", lambda *a, **k: calls.append(1))
    from alloy.server import cli
    cfg_file = ex.tmp / "alloy.toml"
    cfg_file.write_text(f'[storage]\ndata_dir = "{ex.cfg.data_dir}"\n')
    monkeypatch.setattr(cli, "_repo", lambda args: ex.repo)
    cli.main(["-c", str(cfg_file), "repo", "set", "raw", "--visibility", "private"])
    assert calls


def test_only_listed_repositories(ex):
    ex.repo.create_repository("internal")
    upload(ex.tc, ex.admin, "other-pkg", "1.0.0", {"o.txt": b"o"}, repository="internal", channel="stable")
    publish(ex, "1.0.0", {"a.bin": b"a"})
    assert (cur(ex) / PKG).is_dir() and not (cur(ex) / "other-pkg").exists()


def test_deleted_version_leaves_the_tree(ex):
    publish(ex, "1.0.0", {"a.bin": b"one"})
    publish(ex, "2.0.0", {"a.bin": b"two"})
    r = ex.tc.delete(f"/v1/packages/{PKG}/versions/1.0.0", headers={"Authorization": f"Bearer {ex.admin}"})
    assert r.status_code == 200, r.text
    assert not (cur(ex) / PKG / "versions" / "1.0.0").exists()
    assert (cur(ex) / PKG / "versions" / "2.0.0" / "a.bin").exists()


def test_reserved_channel_name_not_exported(ex):
    publish(ex, "1.0.0", {"a.bin": b"one"}, channel="versions")
    assert (cur(ex) / PKG / "versions" / "1.0.0" / "a.bin").exists()
    assert not (cur(ex) / PKG / "versions" / "a.bin").exists()


def test_export_failure_never_breaks_publishing(ex):
    ex.repo.cfg.export_dir = ex.tmp / "not-a-dir"
    ex.repo.cfg.export_dir.write_text("file in the way")
    publish(ex, "1.0.0", {"a.bin": b"a"})  # still 201
    with pytest.raises(Exception):
        ex.repo.refresh_export(strict=True)


def test_unsafe_names_refused():
    for bad in ("..", ".hidden", "a/b", ""):
        with pytest.raises(ValueError):
            export._safe(bad)


def test_rsynced_copy_verifies_with_alloyctl_sync(ex):
    """What a client does after `rsync alloy-sync:example-pkg/stable/ ./dir`: check it against the signed manifest."""
    publish(ex, "1.0.0", {"app.bin": b"A" * 100, "README.txt": b"hi"})
    dest = ex.tmp / "copy"
    shutil.copytree(cur(ex) / PKG / "stable", dest)
    c = Client("http://testserver", state_dir=ex.tmp / "c", transport=ex.transport)
    c.trust.bootstrap(ex.root)
    p = sync.plan(c, PKG, "1.0.0", dest, verify=True)
    assert {a.name: a.kind for a in p.actions} == {"app.bin": "keep", "README.txt": "keep",
                                                    ".SHA256SUMS": "extra", ".alloy-release.json": "extra"}
    (dest / "app.bin").write_bytes(b"X" * 100)
    assert {a.name: a.kind for a in sync.plan(c, PKG, "1.0.0", dest, verify=True).actions}["app.bin"] == "update"


def test_cli_build_and_status(ex, capsys, monkeypatch):
    from alloy.server import cli
    monkeypatch.setattr(cli, "_repo", lambda args: ex.repo)
    publish(ex, "1.0.0", {"a.bin": b"a"})
    cli.main(["export", "build"])
    assert "already up to date" in capsys.readouterr().out
    cli.main(["export", "build", "--force"])
    assert "published" in capsys.readouterr().out
    cli.main(["export", "status"])
    assert PKG in capsys.readouterr().out
    cli.main(["export", "clear"])
    assert not gens(ex) and not os.path.lexists(cur(ex))
