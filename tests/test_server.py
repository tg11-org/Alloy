import json

import pytest

from alloy import crypto
from alloy.client.api import Client, HTTPError
from alloy.client.trust import TrustError
from alloy import metadata as md

from conftest import upload


def client(env, sub="c1", token=None):
    c = Client("http://testserver", state_dir=env.tmp / sub, transport=env.transport, token=token)
    c.trust.bootstrap(env.root)
    return c


def test_publish_promote_pull(env):
    r = upload(env.tc, env.build, "misery-pack", "1.0.0", {"misery.pak": b"PAK" * 1000, "README.txt": b"hi"},
               description="MISERY content pack", readme="# MISERY\nLoader below.")
    assert r.status_code == 201, r.text
    # build token cannot promote
    r = env.tc.put("/v1/packages/misery-pack/channels/stable", json={"version": "1.0.0"},
                   headers={"Authorization": f"Bearer {env.build}"})
    assert r.status_code == 403
    r = env.tc.put("/v1/packages/misery-pack/channels/stable", json={"version": "1.0.0"},
                   headers={"Authorization": f"Bearer {env.promoter}"})
    assert r.status_code == 200, r.text

    c = client(env)
    files = c.pull("misery-pack", "stable", env.tmp / "out")
    assert {f.name for f in files} == {"misery.pak", "README.txt"}
    assert (env.tmp / "out" / "misery.pak").read_bytes() == b"PAK" * 1000
    assert c.latest("misery-pack") == "1.0.0"

    latest = env.tc.get("/v1/misery-pack/stable/latest").json()
    assert latest["version"] == "1.0.0"
    assert latest["assets"][0]["sha256"] == crypto.sha256_hex(b"hi")

    page = env.tc.get("/packages/misery-pack")
    assert page.status_code == 200 and "MISERY content pack" in page.text and "<h1>MISERY</h1>" in page.text
    assert env.tc.get("/").status_code == 200


def test_versions_are_immutable(env):
    assert upload(env.tc, env.build, "misery-pack", "1.0.0", {"a": b"1"}).status_code == 201
    r = upload(env.tc, env.build, "misery-pack", "1.0.0", {"a": b"2"})
    assert r.status_code == 409


def test_scopes(env):
    assert upload(env.tc, env.build, "forge-tools", "1.0", {"a": b"1"}).status_code == 403
    assert upload(env.tc, "alloy_nope", "misery-pack", "1.0", {"a": b"1"}).status_code == 403
    assert upload(env.tc, env.admin, "forge-tools", "1.0", {"a": b"1"}).status_code == 201


def test_bad_names_rejected(env):
    for name in ("../etc", "metadata", "UPPER"):
        assert upload(env.tc, env.admin, name, "1.0", {"a": b"1"}).status_code in (400, 404, 405)
    assert upload(env.tc, env.admin, "ok", "1.0", {"../x": b"1"}).status_code == 400


def test_cannot_delete_version_on_channel(env):
    upload(env.tc, env.promoter, "misery-pack", "1.0.0", {"a": b"1"}, channel="stable")
    h = {"Authorization": f"Bearer {env.admin}"}
    assert env.tc.delete("/v1/packages/misery-pack/versions/1.0.0", headers=h).status_code == 409
    upload(env.tc, env.promoter, "misery-pack", "1.0.1", {"a": b"2"}, channel="stable")
    assert env.tc.delete("/v1/packages/misery-pack/versions/1.0.0", headers=h).status_code == 200
    assert env.repo.db.connect().execute("SELECT count(*) FROM versions").fetchone()[0] == 1


def test_tampered_file_is_rejected(env):
    upload(env.tc, env.promoter, "misery-pack", "1.0.0", {"misery.pak": b"good"}, channel="stable")
    a, path = env.repo.asset("misery-pack", "1.0.0", "misery.pak")
    path.chmod(0o644)
    path.write_bytes(b"evil")
    with pytest.raises(TrustError, match="SHA-256"):
        client(env).pull("misery-pack", "stable", env.tmp / "out")
    assert not (env.tmp / "out" / "misery.pak").exists()


def test_rollback_and_freeze_detected(env):
    upload(env.tc, env.promoter, "misery-pack", "1.0.0", {"a": b"1"}, channel="stable")
    old_ts = env.repo.latest_meta("timestamp")
    upload(env.tc, env.promoter, "misery-pack", "1.0.1", {"a": b"2"}, channel="stable")
    c = client(env)
    assert c.latest("misery-pack") == "1.0.1"

    class Replay:
        def __init__(self, inner):
            self.inner = inner

        def request(self, method, path, body=None, headers=None):
            if path == "/v1/metadata/timestamp.json":
                return 200, old_ts
            return self.inner.request(method, path, body, headers)

        def download(self, path, out):
            return self.inner.download(path, out)

    c.t = Replay(env.transport)
    with pytest.raises(md.RollbackError):
        c.latest("misery-pack")


def test_expired_timestamp_rejected(env):
    upload(env.tc, env.promoter, "misery-pack", "1.0.0", {"a": b"1"}, channel="stable")
    env.repo.cfg.timestamp_lifetime = -10
    with env.repo.db.connect() as conn:
        env.repo._sign_timestamp(conn)
    with pytest.raises(md.ExpiredError):
        client(env).latest("misery-pack")


def test_resign_refreshes_expiry(env):
    upload(env.tc, env.promoter, "misery-pack", "1.0.0", {"a": b"1"}, channel="stable")
    env.repo.cfg.timestamp_lifetime = 1
    with env.repo.db.connect() as conn:
        env.repo._sign_timestamp(conn)
    env.repo.cfg.timestamp_lifetime = 86400
    assert "timestamp" in env.repo.resign_if_needed()
    assert client(env).latest("misery-pack") == "1.0.0"


def test_root_rotation_reaches_clients(env):
    from alloy.keys import HybridKey
    from conftest import FAST

    upload(env.tc, env.promoter, "misery-pack", "1.0.0", {"a": b"1"}, channel="stable")
    c = client(env)
    assert c.latest("misery-pack") == "1.0.0"
    new_root = HybridKey.generate("root", FAST)
    signed = md.build_root(2, md.utcnow() + md.dt.timedelta(days=365), {
        "root": [new_root.public_only()],
        "release": [env.repo.online_key("release").public_only()],
        "timestamp": [env.repo.online_key("timestamp").public_only()],
    })
    env.repo.import_root(md.sign("root", signed, [env.root_key, new_root]))
    assert c.latest("misery-pack") == "1.0.0"
    assert c.trust.root()["signed"]["version"] == 2


def test_bootstrap_by_fingerprint(env):
    c = Client("http://testserver", state_dir=env.tmp / "fp", transport=env.transport)
    with pytest.raises(TrustError, match="fingerprint"):
        c.bootstrap(fingerprint="00" * 32)
    c.bootstrap(fingerprint=md.root_fingerprint(env.root))


def test_client_publish_and_prune(env):
    c = client(env, token=env.promoter)
    f = env.tmp / "loader.zip"
    for i in range(5):
        f.write_bytes(b"zip%d" % i)
        c.publish("misery-loader", f"0.{i}", [f], channel="stable" if i == 1 else None,
                  description="UE4SS + MISERY SDK loader")
    with pytest.raises(HTTPError) as e:
        c.publish("misery-loader", "0.1", [f])
    assert e.value.status == 409
    removed = env.repo.prune(keep=2)
    assert set(removed) == {"misery-loader@0.0", "misery-loader@0.2"}  # 0.1 is pinned by stable
    assert set(c.manifest("misery-loader")["versions"]) == {"0.1", "0.3", "0.4"}


def test_audit_log(env):
    upload(env.tc, env.promoter, "misery-pack", "1.0.0", {"a": b"1"}, channel="stable")
    actions = [r["action"] for r in env.repo.db.connect().execute("SELECT action FROM audit")]
    assert {"package.create", "version.publish", "channel.set", "root.import"} <= set(actions)


def test_download_stats(env):
    upload(env.tc, env.promoter, "misery-pack", "1.0.0", {"a": b"1"}, channel="stable")
    for _ in range(3):
        assert env.tc.get("/files/misery-pack/1.0.0/a").status_code == 200
    assert env.repo.db.connect().execute("SELECT sum(count) FROM downloads").fetchone()[0] == 3


def test_backup_and_restore(env, tmp_path):
    from alloy.server import cli

    upload(env.tc, env.promoter, "misery-pack", "1.0.0", {"a": b"payload"}, channel="stable")
    cfgfile = tmp_path / "a.toml"
    cfgfile.write_text(f'[storage]\ndata_dir = "{env.cfg.data_dir}"\n')
    cli.main(["-c", str(cfgfile), "backup", str(tmp_path / "bk"), "--include-keys"])
    cfg2 = tmp_path / "b.toml"
    cfg2.write_text(f'[storage]\ndata_dir = "{tmp_path / "restored"}"\n')
    cli.main(["-c", str(cfg2), "restore", str(tmp_path / "bk")])
    from alloy.config import load
    from alloy.server.service import Repository

    r2 = Repository(load(cfg2))
    assert r2.resolve("misery-pack", "stable")["version"]["version"] == "1.0.0"
    assert r2.latest_meta("timestamp") == env.repo.latest_meta("timestamp")


def test_delete_package(env):
    assert upload(env.tc, env.admin, "alloy-smoketest", "0.0.1", {"a": b"smoke"}, channel="test").status_code == 201
    upload(env.tc, env.promoter, "misery-pack", "1.0.0", {"a": b"keep"}, channel="stable")
    c = client(env)
    assert c.latest("alloy-smoketest", "test") == "0.0.1"
    env.repo.delete_package("alloy-smoketest")
    with pytest.raises(TrustError, match="no package"):
        c.manifest("alloy-smoketest")
    assert c.latest("misery-pack") == "1.0.0"
    assert "alloy-smoketest" not in env.tc.get("/").text
    assert env.tc.get("/files/alloy-smoketest/0.0.1/a").status_code == 404
