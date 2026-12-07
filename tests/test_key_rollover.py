"""Upgrading keys without locking anyone out.

Two promises, for every kind of key Alloy has (root, release/timestamp, apt):
  * a machine that only knows an OLD key (pinned root v1 years ago, old keyring package) still walks
    forward to the new keys and keeps getting updates, even after the old root has expired;
  * a machine that only knows the NEWEST key can still verify things signed before the rotation.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from alloy import formats, metadata as md
from alloy.client import bundle
from alloy.client.api import Client, export_bundle
from alloy.client.trust import TrustStore
from alloy.keys import HybridKey
from alloy.openpgp import SigningKey, split_certificates
from alloy.server import cli as server_cli
from alloy.server import keyring_deb
from alloy.server.apt import deb_control

from conftest import FAST, TestTransport, upload

DAY = md.dt.timedelta(days=1)


def client(env, sub="c", pin=False):
    c = Client("http://testserver", state_dir=env.tmp / sub, transport=TestTransport(env.tc))
    if pin:
        c.bootstrap(fingerprint=md.root_fingerprint(env.root))
    return c


def cfgfile(env):
    p = env.tmp / "alloy.toml"
    p.write_text(f'[server]\npublic_url = "http://testserver"\n[storage]\ndata_dir = "{env.cfg.data_dir}"\n')
    return str(p)


def online(env):
    return {"release": [env.repo.online_key("release").public_only()],
            "timestamp": [env.repo.online_key("timestamp").public_only()]}


# --- root chain: offline helpers ---------------------------------------------------------------

def chain_with_expired_roots():
    """v1 and v2 expired long ago; v3 is current and moved to a new root key."""
    k1, k3 = HybridKey.generate("root", FAST), HybridKey.generate("root", FAST)
    rel, ts = HybridKey.generate("release", FAST), HybridKey.generate("timestamp", FAST)
    holders = {"root": [k1.public_only()], "release": [rel.public_only()], "timestamp": [ts.public_only()]}
    past = md.utcnow() - 400 * DAY
    v1 = md.sign("root", md.build_root(1, past, holders), [k1])
    v2 = md.sign("root", md.next_root(v1, past + 30 * DAY), [k1])
    v3 = md.sign("root", md.next_root(v2, md.utcnow() + 365 * DAY, replace_root=[k3.public_only()]), [k1, k3])
    return [v1, v2, v3], (k1, k3)


def fetcher(envs):
    by_v = {e["signed"]["version"]: md.dumps(e) for e in envs}
    return lambda v: by_v.get(v)


def test_client_pinned_to_expired_root_walks_forward(tmp_path):
    envs, _ = chain_with_expired_roots()
    ts = TrustStore(tmp_path / "t")
    ts.bootstrap(envs[0], md.root_fingerprint(envs[0]))  # pinning an expired root is fine
    root = ts.update_root(fetcher(envs))
    assert root["version"] == 3
    assert sorted(ts.history()) == [1, 2, 3]


def test_newest_root_expired_is_refused(tmp_path):
    envs, _ = chain_with_expired_roots()
    ts = TrustStore(tmp_path / "t")
    ts.bootstrap(envs[0])
    with pytest.raises(md.ExpiredError):
        ts.update_root(fetcher(envs[:2]))  # the server never got a renewed root


def test_client_pinned_to_newest_backfills_history(tmp_path):
    envs, _ = chain_with_expired_roots()
    ts = TrustStore(tmp_path / "t")
    ts.bootstrap(envs[2])  # only knows today's root (e.g. shipped inside a new installer)
    ts.update_root(fetcher(envs))
    assert sorted(ts.history()) == [1, 2, 3]  # across the root key change, thanks to the hash link
    assert [r["version"] for r in ts.chain()] == [3, 2, 1]


def test_backward_walk_without_hash_link():
    k = HybridKey.generate("root", FAST)
    rel, ts = HybridKey.generate("release", FAST), HybridKey.generate("timestamp", FAST)
    holders = {"root": [k.public_only()], "release": [rel.public_only()], "timestamp": [ts.public_only()]}
    v1 = md.sign("root", md.build_root(1, md.utcnow() + DAY, holders), [k])
    v2 = md.sign("root", md.build_root(2, md.utcnow() + DAY, holders), [k])  # like tg11's real v1 -> v2
    assert md.verify_root_predecessor(md.own_signatures(v2), v1)["version"] == 1

    # An attacker forges a "v1" with their own root key and slips their signature onto v2.
    evil = HybridKey.generate("root", FAST)
    fake = md.sign("root", md.build_root(1, md.utcnow() + DAY, {**holders, "root": [evil.public_only()]}), [evil])
    tampered = md.add_signatures(json.loads(md.dumps(v2)), "root", [evil])
    md.verify_role(tampered, "root", v2["signed"])  # still a valid v2...
    with pytest.raises(md.SignatureError):
        md.verify_root_predecessor(md.own_signatures(tampered), fake)  # ...but cannot vouch for the fake


def test_hash_link_rejects_a_different_predecessor():
    envs, (k1, _) = chain_with_expired_roots()
    other = json.loads(md.dumps(envs[1]))
    other["signed"]["expires"] = md.iso(md.utcnow())
    other = md.sign("root", other["signed"], [k1])  # validly signed, but not the v2 that v3 recorded
    with pytest.raises(md.SignatureError, match="records"):
        md.verify_root_predecessor(envs[2], other)


def test_next_root_keeps_keys_and_handles_drop_and_revoke():
    envs, _ = chain_with_expired_roots()
    v3 = envs[2]
    rel2 = HybridKey.generate("release", FAST)
    s = md.next_root(v3, md.utcnow() + DAY, add={"release": [rel2.public_only()]},
                     add_openpgp={"apt": ["aa" * 20]})
    assert len(s["roles"]["release"]["keyids"]) == 4 and s["openpgp"]["apt"] == ["AA" * 20]
    assert s["previous"] == md.root_link(v3) and s["version"] == 4
    old_ids = set(v3["signed"]["roles"]["release"]["keyids"])
    env4 = {"signed": s, "signatures": []}
    s5 = md.next_root(env4, md.utcnow() + DAY, revoke_keyids=old_ids, drop_openpgp=["AA" * 20])
    assert set(s5["roles"]["release"]["keyids"]) == {k.keyid for k in rel2.keys}
    assert set(s5["revoked_keyids"]) == old_ids and "openpgp" not in s5
    assert not old_ids & set(s5["keys"])
    with pytest.raises(ValueError, match="no keys left"):
        md.next_root(env4, md.utcnow() + DAY, drop_keyids=set(s["roles"]["timestamp"]["keyids"]))


def test_old_clients_ignore_new_root_fields():
    """Roots with `previous`/`revoked_keyids` stay valid for the 0.2 verification rules."""
    envs, _ = chain_with_expired_roots()
    md.verify_root_update(envs[1]["signed"], envs[2])
    assert "previous" in envs[2]["signed"]


# --- release key rotation end to end -------------------------------------------------------------

@pytest.fixture
def released(env):
    upload(env.tc, env.promoter, "misery-tg11", "0.19.0", {"Setup.exe": b"MZ" + b"\0" * 999}, channel="test")
    return env


def rotate_online_keys(env, *, revoke=False):
    """The documented zero-downtime rollover, through the real `alloy` commands."""
    c = cfgfile(env)
    kd = env.cfg.key_dir
    rk = env.tmp / "root.alkey"
    if not rk.exists():
        env.root_key.save(rk, include_private=True)
    cur = env.tmp / f"root-v{env.repo.current_root()['signed']['version']}.alroot"
    cur.write_bytes(formats.dump_root(md.dumps(env.repo.current_root())))
    algs = ["--algorithms", ",".join(FAST)]
    server_cli.main(["-c", c, "keys", "generate-online", "--next", *algs])
    v = env.repo.current_root()["signed"]["version"]
    server_cli.main(["root", "renew", "--previous", str(cur), "--root-key", str(rk),
                     "--release-pub", str(kd / "release.next.pub"), "--timestamp-pub", str(kd / "timestamp.next.pub"),
                     "--out", str(env.tmp / f"root-v{v + 1}.alroot")])
    server_cli.main(["-c", c, "root", "import", str(env.tmp / f"root-v{v + 1}.alroot")])
    old_pubs = {}
    for role in ("release", "timestamp"):
        old_pubs[role] = env.tmp / f"old-{role}.pub"
        env.repo.online_key(role).public_only().save(old_pubs[role], include_private=False)
    server_cli.main(["-c", c, "keys", "activate-online"])
    flag = "--revoke-pub" if revoke else "--drop-pub"
    server_cli.main(["root", "renew", "--previous", str(env.tmp / f"root-v{v + 1}.alroot"), "--root-key", str(rk),
                     flag, str(old_pubs["release"]), flag, str(old_pubs["timestamp"]),
                     "--out", str(env.tmp / f"root-v{v + 2}.alroot")])
    server_cli.main(["-c", c, "root", "import", str(env.tmp / f"root-v{v + 2}.alroot")])
    return env.tmp / f"root-v{v + 2}.alroot"


def test_online_key_rollover_never_breaks_a_client(released):
    env = released
    old = client(env, "old")
    old.bootstrap(fingerprint=md.root_fingerprint(env.root))
    assert old.latest("misery-tg11", "test") == "0.19.0"
    before = {k.keyid for k in env.repo.online_key("release").keys}
    rotate_online_keys(env)
    assert {k.keyid for k in env.repo.online_key("release").keys}.isdisjoint(before)
    assert old.latest("misery-tg11", "test") == "0.19.0"  # pinned to v1, follows v2 and v3
    assert old.trust.root()["signed"]["version"] == 3
    upload(env.tc, env.promoter, "misery-tg11", "0.20.0", {"Setup.exe": b"MZ2"}, channel="test")
    assert old.latest("misery-tg11", "test") == "0.20.0"


def test_newest_key_only_verifies_bundle_from_before_rotation(released, tmp_path):
    env = released
    out = tmp_path / "old.alloy"
    export_bundle(client(env, "exporter", pin=True), "misery-tg11", "test", out)  # carries root v1 only
    newest = rotate_online_keys(env)

    fresh = client(env, "fresh")
    fresh.bootstrap(root_file=newest)  # knows only root v3; v1's release key is gone from it
    v = bundle.verify(out, fresh.trust)
    assert v.manifest["name"] == "misery-tg11"
    assert any("since rotated" in w for w in v.warnings)

    # And a machine that only ever trusted v1 verifies a bundle exported after the rotation.
    out2 = tmp_path / "new.alloy"
    export_bundle(fresh, "misery-tg11", "test", out2)
    v2 = bundle.verify(out2, TrustStore(tmp_path / "v1-only"), fingerprint=md.root_fingerprint(env.root))
    assert v2.root["version"] == 3 and not v2.warnings


def test_revoked_key_is_not_honoured_for_old_bundles(released, tmp_path):
    env = released
    out = tmp_path / "old.alloy"
    export_bundle(client(env, "exporter", pin=True), "misery-tg11", "test", out)
    newest = rotate_online_keys(env, revoke=True)
    fresh = client(env, "fresh")
    fresh.bootstrap(root_file=newest)
    with pytest.raises(md.SignatureError):
        bundle.verify(out, fresh.trust)


def test_activate_refuses_before_root_lists_next_keys(env, capsys):
    c = cfgfile(env)
    server_cli.main(["-c", c, "keys", "generate-online", "--next", "--algorithms", ",".join(FAST)])
    with pytest.raises(SystemExit, match="does not list"):
        server_cli.main(["-c", c, "keys", "activate-online"])
    server_cli.main(["-c", c, "keys", "status"])
    assert "NOT listed in root" in capsys.readouterr().out


def test_root_expiry_warning_and_health(env):
    assert env.repo.root_expiry_warning() is None
    assert env.repo.root_expiry_warning(days=400) is not None
    h = env.tc.get("/healthz").json()
    assert h["root_version"] == 1 and h["root_expires"] == env.root["signed"]["expires"]


# --- apt key rollover ------------------------------------------------------------------------------

HAVE_GPGV = shutil.which("gpgv") is not None


def gpgv_ok(tmp: Path, keyring: bytes, *files: Path) -> bool:
    kr = tmp / f"kr-{os.urandom(4).hex()}.gpg"
    kr.write_bytes(keyring)
    # gpgv's exit code is non-zero when ANY signature lacks its key; apt instead reads the status lines and
    # accepts a file with one good signature and no bad ones. Check what apt checks.
    out = subprocess.run(["gpgv", "--status-fd", "1", "--keyring", str(kr), *map(str, files)],
                         capture_output=True, text=True).stdout
    return "[GNUPG:] GOODSIG" in out and "[GNUPG:] BADSIG" not in out


@pytest.fixture
def apt(env):
    env.repo.create_repository("tg11", "hosted", "apt")
    env.repo.apt.generate_key("old key")
    return env


def certify(env, *fprs):
    v = env.repo.current_root()["signed"]["version"]
    signed = md.next_root(env.repo.current_root(), md.utcnow() + 365 * DAY, add_openpgp={"apt": list(fprs)})
    env.repo.import_root(md.sign("root", signed, [env.root_key]))
    assert env.repo.current_root()["signed"]["version"] == v + 1


@pytest.mark.skipif(not HAVE_GPGV, reason="gpgv not installed")
def test_apt_rollover_old_and_new_keyrings_both_verify(apt, tmp_path):
    old = apt.repo.apt.signing_key()
    new = apt.repo.apt.add_key("new key")
    with apt.repo.db.connect() as conn:  # an empty "stable" dist, signed by both keys
        apt.repo.apt._generate(conn, conn.execute("SELECT * FROM repositories WHERE name='tg11'").fetchone(), "stable")
    ir = tmp_path / "InRelease"
    ir.write_bytes(apt.tc.get("/apt/tg11/dists/stable/InRelease").content)
    rel, sig = tmp_path / "Release", tmp_path / "Release.gpg"
    rel.write_bytes(apt.tc.get("/apt/tg11/dists/stable/Release").content)
    sig.write_bytes(apt.tc.get("/apt/tg11/dists/stable/Release.gpg").content)
    for key in (old, new):  # a machine holding only one of the two keys
        assert gpgv_ok(tmp_path, key.certificate(), ir)
        assert gpgv_ok(tmp_path, key.certificate(), sig, rel)
    assert not gpgv_ok(tmp_path, SigningKey.generate("x").certificate(), ir)

    served = split_certificates(apt.tc.get("/apt/keys/alloy.asc").content)
    assert [f for f, _ in served] == [old.fingerprint, new.fingerprint]

    # Retiring the old key: only after the root certifies the new one.
    certify(apt, old.fingerprint)
    with pytest.raises(Exception, match="certified"):
        apt.repo.apt.retire_key(old.fingerprint)
    certify(apt, new.fingerprint)
    apt.repo.apt.retire_key(old.fingerprint)
    assert [k.fingerprint for k in apt.repo.apt.signing_keys()] == [new.fingerprint]
    assert apt.repo.apt.key_path.exists()  # new key promoted to primary
    ir.write_bytes(apt.tc.get("/apt/tg11/dists/stable/InRelease").content)
    assert gpgv_ok(tmp_path, new.certificate(), ir) and not gpgv_ok(tmp_path, old.certificate(), ir)
    with pytest.raises(Exception, match="only apt signing key"):
        apt.repo.apt.retire_key(new.fingerprint)


def test_alloyctl_apt_key_takes_every_certified_key(apt):
    old = apt.repo.apt.signing_key()
    certify(apt, old.fingerprint)
    new = apt.repo.apt.add_key("new key")
    c = client(apt)
    c.bootstrap(fingerprint=md.root_fingerprint(apt.root))
    fprs, body = c.apt_key()
    assert fprs == [old.fingerprint]  # the new key is not certified yet: left out
    certify(apt, new.fingerprint)
    fprs, body = c.apt_key()
    assert fprs == [old.fingerprint, new.fingerprint]
    assert [f for f, _ in split_certificates(body)] == fprs


@pytest.mark.skipif(not HAVE_GPGV, reason="gpgv not installed")
def test_keyring_deb_ships_both_keys(apt, tmp_path, capsys):
    old = apt.repo.apt.signing_key()
    new = apt.repo.apt.add_key("new key")
    certify(apt, old.fingerprint, new.fingerprint)
    server_cli.main(["-c", cfgfile(apt), "apt", "keyring-deb", "--out", str(tmp_path), "--upload", "stable"])
    debs = list(tmp_path.glob("tg11-archive-keyring_*_all.deb"))
    assert len(debs) == 1
    control = deb_control(debs[0])
    assert "Package: tg11-archive-keyring" in control and "Architecture: all" in control
    assert apt.repo.apt.dists(apt.repo.repository("tg11")["id"])[0]["packages"][0]["package"] == "tg11-archive-keyring"
    # Second build the same day gets the next revision.
    server_cli.main(["-c", cfgfile(apt), "apt", "keyring-deb", "--out", str(tmp_path / "2"), "--upload", "stable"])
    assert next((tmp_path / "2").glob("*.deb")).name.split("_")[1].endswith("-2")
    if shutil.which("dpkg-deb"):
        x = tmp_path / "x"
        subprocess.run(["dpkg-deb", "-x", str(debs[0]), str(x)], check=True)
        asc = (x / "usr/share/keyrings/tg11-archive-keyring.asc").read_bytes()
        assert [f for f, _ in split_certificates(asc)] == [old.fingerprint, new.fingerprint]
        src = (x / "etc/apt/sources.list.d/tg11.sources").read_text()
        assert "Signed-By: /usr/share/keyrings/tg11-archive-keyring.asc" in src
        assert "URIs: http://testserver/apt/tg11" in src
        info = subprocess.run(["dpkg-deb", "-I", str(debs[0])], capture_output=True, text=True, check=True).stdout
        assert "conffiles" in info


@pytest.mark.skipif(not (shutil.which("apt-get") and HAVE_GPGV and os.geteuid() == 0),
                    reason="needs apt-get (run as root)")
def test_real_apt_accepts_dual_signed_index_with_either_key(apt, tmp_path):
    old = apt.repo.apt.signing_key()
    new = apt.repo.apt.add_key("new key")
    with apt.repo.db.connect() as conn:
        apt.repo.apt._generate(conn, conn.execute("SELECT * FROM repositories WHERE name='tg11'").fetchone(), "stable")
    repo = tmp_path / "repo"
    for path in ("InRelease", "main/binary-amd64/Packages", "main/binary-amd64/Packages.gz"):
        p = repo / "dists/stable" / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(apt.tc.get(f"/apt/tg11/dists/stable/{path}").content)

    def apt_update(keyring: bytes) -> int:
        s = Path(subprocess.run(["mktemp", "-d"], capture_output=True, text=True).stdout.strip())
        for d in ("state/lists/partial", "cache/archives/partial", "etc/sources.list.d", "etc/apt.conf.d",
                  "etc/preferences.d", "etc/trusted.gpg.d"):
            (s / d).mkdir(parents=True)
        (s / "kr.gpg").write_bytes(keyring)
        (s / "etc/sources.list").write_text("")
        (s / "etc/sources.list.d/t.sources").write_text(
            f"Types: deb\nURIs: file:{repo}\nSuites: stable\nComponents: main\nSigned-By: {s / 'kr.gpg'}\n")
        return subprocess.run(["apt-get", "-o", f"Dir::Etc={s}/etc", "-o", f"Dir::State={s}/state",
                               "-o", f"Dir::Cache={s}/cache", "-o", "Debug::NoLocking=1",
                               "-o", "APT::Architecture=amd64", "update"], capture_output=True).returncode

    assert apt_update(old.certificate()) == 0
    assert apt_update(new.certificate()) == 0
    assert apt_update(SigningKey.generate("x").certificate()) != 0


def test_keyring_deb_builder_layout(tmp_path):
    k = SigningKey.generate("k")
    out = keyring_deb.build(tmp_path, k.armored_certificate(), "2026.12.07-2", sources=None)
    assert out.name == "tg11-archive-keyring_2026.12.07-2_all.deb"
    assert "Version: 2026.12.07-2" in deb_control(out)
