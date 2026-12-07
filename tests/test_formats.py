import json
import os
import sys

import pytest

from alloy import formats, metadata as md
from alloy.client import bundle
from alloy.client.api import Client, export_bundle, find_token
from alloy.client.trust import TrustError, TrustStore
from alloy.keys import HybridKey
from alloy.server import cli as server_cli

from conftest import FAST, upload


def client(env, sub="c1", **kw):
    c = Client("http://testserver", state_dir=env.tmp / sub, transport=env.transport, **kw)
    c.trust.bootstrap(env.root)
    return c


# --- magic headers and legacy compatibility --------------------------------------------------

def test_sniff_and_roundtrip(tmp_path):
    hk = HybridKey.generate("root", FAST)
    hk.save(tmp_path / "root.alkey", include_private=True)
    assert (tmp_path / "root.alkey").read_bytes().startswith(formats.KEY_MAGIC)
    assert formats.sniff(tmp_path / "root.alkey") == "key"
    assert HybridKey.load(tmp_path / "root.alkey").keys[0].private == hk.keys[0].private
    # renamed files are still recognised
    os.rename(tmp_path / "root.alkey", tmp_path / "mystery.bin")
    assert formats.sniff(tmp_path / "mystery.bin") == "key"


def test_legacy_key_json_still_loads(tmp_path):
    hk = HybridKey.generate("release", FAST)
    (tmp_path / "release.key").write_text(hk.to_json(include_private=True))
    assert HybridKey.load(tmp_path / "release.key").keys[1].private == hk.keys[1].private


def test_server_reads_legacy_online_key_names(env):
    # conftest writes release.key / timestamp.key (pre-.alkey names); the server must use them.
    assert (env.cfg.key_dir / "release.key").exists()
    assert env.repo.online_key("release").keys


def test_root_create_writes_alroot_and_accepts_legacy(tmp_path):
    for role in ("root", "release", "timestamp"):
        hk = HybridKey.generate(role, FAST)
        hk.save(tmp_path / f"{role}.alkey", include_private=True)
        hk.public_only().save(tmp_path / f"{role}.pub", include_private=False)
    args = ["root", "create", "--root-key", str(tmp_path / "root.alkey"),
            "--release-pub", str(tmp_path / "release.pub"), "--timestamp-pub", str(tmp_path / "timestamp.pub")]
    server_cli.main(args + ["--out", str(tmp_path / "root.alroot")])
    server_cli.main(args + ["--out", str(tmp_path / "root.json")])
    assert formats.sniff(tmp_path / "root.alroot") == "root"
    assert formats.sniff(tmp_path / "root.json") is None
    for f in ("root.alroot", "root.json"):
        env = formats.load_root(tmp_path / f)
        md.verify_role(env, "root", env["signed"])
    server_cli.main(["root", "sign", str(tmp_path / "root.alroot"), "--key", str(tmp_path / "root.alkey")])
    assert formats.sniff(tmp_path / "root.alroot") == "root"


def test_trust_from_alroot_file(env, tmp_path):
    p = tmp_path / "root.alroot"
    p.write_bytes(formats.dump_root(md.dumps(env.root)))
    c = Client("http://testserver", state_dir=tmp_path / "s", transport=env.transport)
    c.bootstrap(root_file=p)
    assert c.trust.initialised()


def test_load_root_rejects_other_files(tmp_path):
    (tmp_path / "x.alroot").write_text('{"signed": {"_type": "package"}}')
    with pytest.raises(formats.FormatError):
        formats.load_root(tmp_path / "x.alroot")


# --- .altoken --------------------------------------------------------------------------------

def test_token_file_formats(tmp_path):
    tf = formats.TokenFile("alloy_abc", "https://alloy.tg11.org", "misery-build", ["publish:misery-*"])
    tf.save(tmp_path / "t.altoken")
    if sys.platform != "win32":
        assert (tmp_path / "t.altoken").stat().st_mode & 0o077 == 0
    back = formats.TokenFile.load(tmp_path / "t.altoken")
    assert (back.token, back.server, back.name, back.scopes) == ("alloy_abc", "https://alloy.tg11.org",
                                                                  "misery-build", ["publish:misery-*"])
    # legacy bare token, with a PowerShell BOM and CRLF
    (tmp_path / "legacy.token").write_bytes(b"\xef\xbb\xbfalloy_legacy\r\n")
    assert formats.TokenFile.load(tmp_path / "legacy.token").token == "alloy_legacy"
    (tmp_path / "junk").write_text("hello")
    with pytest.raises(formats.FormatError):
        formats.TokenFile.load(tmp_path / "junk")


def test_token_discovery(tmp_path, monkeypatch):
    monkeypatch.delenv("ALLOY_TOKEN", raising=False)
    monkeypatch.delenv("ALLOY_TOKEN_FILE", raising=False)
    monkeypatch.setenv("ALLOY_TOKEN_DIR", str(tmp_path))
    assert find_token("https://alloy.tg11.org") is None
    formats.TokenFile("alloy_other", "https://elsewhere.example").save(tmp_path / "a.altoken")
    formats.TokenFile("alloy_mine", "https://alloy.tg11.org/").save(tmp_path / "b.altoken")
    assert find_token("https://alloy.tg11.org") == "alloy_mine"
    monkeypatch.setenv("ALLOY_TOKEN", "alloy_env")
    assert find_token("https://alloy.tg11.org") == "alloy_env"
    assert find_token("https://alloy.tg11.org", tmp_path / "a.altoken") == "alloy_other"


def test_server_token_create_out(env, tmp_path):
    cfgfile = tmp_path / "a.toml"
    cfgfile.write_text(f'[server]\npublic_url = "https://alloy.tg11.org"\n[storage]\ndata_dir = "{env.cfg.data_dir}"\n')
    server_cli.main(["-c", str(cfgfile), "token", "create", "--name", "ci", "--scope", "publish:misery-*",
                     "--out", str(tmp_path / "ci.altoken")])
    tf = formats.TokenFile.load(tmp_path / "ci.altoken")
    assert tf.server == "https://alloy.tg11.org" and tf.scopes == ["publish:misery-*"]
    r = upload(env.tc, tf.token, "misery-x", "1.0", {"a": b"1"})
    assert r.status_code == 201


def test_publish_with_token_file(env, tmp_path):
    formats.TokenFile(env.promoter, "http://testserver").save(tmp_path / "p.altoken")
    c = client(env, token_file=tmp_path / "p.altoken")
    f = tmp_path / "x.bin"
    f.write_bytes(b"x")
    c.publish("misery-x", "1.0", [f], channel="test")
    assert c.latest("misery-x", "test") == "1.0"


# --- .alloy bundles --------------------------------------------------------------------------

@pytest.fixture
def released(env):
    upload(env.tc, env.promoter, "misery-tg11", "0.19.0",
           {"Setup.exe": b"MZ" + b"\x00" * 5000, "public.vfa": b"VFA" * 3000}, channel="test")
    return env


def test_export_verify_install(released, tmp_path):
    env = released
    out = tmp_path / "misery.alloy"
    info = export_bundle(client(env), "misery-tg11", "test", out)
    assert info["version"] == "0.19.0"
    assert formats.sniff(out) == "bundle"

    # A machine that has never talked to the server: verify by fingerprint, no network at all.
    fresh = TrustStore(tmp_path / "fresh")
    fp = md.root_fingerprint(env.root)
    v, paths = bundle.install(out, tmp_path / "installed", fresh, fingerprint=fp)
    assert {p.name for p in paths} == {"Setup.exe", "public.vfa"}
    assert (tmp_path / "installed" / "public.vfa").read_bytes() == b"VFA" * 3000
    assert not v.warnings

    with pytest.raises(TrustError, match="fingerprint"):
        bundle.verify(out, TrustStore(tmp_path / "other"), fingerprint="00" * 32)
    with pytest.raises(TrustError, match="trusted root"):
        bundle.verify(out, TrustStore(tmp_path / "none"))


def test_bundle_tamper_detected(released, tmp_path):
    import zipfile

    env = released
    out = tmp_path / "m.alloy"
    export_bundle(client(env), "misery-tg11", "test", out)
    fp = md.root_fingerprint(env.root)

    def rewrite(mutate):
        bad = tmp_path / "bad.alloy"
        with zipfile.ZipFile(out) as zin, open(bad, "wb") as raw:
            raw.write(formats.BUNDLE_MAGIC)
            with zipfile.ZipFile(raw, "w") as zout:
                for item in zin.infolist():
                    data = mutate(item.filename, zin.read(item.filename))
                    if data is not None:
                        zout.writestr(item.filename, data)
        return bad

    # swapped file contents (same size)
    bad = rewrite(lambda n, d: (b"EVIL" + d[4:]) if n == "files/public.vfa" else d)
    with pytest.raises(TrustError, match="SHA-256"):
        bundle.verify(bad, TrustStore(tmp_path / "a"), fingerprint=fp)
    # extra file smuggled in
    bad = rewrite(lambda n, d: d)
    with zipfile.ZipFile(bad, "a") as z:
        z.writestr("files/evil.dll", b"x")
    with pytest.raises(TrustError, match="extra"):
        bundle.verify(bad, TrustStore(tmp_path / "b"), fingerprint=fp)
    # manifest edited: signatures break
    def edit_manifest(n, d):
        if n != "metadata/package.json":
            return d
        m = json.loads(d)
        m["signed"]["versions"]["0.19.0"]["assets"][0]["sha256"] = "0" * 64
        return json.dumps(m).encode()
    bad = rewrite(edit_manifest)
    with pytest.raises(md.SignatureError):
        bundle.verify(bad, TrustStore(tmp_path / "c"), fingerprint=fp)
    # not a bundle
    (tmp_path / "plain.zip").write_bytes(b"PK\x03\x04")
    with pytest.raises(TrustError, match="not an .alloy"):
        bundle.verify(tmp_path / "plain.zip", TrustStore(tmp_path / "d"), fingerprint=fp)


def test_bundle_expiry_and_allow_expired(released, tmp_path):
    env = released
    out = tmp_path / "m.alloy"
    export_bundle(client(env), "misery-tg11", "test", out)
    later = md.utcnow() + md.dt.timedelta(days=60)
    fp = md.root_fingerprint(env.root)
    with pytest.raises(TrustError, match="expired"):
        bundle.verify(out, TrustStore(tmp_path / "a"), fingerprint=fp, now=later)
    v = bundle.verify(out, TrustStore(tmp_path / "b"), fingerprint=fp, allow_expired=True, now=later)
    assert any("expired" in w for w in v.warnings)


def test_bundle_follows_root_rotation(released, tmp_path):
    env = released
    old_client = client(env, sub="old")  # trusts root v1 only
    new_root = HybridKey.generate("root", FAST)
    signed = md.build_root(2, md.utcnow() + md.dt.timedelta(days=365), {
        "root": [new_root.public_only()],
        "release": [env.repo.online_key("release").public_only()],
        "timestamp": [env.repo.online_key("timestamp").public_only()],
    })
    env.repo.import_root(md.sign("root", signed, [env.root_key, new_root]))
    out = tmp_path / "m.alloy"
    export_bundle(client(env, sub="new"), "misery-tg11", "test", out)
    v = bundle.verify(out, old_client.trust)
    assert v.root["version"] == 2


def test_alloyctl_cli_bundle_flow(released, tmp_path, monkeypatch, capsys):
    """export -> verify -> install through the real CLI entry point."""
    from alloy.client import cli as ctl
    import alloy.client.api as api

    env = released
    monkeypatch.setenv("ALLOY_HOME", str(tmp_path / "home"))
    real_init = api.Client.__init__

    def init(self, server=api.DEFAULT_SERVER, state_dir=None, transport=None, **kw):
        real_init(self, "http://testserver", state_dir, env.transport, **kw)

    monkeypatch.setattr(api.Client, "__init__", init)
    fp = md.root_fingerprint(env.root)
    ctl.main(["trust", "--fingerprint", fp])
    ctl.main(["export", "misery-tg11@test", "-o", str(tmp_path / "m.alloy")])
    monkeypatch.setenv("ALLOY_HOME", str(tmp_path / "offline"))
    ctl.main(["verify", str(tmp_path / "m.alloy"), "--fingerprint", fp])
    ctl.main(["install", str(tmp_path / "m.alloy"), "--fingerprint", fp, "-o", str(tmp_path / "inst")])
    out = capsys.readouterr().out
    assert "verified  misery-tg11@0.19.0" in out and (tmp_path / "inst" / "Setup.exe").exists()
