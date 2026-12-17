"""SSH key enrolment, the generated authorized_keys, and the signed host key clients pin."""

import base64
import struct

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa

from alloy.client import ssh as cssh
from alloy.client.api import Client, HTTPError
from alloy.server import sshkeys
from alloy.server.service import AlloyError

from test_accounts import site, sign_in  # noqa: F401  (fixture)
from test_personal_tokens import csrf, make_token, owner, run  # noqa: F401
from conftest import TestTransport


def ed_pub(comment="me@laptop"):
    k = ed25519.Ed25519PrivateKey.generate().public_key()
    return k.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode() + " " + comment


def rsa_pub(bits):
    k = rsa.generate_private_key(public_exponent=65537, key_size=bits).public_key()
    return k.public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()


# --- parsing ---------------------------------------------------------------------------------------

def test_parse_accepts_ed25519_and_drops_comment():
    line = ed_pub("hello world")
    t, data, fp = sshkeys.parse_public_key(line)
    assert t == "ssh-ed25519" and data == line.split()[1] and fp.startswith("SHA256:")


@pytest.mark.parametrize("bad", [
    "", "not a key", "ssh-dss AAAAB3NzaC1kc3M= x",
    'command="/bin/sh" ssh-ed25519 AAAA', "ssh-ed25519 !!!notbase64",
])
def test_parse_refuses_junk_and_options(bad):
    with pytest.raises(AlloyError):
        sshkeys.parse_public_key(bad)


def test_parse_refuses_type_mismatch():
    blob = base64.b64decode(ed_pub().split()[1])
    with pytest.raises(AlloyError):
        sshkeys.parse_public_key("ecdsa-sha2-nistp256 " + base64.b64encode(blob).decode())


def test_parse_refuses_weak_rsa():
    with pytest.raises(AlloyError, match="3072"):
        sshkeys.parse_public_key(rsa_pub(2048))
    assert sshkeys.parse_public_key(rsa_pub(3072))[0] == "ssh-rsa"


def test_parse_refuses_truncated_ed25519():
    blob = struct.pack(">I", 11) + b"ssh-ed25519" + struct.pack(">I", 4) + b"abcd"
    with pytest.raises(AlloyError):
        sshkeys.parse_public_key("ssh-ed25519 " + base64.b64encode(blob).decode())


# --- account page, API, authorized_keys --------------------------------------------------------------

@pytest.fixture
def svc(owner, tmp_path):
    hk = tmp_path / "host_ed25519.pub"
    hk.write_text(ed_pub("root@tg11"))
    cfg = owner.repo.cfg
    cfg.ssh_host = "alloy-ssh.example.org"
    cfg.ssh_host_key_file = hk
    cfg.ssh_authorized_keys = tmp_path / "sync_authorized_keys"
    owner.repo.resign_if_needed(force=True)
    owner.hostkey = hk.read_text().split()
    return owner


def keys_file(env):
    return env.repo.cfg.ssh_authorized_keys.read_text()


def test_account_page_enrol_writes_locked_down_line_and_revoke_removes_it(svc):
    page = svc.web.get("/account")
    assert "SSH keys for rsync" in page.text and "alloy-ssh.example.org" in page.text
    pub = ed_pub()
    r = svc.web.post("/account/ssh-keys", data={"csrf": csrf(svc.web), "name": "laptop", "public_key": pub, "days": 90})
    assert r.status_code == 200 and "enrolled" in r.text, r.text
    text = keys_file(svc)
    line = [x for x in text.splitlines() if not x.startswith("#")][0]
    assert line.startswith('restrict,command="/usr/bin/rrsync -ro /srv/alloy-export/current",expiry-time="')
    assert pub.split()[1] in line and "me@laptop" not in line and line.endswith("-gage")
    kid = svc.repo.db.connect().execute("SELECT id FROM ssh_keys").fetchone()["id"]
    assert svc.web.post(f"/account/ssh-keys/{kid}/revoke", data={"csrf": "nope"}).status_code == 403
    assert svc.web.post(f"/account/ssh-keys/{kid}/revoke", data={"csrf": csrf(svc.web)}).status_code == 303
    assert pub.split()[1] not in keys_file(svc)


def test_duplicate_and_bad_keys_rejected_on_page(svc):
    pub = ed_pub()
    svc.web.post("/account/ssh-keys", data={"csrf": csrf(svc.web), "public_key": pub, "days": 365})
    r = svc.web.post("/account/ssh-keys", data={"csrf": csrf(svc.web), "public_key": pub, "days": 365})
    assert r.status_code == 400 and "already enrolled" in r.text
    r = svc.web.post("/account/ssh-keys", data={"csrf": csrf(svc.web), "public_key": "garbage", "days": 365})
    assert r.status_code == 400


def test_api_needs_a_personal_token_and_only_sees_own_keys(svc):
    _, token = make_token(svc, svc.web, ["userpkg"])
    c = Client("http://testserver", state_dir=svc.tmp / "c", transport=TestTransport(svc.tc), token=token)
    k = c.ssh_key_add(ed_pub(), "ci", 30)
    assert [x["id"] for x in c.ssh_keys()["keys"]] == [k["id"]]
    srv = Client("http://testserver", state_dir=svc.tmp / "s", transport=TestTransport(svc.tc), token=svc.admin)
    with pytest.raises(HTTPError, match="403"):
        srv.ssh_keys()  # a server token belongs to no person
    with pytest.raises(HTTPError, match="400"):
        c.ssh_key_add(ed_pub(), "x", 7)  # not an allowed lifetime
    c.ssh_key_revoke(k["id"])
    assert "alloy-key-" not in keys_file(svc)
    with pytest.raises(HTTPError, match="404"):
        c.ssh_key_revoke(999)


def test_disabled_users_and_expired_keys_are_left_out(svc):
    svc.web.post("/account/ssh-keys", data={"csrf": csrf(svc.web), "public_key": ed_pub(), "days": 30})
    assert "alloy-key-" in keys_file(svc)
    with svc.repo.db.connect() as conn:
        conn.execute("UPDATE ssh_keys SET expires='2000-01-01T00:00:00Z'")
    svc.repo.write_ssh_keys()
    assert "alloy-key-" not in keys_file(svc)
    with svc.repo.db.connect() as conn:
        conn.execute("UPDATE ssh_keys SET expires=NULL")
        conn.execute("UPDATE users SET disabled=1")
    svc.repo.write_ssh_keys()
    assert "alloy-key-" not in keys_file(svc)


def test_server_cli_list_revoke_write(svc, capsys):
    svc.web.post("/account/ssh-keys", data={"csrf": csrf(svc.web), "public_key": ed_pub(), "name": "box", "days": 30})
    run(svc, "ssh-keys", "list")
    out = capsys.readouterr().out
    assert "gage" in out and "active" in out and "box" in out
    kid = svc.repo.db.connect().execute("SELECT id FROM ssh_keys").fetchone()["id"]
    from alloy.server import cli
    import alloy.server.cli as scli
    scli_repo = svc.repo
    orig = scli._repo
    scli._repo = lambda args: scli_repo
    try:
        cli.main(["ssh-keys", "revoke", str(kid)])
        assert "revoked" in capsys.readouterr().out
        cli.main(["ssh-keys", "write"])
        assert "0 key(s)" in capsys.readouterr().out
    finally:
        scli._repo = orig


def test_command_with_quotes_refused(svc):
    svc.repo.cfg.ssh_command = '/bin/sh -c "evil"'
    with pytest.raises(ValueError):
        svc.repo.write_ssh_keys(strict=True)


# --- the signed host key and alloyctl ssh setup --------------------------------------------------------

def test_timestamp_carries_signed_host_key(svc):
    c = Client("http://testserver", state_dir=svc.tmp / "t", transport=TestTransport(svc.tc))
    c.trust.bootstrap(svc.root)
    info = cssh.service_info(c)
    assert info["host"] == "alloy-ssh.example.org" and info["user"] == "alloy-sync"
    assert info["host_keys"] == [" ".join(svc.hostkey[:2])]


def test_no_service_means_clear_error(env):
    c = Client("http://testserver", state_dir=env.tmp / "t", transport=env.transport)
    c.trust.bootstrap(env.root)
    with pytest.raises(Exception, match="does not offer rsync"):
        cssh.service_info(c)


def test_setup_writes_isolated_config_and_enrols(svc, tmp_path, monkeypatch):
    monkeypatch.setenv("ALLOY_HOME", str(tmp_path / "home"))
    _, token = make_token(svc, svc.web, ["userpkg"])
    c = Client("http://testserver", state_dir=svc.tmp / "t2", transport=TestTransport(svc.tc), token=token)
    c.trust.bootstrap(svc.root)
    key = tmp_path / "my key"  # a space in the path must survive into the config
    priv = ed25519.Ed25519PrivateKey.generate()
    key.write_bytes(priv.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH,
                                       serialization.NoEncryption()))
    pub = priv.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH).decode()
    (tmp_path / "my key.pub").write_text(pub + " me@box\n")
    r = cssh.setup(c, key=key, name="box")
    assert r.enrolled and r.enrolled["name"] == "box"
    conf = r.config.read_text()
    assert "StrictHostKeyChecking yes" in conf and "IdentitiesOnly yes" in conf and "ClearAllForwardings yes" in conf
    assert f'IdentityFile "{key}"' in conf and "ProxyCommand cloudflared access ssh --hostname %h" in conf
    assert r.known_hosts.read_text() == f"alloy-ssh.example.org {' '.join(svc.hostkey[:2])}\n"
    assert str(r.config).startswith(str(tmp_path / "home"))  # never ~/.ssh
    assert pub.split()[1] in keys_file(svc)
    again = cssh.setup(c, key=key)
    assert again.enrolled is None and "already enrolled" in again.note


def test_setup_without_token_explains_how_to_enrol(svc, tmp_path, monkeypatch):
    monkeypatch.setenv("ALLOY_HOME", str(tmp_path / "home"))
    monkeypatch.setenv("ALLOY_TOKEN_DIR", str(tmp_path / "notokens"))
    c = Client("http://testserver", state_dir=svc.tmp / "t3", transport=TestTransport(svc.tc))
    c.trust.bootstrap(svc.root)
    key = tmp_path / "k"
    key.write_text("private")
    (tmp_path / "k.pub").write_text(ed_pub())
    r = cssh.setup(c, key=key)
    assert r.enrolled is None and "/account#ssh-keys" in r.note


def test_nonstandard_port_in_known_hosts():
    info = {"host": "h.example", "port": 2222, "host_keys": ["ssh-ed25519 AAAA"]}
    assert cssh.known_hosts_text(info) == "[h.example]:2222 ssh-ed25519 AAAA\n"
