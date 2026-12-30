"""Personal tokens (Account page) and `alloyctl login` (device authorization)."""

import datetime as dt
import re

import pytest
from fastapi.testclient import TestClient

from alloy import metadata as md
from alloy.client.api import Client, HTTPError
from alloy.server import auth, cli, personal

from conftest import TestTransport, upload
from test_accounts import site, sign_in  # noqa: F401  (fixture)


def run(site, *args):
    cfg = site.tmp / "alloy.toml"
    cfg.write_text(f'[storage]\ndata_dir = "{site.cfg.data_dir}"\n')
    cli.main(["-c", str(cfg), *args])


def csrf(client):
    return personal.csrf_token(client.cookies.get("alloy_session"))


def repo_id(site, name):
    return site.repo.db.connect().execute("SELECT id FROM repositories WHERE name=?", (name,)).fetchone()["id"]


def make_token(site, client, repos, actions=("publish", "promote"), pattern="*", name="laptop", days=90):
    r = client.post("/account/tokens", data={"csrf": csrf(client), "name": name, "actions": list(actions),
                                             "pattern": pattern, "repos": [repo_id(site, n) for n in repos],
                                             "days": days})
    m = re.search(r'class="secret"[^>]*>(alloy_[A-Za-z0-9_-]+)<', r.text)
    return r, (m.group(1) if m else None)


@pytest.fixture
def owner(site):
    """gage signed in, owner of the `userpkg` repository; `other` exists but is not theirs."""
    site.repo.create_repository("userpkg")
    site.repo.create_repository("other")
    sign_in(site)
    run(site, "repo", "set", "userpkg", "--owner", "gage")
    return site


def test_account_page_token_publishes_only_where_allowed(owner):
    page = owner.web.get("/account")
    assert "Personal tokens" in page.text and "userpkg" in page.text and "Create token" in page.text
    r, token = make_token(owner, owner.web, ["userpkg"])
    assert r.status_code == 200 and token and "Copy it now" in r.text
    assert r.headers["cache-control"] == "no-store"
    # Only the hash is stored, with the user and repository attached.
    row = owner.repo.db.connect().execute("SELECT * FROM tokens WHERE name='laptop'").fetchone()
    assert token not in tuple(row) and row["user_id"] is not None and row["expires"]

    assert upload(owner.tc, token, "userpkg", "0.7.0", {"userpkg.zip": b"z"}, repository="userpkg",
                  channel="stable").status_code == 201
    assert upload(owner.tc, token, "userpkg", "0.8.0", {"userpkg.zip": b"z"}).status_code == 201
    # Not into a repository the token wasn't made for, nor into a package living elsewhere.
    assert upload(owner.tc, token, "elsewhere", "1.0.0", {"a": b"x"}, repository="other").status_code == 403
    assert upload(owner.tc, owner.admin, "misc", "1.0.0", {"a": b"x"}, repository="other").status_code == 201
    assert upload(owner.tc, token, "misc", "1.1.0", {"a": b"x"}).status_code == 403
    # No delete scope asked for.
    h = {"Authorization": f"Bearer {token}"}
    assert owner.tc.delete("/v1/packages/userpkg/versions/0.8.0", headers=h).status_code == 403
    # The audit log names the person, not just the token.
    actors = [a["actor"] for a in owner.repo.db.connect().execute("SELECT actor FROM audit WHERE action='version.publish'")]
    assert "user:gage/token:laptop" in actors

    listed = owner.web.get("/account").text
    assert "laptop" in listed and "<span>publish:*</span> <span>promote:*</span>" in listed
    tid = row["id"]
    assert owner.web.post(f"/account/tokens/{tid}/revoke", data={"csrf": "nope"}).status_code == 403
    assert owner.web.post(f"/account/tokens/{tid}/revoke", data={"csrf": csrf(owner.web)}).status_code == 303
    assert upload(owner.tc, token, "userpkg", "0.9.0", {"userpkg.zip": b"z"}).status_code == 403


def test_token_form_needs_csrf_and_rights(owner):
    r = owner.web.post("/account/tokens", data={"csrf": "forged", "name": "x", "actions": ["publish"],
                                                "repos": [repo_id(owner, "userpkg")], "days": 90})
    assert r.status_code == 403 and owner.repo.db.connect().execute("SELECT count(*) FROM tokens WHERE user_id IS NOT NULL").fetchone()[0] == 0
    r, token = make_token(owner, owner.web, ["other"])
    assert r.status_code == 403 and token is None and "may write to" in r.text
    r, token = make_token(owner, owner.web, ["userpkg"], days=5)
    assert r.status_code == 400 and token is None
    r, token = make_token(owner, owner.web, ["userpkg"], actions=())
    assert r.status_code == 400 and "at least one" in r.text
    guest = TestClient(owner.app, follow_redirects=False)
    assert guest.post("/account/tokens", data={"name": "x"}).status_code == 303  # to sign-in


def test_token_follows_the_users_current_rights(owner):
    other = TestClient(owner.app, follow_redirects=False)
    owner.idp.claims = {"sub": "u-456", "preferred_username": "friend"}
    sign_in(owner, other)
    assert make_token(owner, other, ["userpkg"])[0].status_code == 403  # not a member yet
    run(owner, "repo", "member", "userpkg", "friend", "write")
    _, token = make_token(owner, other, ["userpkg"], actions=("publish", "delete"), name="friend-ci")
    assert upload(owner.tc, token, "userpkg", "1.0.0", {"a": b"1"}, repository="userpkg").status_code == 201
    assert upload(owner.tc, token, "userpkg", "1.0.1", {"a": b"2"}).status_code == 201
    # A write member may not delete even with the delete scope; owners and admin members may.
    h = {"Authorization": f"Bearer {token}"}
    assert owner.tc.delete("/v1/packages/userpkg/versions/1.0.0", headers=h).status_code == 403
    run(owner, "repo", "member", "userpkg", "friend", "admin")
    assert owner.tc.delete("/v1/packages/userpkg/versions/1.0.0", headers=h).status_code == 200
    # Losing access, or being disabled, stops the token at once.
    run(owner, "repo", "member", "userpkg", "friend", "remove")
    assert upload(owner.tc, token, "userpkg", "1.0.2", {"a": b"3"}).status_code == 403
    run(owner, "repo", "member", "userpkg", "friend", "write")
    assert upload(owner.tc, token, "userpkg", "1.0.2", {"a": b"3"}).status_code == 201
    run(owner, "user", "set", "friend", "--disabled", "on")
    assert upload(owner.tc, token, "userpkg", "1.0.3", {"a": b"4"}).status_code == 403


def test_personal_token_reads_private_repo_only_where_allowed(owner):
    _, token = make_token(owner, owner.web, ["userpkg"])
    assert upload(owner.tc, token, "userpkg", "1.0.0", {"a": b"x"}, repository="userpkg").status_code == 201
    assert upload(owner.tc, owner.admin, "hidden", "1.0.0", {"a": b"y"}, repository="other").status_code == 201
    run(owner, "repo", "set", "userpkg", "--visibility", "private")
    run(owner, "repo", "set", "other", "--visibility", "private")
    guest = TestClient(owner.app)
    h = {"Authorization": f"Bearer {token}"}
    assert guest.get("/files/userpkg/1.0.0/a", headers=h).content == b"x"
    assert guest.get("/files/hidden/1.0.0/a", headers=h).status_code == 404


def test_expired_token_rejected(owner):
    _, token = make_token(owner, owner.web, ["userpkg"])
    with owner.repo.db.connect() as conn:
        conn.execute("UPDATE tokens SET expires='2000-01-01T00:00:00Z' WHERE name='laptop'")
    assert upload(owner.tc, token, "userpkg", "1.0.0", {"a": b"x"}, repository="userpkg").status_code == 403
    assert "expired" in owner.web.get("/account").text


@pytest.mark.parametrize("choice, seconds", [("1h", 3600), ("1", 86400), ("7", 7 * 86400), ("90", 90 * 86400)])
def test_short_lived_tokens(owner, monkeypatch, choice, seconds):
    assert f'<option value="{choice}"' in owner.web.get("/account").text
    before = md.utcnow().replace(microsecond=0)
    r, token = make_token(owner, owner.web, ["userpkg"], days=choice)
    expires = owner.repo.db.connect().execute("SELECT expires FROM tokens WHERE name='laptop'").fetchone()[0]
    assert 0 <= (md.parse_iso(expires) - before).total_seconds() - seconds < 60
    assert expires[:16].replace("T", " ") in r.text  # the list shows the time, not only the day
    h = {"Authorization": f"Bearer {token}"}
    assert owner.tc.get("/v1/tokens/current", headers=h).status_code == 200
    late = md.parse_iso(expires)
    monkeypatch.setattr(auth, "utcnow", lambda: late - dt.timedelta(seconds=1))
    assert owner.tc.get("/v1/tokens/current", headers=h).status_code == 200
    monkeypatch.setattr(auth, "utcnow", lambda: late)
    assert owner.tc.get("/v1/tokens/current", headers=h).status_code in (401, 403)


def test_never_and_kept_choice(owner):
    make_token(owner, owner.web, ["userpkg"], days="0")
    assert owner.repo.db.connect().execute("SELECT expires FROM tokens WHERE name='laptop'").fetchone()[0] is None
    for choice in ("0", "1h"):  # an error keeps what was picked
        r, _ = make_token(owner, owner.web, ["userpkg"], actions=(), days=choice)
        assert r.status_code == 400 and f'<option value="{choice}" selected>' in r.text


def test_server_tokens_unchanged(owner):
    # Admin-made tokens keep working everywhere their scopes say.
    assert upload(owner.tc, owner.build, "misery-pack", "1.0.0", {"a": b"x"}, repository="other").status_code == 201
    w = owner.tc.get("/v1/tokens/current", headers={"Authorization": f"Bearer {owner.build}"}).json()
    assert w == {"name": "build", "user": None, "scopes": ["publish:misery-*"], "repositories": None,
                 "expires": None, "personal": False}


# --- alloyctl login ----------------------------------------------------------------------------

def browser_approves(site, browser, decision="approve", **fields):
    def on_code(start):
        assert re.fullmatch(r"[B-Z]{4}-[B-Z]{4}", start["user_code"])
        assert start["verification_uri"] == "http://testserver/cli/activate"
        # The CLI's first poll is still pending.
        assert Client("http://testserver", transport=TestTransport(site.tc)).login_poll(start["device_code"])[0] == \
            "authorization_pending"
        page = browser.get(start["verification_uri_complete"])
        assert page.status_code == 200 and start["user_code"] in page.text and "work-wsl" in page.text
        data = {"csrf": csrf(browser), "code": start["user_code"].lower().replace("-", ""), "decision": decision,
                "actions": ["publish", "promote"], "repos": [repo_id(site, "userpkg")], "days": "365", **fields}
        r = browser.post("/cli/activate", data=data)
        assert r.status_code == 200, r.text
    return on_code


def test_alloyctl_login_end_to_end(owner, tmp_path, monkeypatch):
    monkeypatch.setenv("ALLOY_TOKEN_DIR", str(tmp_path / "tokens"))
    c = Client("http://testserver", transport=TestTransport(owner.tc), state_dir=tmp_path / "state")
    info = c.login("work-wsl", on_code=browser_approves(owner, owner.web), sleep=lambda s: None)
    assert info["user"] == "gage" and info["repositories"] == ["userpkg"] and info["name"] == "work-wsl"
    assert info["scopes"] == ["publish:*", "promote:*"] and info["expires"]
    c.token = info["token"]
    assert c.whoami()["repositories"] == ["userpkg"]
    assert upload(owner.tc, info["token"], "userpkg", "1.0.0", {"a": b"x"}, repository="userpkg").status_code == 201
    assert "work-wsl" in owner.web.get("/account").text
    # alloyctl logout: the token revokes itself.
    assert c.revoke_current() == {"revoked": "work-wsl"}
    assert upload(owner.tc, info["token"], "userpkg", "1.0.1", {"a": b"x"}).status_code == 403


def test_alloyctl_login_cli_saves_token_file(owner, tmp_path, monkeypatch, capsys):
    from alloy.client import cli as client_cli

    monkeypatch.setenv("ALLOY_TOKEN_DIR", str(tmp_path / "tokens"))
    monkeypatch.setenv("ALLOY_HOME", str(tmp_path / "home"))
    real = Client.__init__

    def init(self, server, *a, **kw):
        real(self, server, *a, **{**kw, "transport": TestTransport(owner.tc)})
    monkeypatch.setattr(Client, "__init__", init)
    approve = browser_approves(owner, owner.web)
    real_login = Client.login
    monkeypatch.setattr(Client, "login", lambda self, name, on_code=None, **kw: real_login(
        self, name, on_code=lambda s: (on_code(s), approve(s)), sleep=lambda s: None))
    client_cli.main(["--server", "http://testserver", "login", "--name", "work-wsl", "--no-browser"])
    out = capsys.readouterr().out
    assert "signed in as gage" in out and "/cli/activate" in out
    saved = tmp_path / "tokens" / "work-wsl.altoken"
    text = saved.read_text()
    assert "server: http://testserver" in text and "token: alloy_" in text
    client_cli.main(["--server", "http://testserver", "whoami"])
    assert "gage (personal token)" in capsys.readouterr().out
    client_cli.main(["--server", "http://testserver", "logout"])
    assert not saved.exists()


def test_login_code_is_single_use_and_can_be_declined(owner):
    c = Client("http://testserver", transport=TestTransport(owner.tc))
    with pytest.raises(HTTPError, match="declined"):
        c.login("work-wsl", on_code=browser_approves(owner, owner.web, decision="deny"), sleep=lambda s: None)
    start = c.login_start("work-wsl")
    browser_approves(owner, owner.web)(start)
    assert c.login_poll(start["device_code"])[0] is None
    assert c.login_poll(start["device_code"])[0] == "expired_token"  # handed out once
    assert c.login_poll("made-up")[0] == "expired_token"


def test_login_needs_signed_in_owner_and_rights(owner):
    c = Client("http://testserver", transport=TestTransport(owner.tc))
    start = c.login_start("work-wsl")
    guest = TestClient(owner.app, follow_redirects=False)
    r = guest.get(start["verification_uri_complete"])
    assert r.status_code == 303 and r.headers["location"].startswith("/auth/login?next=%2Fcli%2Factivate%3Fcode%3D")
    # Approving for a repository you can't write to is refused and the login stays pending.
    r = owner.web.post("/cli/activate", data={"csrf": csrf(owner.web), "code": start["user_code"], "decision": "approve",
                                              "actions": ["publish"], "repos": [repo_id(owner, "other")], "days": 90})
    assert r.status_code == 403
    assert c.login_poll(start["device_code"])[0] in ("authorization_pending", "slow_down")
    # Unknown codes say so.
    assert "unknown or has expired" in owner.web.get("/cli/activate?code=BBBB-BBBB").text
    # Forged form (no CSRF token) is refused.
    assert owner.web.post("/cli/activate", data={"code": start["user_code"], "decision": "approve"}).status_code == 403


def test_login_off_without_accounts(env):
    c = Client("http://testserver", transport=TestTransport(env.tc))
    with pytest.raises(HTTPError, match="no sign-in"):
        c.login_start("x")


def test_token_list_shows_owner_and_repositories(owner, capsys):
    make_token(owner, owner.web, ["userpkg"])
    run(owner, "token", "list")
    out = capsys.readouterr().out
    assert "user:gage" in out and "in userpkg" in out and "server" in out
