"""Admin panel, organizations and group repositories."""

import re

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.server import auth, orgs
from alloy.server.app import create_app
from alloy.server.service import AlloyError

from test_accounts import FakeProvider, ISSUER, sign_in  # noqa: F401
from test_apt import Upstream, apt_upload, make_deb
from test_personal_tokens import csrf, make_token, repo_id, run


@pytest.fixture
def people(env):
    """gage (site admin), bob and carol signed in, each with their own browser."""
    env.cfg.accounts.issuer = ISSUER
    env.cfg.accounts.client_id = "alloy"
    env.cfg.accounts.client_secret = "s3cret"
    env.cfg.accounts.admin_subjects = ["u-gage"]
    env.idp = FakeProvider()
    env.up = Upstream()
    env.app = create_app(env.cfg, env.repo, resign_interval=0, oidc_transport=httpx.MockTransport(env.idp.handler),
                         upstream_transport=httpx.MockTransport(env.up.handler))
    env.web = TestClient(env.app, follow_redirects=False)
    env.browsers = {}
    for name in ("gage", "bob", "carol"):
        env.idp.claims = {"sub": f"u-{name}", "preferred_username": name, "name": name.title(),
                          "email": f"{name}@example.test"}
        b = TestClient(env.app, follow_redirects=False)
        sign_in(env, b)
        env.browsers[name] = b
    env.gage, env.bob, env.carol = (env.browsers[n] for n in ("gage", "bob", "carol"))
    return env


def post(client, path, **data):
    return client.post(path, data={"csrf": csrf(client), **data})


def test_admin_panel_only_for_admins(people):
    assert people.web.get("/admin").status_code == 303            # guest: off to sign in
    assert people.bob.get("/admin").status_code == 404            # not an admin: no such page
    assert people.bob.get("/admin/users").status_code == 404
    for path in ("/admin", "/admin/users", "/admin/users/bob", "/admin/orgs", "/admin/repos", "/admin/repos/raw",
                 "/admin/tokens", "/admin/tokens?all=1", "/admin/audit", "/admin/audit?q=user&page=2",
                 "/admin/support?all=1"):
        r = people.gage.get(path)
        assert r.status_code == 200, (path, r.text[:300])
        assert r.headers["cache-control"] == "no-store"
    assert 'href="/admin"' in people.gage.get("/").text and 'href="/admin"' not in people.bob.get("/").text
    # A non-admin's post is refused the same way, and a post without the form token too.
    assert post(people.bob, "/admin/users/carol", action="disable").status_code == 404
    r = people.gage.post("/admin/users/carol", data={"action": "disable", "csrf": "nope"})
    assert r.status_code == 403
    assert not people.repo.db.connect().execute("SELECT disabled FROM users WHERE username='carol'").fetchone()[0]


def test_admin_manages_users(people):
    r = post(people.gage, "/admin/users/bob", action="admin_on")
    assert r.status_code == 303 and "now+a+site+admin" in r.headers["location"]
    assert people.bob.get("/auth/me").json()["admin"] is True
    post(people.gage, "/admin/users/bob", action="admin_off")
    assert people.bob.get("/auth/me").json()["admin"] is False

    # Disabling signs them out everywhere and stops their personal tokens.
    people.repo.create_repository("bobs")
    run(people, "repo", "set", "bobs", "--owner", "bob")
    _, token = make_token(people, people.bob, ["bobs"])
    assert token
    assert people.tc.get("/v1/tokens/current", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    post(people.gage, "/admin/users/bob", action="disable")
    assert people.bob.get("/auth/me").json()["signed_in"] is False
    assert people.tc.get("/v1/tokens/current", headers={"Authorization": f"Bearer {token}"}).status_code == 403
    page = people.gage.get("/admin/users/bob").text
    assert "disabled" in page and "Enable account" in page
    post(people.gage, "/admin/users/bob", action="enable")
    assert people.tc.get("/v1/tokens/current", headers={"Authorization": f"Bearer {token}"}).status_code == 200
    r = post(people.gage, "/admin/users/bob", action="revoke_tokens")
    assert "revoked+1+token" in r.headers["location"]
    assert people.tc.get("/v1/tokens/current", headers={"Authorization": f"Bearer {token}"}).status_code == 403

    # No locking yourself out.
    r = post(people.gage, "/admin/users/gage", action="admin_off")
    assert "err=" in r.headers["location"]
    assert people.gage.get("/auth/me").json()["admin"] is True
    # Sign out everywhere.
    post(people.gage, "/admin/users/carol", action="sign_out")
    assert people.carol.get("/auth/me").json()["signed_in"] is False
    log = people.gage.get("/admin/audit?q=user.update").text
    assert "user:gage" in log and "disabled" in log


def test_organizations_grant_repository_rights(people):
    r = post(people.gage, "/admin/orgs", name="Misery-Team", display_name="MISERY team", owner="bob")
    assert r.status_code == 303 and r.headers["location"].startswith("/orgs/misery-team")
    people.repo.create_repository("mods")
    r = post(people.gage, "/admin/repos/mods", action="owner", owner="org:misery-team")
    assert "org%3Amisery-team" in r.headers["location"]
    post(people.gage, "/admin/repos/mods", action="visibility", visibility="private")

    # bob owns the org: manages it (not a site admin) and is admin of its repositories.
    page = people.bob.get("/orgs/misery-team")
    assert page.status_code == 200 and "mods" in page.text and "Add" in page.text
    assert people.bob.get("/browse/mods/").status_code == 200
    r = post(people.bob, "/orgs/misery-team/members", username="carol", role="member")
    assert r.status_code == 303 and "msg=" in r.headers["location"], r.headers["location"]
    # carol, a member, can see the private repository and is offered it for read tokens only...
    assert people.carol.get("/browse/mods/").status_code == 200
    page = people.carol.get("/account").text.split("Personal tokens")[1]
    assert "Private ones you can read" in page and "mods" in page.split("Private ones you can read")[1]
    # ...and is not an org owner, so she can't manage it.
    assert post(people.carol, "/orgs/misery-team/members", username="carol", role="owner").status_code == 404
    # As maintainer she may publish there with a personal token, and only there.
    post(people.bob, "/orgs/misery-team/members", username="carol", role="maintainer")
    _, token = make_token(people, people.carol, ["mods"])
    assert token
    p = auth.lookup(people.repo.db.connect(), token)
    assert p.repo_roles == {repo_id(people, "mods"): "write"}
    # Guests and outsiders don't see it, nor the member list.
    assert people.web.get("/browse/mods/").status_code == 404
    out_page = people.web.get("/orgs/misery-team").text
    assert "mods" not in out_page and "carol" not in out_page

    # The last owner can't leave; a site admin can't delete an org that still owns repositories.
    r = post(people.bob, "/orgs/misery-team/members", username="bob", role="member")
    assert "last+owner" in r.headers["location"]
    r = post(people.gage, "/orgs/misery-team/delete", confirm="misery-team")
    assert "still+owns" in r.headers["location"]
    assert post(people.bob, "/orgs/misery-team/delete", confirm="misery-team").headers["location"].count("err=") == 1

    # Removing carol from the org takes her rights away on the next request.
    post(people.bob, "/orgs/misery-team/members", username="carol", role="remove")
    assert auth.lookup(people.repo.db.connect(), token).repo_roles == {}
    assert people.carol.get("/browse/mods/").status_code == 404

    # Org owners can flip visibility of the org's repositories.
    post(people.bob, "/orgs/misery-team/repos/mods/visibility", visibility="public")
    assert people.web.get("/browse/mods/").status_code == 200
    # Account page lists the org.
    assert "/orgs/misery-team" in people.bob.get("/account").text

    post(people.gage, "/admin/repos/mods", action="owner", owner="-")
    r = post(people.gage, "/orgs/misery-team/delete", confirm="misery-team")
    assert r.headers["location"].startswith("/admin/orgs?msg=")
    assert people.gage.get("/orgs/misery-team").status_code == 404


def test_repo_member_and_tokens_from_panel(people):
    people.repo.create_repository("shared")
    post(people.gage, "/admin/repos/shared", action="member", username="carol", role="write")
    assert "carol" in people.gage.get("/admin/repos/shared").text
    _, token = make_token(people, people.carol, ["shared"])
    assert token
    r = post(people.gage, "/admin/repos/shared", action="member", username="nobody", role="read")
    assert "err=" in r.headers["location"]

    r = post(people.gage, "/admin/tokens", name="ci", scopes="publish:misery-* promote:misery-*")
    assert r.status_code == 200 and "Server token" in r.text
    assert post(people.gage, "/admin/tokens", name="bad", scopes="root").headers["location"].startswith("/admin/tokens?err=")
    tid = people.repo.db.connect().execute("SELECT id FROM tokens WHERE name='ci'").fetchone()[0]
    r = post(people.gage, f"/admin/tokens/{tid}/revoke")
    assert "revoked" in r.headers["location"]
    assert "ci" in people.gage.get("/admin/tokens?all=1").text


def test_support_from_panel(people):
    people.web.post("/support", data={"category": "bug", "email": "x@example.test", "message": "it broke, help please"})
    page = people.gage.get("/admin/support").text
    assert "it broke" in page
    mid = people.repo.db.connect().execute("SELECT id FROM support_messages").fetchone()[0]
    post(people.gage, f"/admin/support/{mid}", status="closed")
    assert "it broke" not in people.gage.get("/admin/support").text
    assert "it broke" in people.gage.get("/admin/support?all=1").text


# --- group repositories ------------------------------------------------------------------------

def test_group_validation(env):
    env.repo.create_repository("tg11", "hosted", "apt")
    env.repo.create_repository("ubuntu", "proxy", "apt", config={"upstream": "http://archive.example/ubuntu"})
    for members, msg in ((["nope"], "no repository"), (["raw"], "raw repository"), ([], "at least one"),
                         (["all"], "itself")):
        with pytest.raises(AlloyError, match=msg):
            env.repo.create_repository("all", "group", "apt", config={"members": members})
    env.repo.create_repository("all", "group", "apt", config={"members": ["tg11", "ubuntu", "tg11"]})
    assert env.repo.repository("all")["config"]["members"] == ["tg11", "ubuntu"]
    with pytest.raises(AlloyError, match="itself a group"):
        env.repo.create_repository("all2", "group", "apt", config={"members": ["all"]})
    assert env.repo.set_group_members("all", ["ubuntu", "tg11"]) == ["ubuntu", "tg11"]
    with pytest.raises(AlloyError, match="not a group"):
        env.repo.set_group_members("tg11", ["ubuntu"])


def test_apt_group_serves_hosted_and_proxied(people):
    env = people
    env.repo.create_repository("tg11", "hosted", "apt")
    env.repo.apt.generate_key("Alloy apt test key")
    env.repo.create_repository("ubuntu", "proxy", "apt", config={"upstream": "http://archive.example/ubuntu"})
    with env.repo.db.connect() as conn:
        debpub = auth.create_token(conn, "debs", ["publish:alloy-*"])
    deb = make_deb(env.tmp, "alloy-hello", "1.0-1")
    assert apt_upload(env.tc, debpub, "tg11", "stable", deb).status_code == 201

    # Created from the admin panel, members ticked in lookup order.
    r = post(env.gage, "/admin/repos", name="all", kind="group apt", members=["tg11", "ubuntu"])
    assert r.status_code == 303 and "err" not in r.headers["location"], r.headers["location"]
    web = env.web
    assert web.get("/apt/all/dists/stable/InRelease").content == web.get("/apt/tg11/dists/stable/InRelease").content
    assert web.get("/apt/all/dists/noble/InRelease").content == b"signed by ubuntu v1"
    pool = web.get("/apt/tg11/").text
    assert "alloy-hello" in pool
    fname = env.repo.db.connect().execute("SELECT filename FROM apt_packages").fetchone()[0]
    assert web.get(f"/apt/all/{fname}").content == deb.read_bytes()
    assert web.get("/apt/all/pool/main/h/hello/hello_2.10-3_amd64.deb").content == b"D" * 300_000
    assert web.get("/apt/all/dists/sid/InRelease").status_code == 404

    page = re.sub(r"<[^>]+>", "", web.get("/apt/all/").text)
    assert "Group repository" in page and "Suites: stable noble" in page and "ubuntu-archive-keyring" in page
    listing = web.get("/browse/all/?format=json").json()
    assert {e["name"] for e in listing["entries"]} == {"dists", "pool"}
    top = {r["name"]: r for r in web.get("/browse/?format=json").json()["repositories"]}
    assert top["all"]["files"] == top["tg11"]["files"] + top["ubuntu"]["files"]

    # A private member is skipped for people who can't read it.
    post(env.gage, "/admin/repos/tg11", action="visibility", visibility="private")
    assert web.get("/apt/all/dists/stable/InRelease").status_code == 404
    assert env.gage.get("/apt/all/dists/stable/InRelease").status_code == 200

    # Reorder: ubuntu first.
    r = post(env.gage, "/admin/repos/all", action="group_members", members=["ubuntu", "tg11"])
    assert "ubuntu" in r.headers["location"]
    assert env.repo.repository("all")["config"]["members"] == ["ubuntu", "tg11"]
    # Nobody publishes into a group.
    r = apt_upload(env.tc, debpub, "all", "stable", deb)
    assert r.status_code == 400 and "upload to a hosted one" in r.text


def test_cli_orgs_and_groups(people, capsys):
    run(people, "org", "create", "tg11", "--owner", "gage", "--display-name", "TG11")
    run(people, "org", "member", "tg11", "bob", "maintainer")
    people.repo.create_repository("site")
    run(people, "repo", "set", "site", "--owner", "org:tg11")
    run(people, "org", "list")
    run(people, "repo", "list")
    out = capsys.readouterr().out
    assert "gage(owner), bob(maintainer)" in out and "org:tg11" in out
    conn = people.repo.db.connect()
    bob = conn.execute("SELECT id FROM users WHERE username='bob'").fetchone()[0]
    assert auth.user_repo_roles(conn, bob, False) == {repo_id(people, "site"): "write"}
    with pytest.raises(SystemExit, match="still owns"):
        run(people, "org", "delete", "tg11")
    people.repo.create_repository("hf", "proxy", "hf", config={"upstream": "https://huggingface.co"})
    run(people, "repo", "create", "models", "--type", "group", "--format", "hf", "--member", "hf")
    run(people, "repo", "group", "models", "hf")
    assert people.repo.repository("models")["config"]["members"] == ["hf"]
    with pytest.raises(SystemExit, match="no repository"):
        run(people, "repo", "group", "models", "nope")


def test_repo_role_helper(people):
    conn = people.repo.db.connect()
    people.repo.create_repository("x")
    with people.repo.db.connect() as c:
        orgs.create_org(c, "o", owner="bob")
        orgs.set_member(c, orgs.org_row(c, "o"), "carol", "member", "test")
        orgs.set_repo_owner(c, conn.execute("SELECT * FROM repositories WHERE name='x'").fetchone(), "org:o", "test")
        orgs.set_repo_member(c, conn.execute("SELECT * FROM repositories WHERE name='x'").fetchone(), "carol",
                             "write", "test")
    r = conn.execute("SELECT * FROM repositories WHERE name='x'").fetchone()

    class U:
        def __init__(self, name, admin=False):
            self.id = conn.execute("SELECT id FROM users WHERE username=?", (name,)).fetchone()[0]
            self.is_admin = admin

    assert orgs.repo_role(conn, U("bob"), r) == "admin"
    assert orgs.repo_role(conn, U("carol"), r) == "write"      # direct write beats org member (read)
    assert orgs.repo_role(conn, U("gage", True), r) == "admin"
    assert orgs.repo_role(conn, None, r) is None
