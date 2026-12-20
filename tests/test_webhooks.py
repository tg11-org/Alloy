"""Repository webhooks: Discord, Slack and signed JSON deliveries, retries, the page and the API."""

import datetime as dt
import hashlib
import hmac
import json
import socket

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy import metadata as md
from alloy.server import auth, webhooks
from alloy.server.app import create_app

from conftest import upload
from test_accounts import FakeProvider, ISSUER, sign_in  # noqa: F401
from test_personal_tokens import csrf, run
from test_pypi import twine

DISCORD = "https://discord.com/api/webhooks/123456789012345678/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGH"


class Receiver:
    def __init__(self):
        self.requests: list[httpx.Request] = []
        self.answers: list[httpx.Response] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        return self.answers.pop(0) if self.answers else httpx.Response(204)

    def bodies(self):
        return [json.loads(r.content) for r in self.requests]


@pytest.fixture
def hooks(env, monkeypatch):
    # No DNS in tests: every name resolves to a public address.
    monkeypatch.setattr(webhooks.socket, "getaddrinfo",
                        lambda host, port, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("162.159.135.232", port))])
    env.cfg.webhooks.coalesce_seconds = 0
    env.rx = Receiver()
    env.app = create_app(env.cfg, env.repo, resign_interval=0, webhook_transport=httpx.MockTransport(env.rx.handler))
    env.tc = TestClient(env.app)
    env.wh = env.app.state.webhooks
    return env


def add(env, url=DISCORD, repo="raw", **kw):
    with env.repo.db.connect() as conn:
        r = conn.execute("SELECT * FROM repositories WHERE name=?", (repo,)).fetchone()
        return webhooks.create(conn, env.cfg, r, url, **kw)


def later(seconds):
    return md.utcnow() + dt.timedelta(seconds=seconds)


def test_check_url():
    for bad in ("http://example.com/x", "https://127.0.0.1/x", "https://10.1.2.3/", "https://[::1]/", "https://localhost/",
                "https://169.254.169.254/latest", "https://[::ffff:127.0.0.1]/", "ftp://example.com/", "https://u:p@1.1.1.1/",
                "https://foo.internal/", "not a url"):
        with pytest.raises(webhooks.WebhookError):
            webhooks.check_url(bad)
    assert webhooks.check_url(" https://1.1.1.1/hook ") == "https://1.1.1.1/hook"
    assert webhooks.check_url("http://127.0.0.1:9000/x", allow_private=True)
    assert webhooks.guess_kind(DISCORD) == "discord"
    assert webhooks.guess_kind("https://hooks.slack.com/services/T/B/x") == "slack"
    assert webhooks.guess_kind("https://ci.example.org/alloy") == "json"
    masked = webhooks.mask_url(DISCORD)
    assert "123456789012345678" in masked and "abcdefghijkl" not in masked


def test_private_target_refused_at_send_time(hooks, monkeypatch):
    add(hooks)
    # The name now points inside the network (DNS rebinding): the delivery fails without a request.
    monkeypatch.setattr(webhooks.socket, "getaddrinfo",
                        lambda host, port, **kw: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.5", port))])
    assert upload(hooks.tc, hooks.build, "misery-tg11", "1.0", {"a.zip": b"x"}).status_code == 201
    hooks.wh.run_once()
    assert hooks.rx.requests == []
    row = hooks.repo.db.connect().execute("SELECT status, error FROM webhook_deliveries").fetchone()
    assert row["status"] == "failed" and "private" in row["error"]


def test_discord_message_on_publish_and_promote(hooks):
    made = add(hooks)
    assert made["kind"] == "discord" and made["events"] == ["promote", "publish"] and made["secret"] is None
    r = upload(hooks.tc, hooks.promoter, "misery-tg11", "0.20.0", {"misery.zip": b"x" * 2048, "readme.txt": b"hi"},
               changelog="Fixed the @everyone bug", channel="test")
    assert r.status_code == 201
    assert hooks.wh.run_once() == 1
    (req,) = hooks.rx.requests
    assert str(req.url) == DISCORD and req.headers["x-alloy-event"] == "publish"
    assert "x-alloy-signature-256" not in req.headers
    body = json.loads(req.content)
    assert body["allowed_mentions"] == {"parse": []} and body["username"] == "Alloy"
    (embed,) = body["embeds"]
    assert embed["title"] == "misery-tg11 0.20.0 published"
    assert embed["url"] == "http://testserver/packages/misery-tg11/0.20.0"
    assert embed["color"] == 0x00ABAD and embed["description"] == "Fixed the @everyone bug"
    fields = {f["name"]: f["value"] for f in embed["fields"]}
    assert fields["Repository"] == "raw (hosted raw)" and fields["By"] == "token promoter"
    assert fields["Channel"] == "test" and "misery.zip (2.0 KB)" in fields["Files"]

    # Moving a channel is a promote; setting it to the version it already has is not.
    assert hooks.tc.put("/v1/packages/misery-tg11/channels/stable", json={"version": "0.20.0"},
                        headers={"Authorization": f"Bearer {hooks.promoter}"}).status_code == 200
    hooks.tc.put("/v1/packages/misery-tg11/channels/stable", json={"version": "0.20.0"},
                 headers={"Authorization": f"Bearer {hooks.promoter}"})
    assert hooks.wh.run_once() == 1
    embed = hooks.rx.bodies()[-1]["embeds"][0]
    assert embed["title"] == "misery-tg11 0.20.0 → stable" and embed["color"] == 0x007F82
    assert hooks.wh.run_once() == 0
    h = webhooks.list_hooks(hooks.repo.db.connect(), 1)[0]
    assert h["last_status"] == 204 and h["failures"] == 0


def test_filters_events_and_packages(hooks):
    add(hooks, packages="misery-*", events=["delete"])
    add(hooks, url="https://ci.example.org/hook", events=["publish"], packages="other-*")
    upload(hooks.tc, hooks.admin, "misery-tg11", "1.0", {"a.zip": b"x"})
    hooks.wh.run_once()
    assert hooks.rx.requests == []          # first wants deletes only, second other-* only
    hooks.tc.delete("/v1/packages/misery-tg11/versions/1.0", headers={"Authorization": f"Bearer {hooks.admin}"})
    hooks.wh.run_once()
    (b,) = hooks.rx.bodies()
    assert b["embeds"][0]["title"] == "misery-tg11 1.0 removed"


def test_json_signed_and_slack(hooks):
    made = add(hooks, url="https://ci.example.org/alloy")
    add(hooks, url="https://hooks.slack.com/services/T0/B0/xyz")
    assert made["kind"] == "json" and len(made["secret"]) > 30
    upload(hooks.tc, hooks.build, "misery-x", "2.0", {"a.zip": b"x"})
    assert hooks.wh.run_once() == 2
    by_host = {r.url.host: r for r in hooks.rx.requests}
    j = by_host["ci.example.org"]
    want = "sha256=" + hmac.new(made["secret"].encode(), j.content, hashlib.sha256).hexdigest()
    assert j.headers["x-alloy-signature-256"] == want
    p = json.loads(j.content)
    assert p["event"] == "publish" and p["package"] == {"name": "misery-x", "version": "2.0",
                                                         "url": "http://testserver/packages/misery-x/2.0"}
    assert p["repository"]["name"] == "raw" and p["delivery"] == int(j.headers["x-alloy-delivery"])
    assert p["files"][0]["sha256"] == hashlib.sha256(b"x").hexdigest()
    s = json.loads(by_host["hooks.slack.com"].content)
    assert s["text"].startswith("*<http://testserver/packages/misery-x/2.0|misery-x 2.0 published>*")


def test_pypi_wheel_and_sdist_become_one_message(hooks):
    hooks.cfg.webhooks.coalesce_seconds = 10
    hooks.repo.create_repository("python", "hosted", "pypi")
    with hooks.repo.db.connect() as conn:
        tok = auth.create_token(conn, "demo", ["publish:demo-*", "delete:demo-*"])
    add(hooks, repo="python", events=["publish", "yank", "delete"])
    from test_pypi import wheel

    assert twine(hooks.tc, tok, "python", "demo_pkg-1.0-py3-none-any.whl", wheel()).status_code == 200
    assert twine(hooks.tc, tok, "python", "demo_pkg-1.0.tar.gz", b"sdist").status_code == 200
    assert hooks.wh.run_once() == 0                     # waiting for more files of 1.0
    assert hooks.wh.run_once(later(11)) == 1
    (b,) = hooks.rx.bodies()
    files = {f["name"]: f["value"] for f in b["embeds"][0]["fields"]}["Files"]
    assert "demo_pkg-1.0-py3-none-any.whl" in files and "demo_pkg-1.0.tar.gz" in files
    assert b["embeds"][0]["url"] == "http://testserver/pypi/python/"
    hooks.repo.pypi.yank("python", "demo-pkg", "1.0", "broken")
    hooks.wh.run_once(later(11))
    e = hooks.rx.bodies()[-1]["embeds"][0]
    assert e["title"] == "demo-pkg 1.0 yanked" and {f["name"]: f["value"] for f in e["fields"]}["Reason"] == "broken"


def test_retries_rate_limits_and_gone(hooks):
    add(hooks)
    hooks.rx.answers = [httpx.Response(500, text="oops"), httpx.Response(429, json={"retry_after": 2.5}),
                        httpx.Response(204)]
    upload(hooks.tc, hooks.build, "misery-r", "1.0", {"a.zip": b"x"})
    hooks.wh.run_once()
    conn = hooks.repo.db.connect()
    d = conn.execute("SELECT * FROM webhook_deliveries").fetchone()
    assert d["status"] == "pending" and d["attempts"] == 1 and d["response_status"] == 500 and d["error"] == "oops"
    assert hooks.wh.run_once(later(10)) == 0            # backoff: 30 s
    hooks.wh.run_once(later(31))                        # 429: try again in 2.5 s, not counted as a failure
    d = conn.execute("SELECT * FROM webhook_deliveries").fetchone()
    assert d["attempts"] == 1 and d["response_status"] == 429
    hooks.wh.run_once(later(40))
    d = conn.execute("SELECT * FROM webhook_deliveries").fetchone()
    assert d["status"] == "delivered" and d["attempts"] == 2 and len(hooks.rx.requests) == 3

    # The Discord webhook was deleted on their side: give up and disable the hook.
    hooks.rx.answers = [httpx.Response(404, json={"message": "Unknown Webhook"})]
    upload(hooks.tc, hooks.build, "misery-r", "1.1", {"a.zip": b"x"})
    hooks.wh.run_once(later(41))
    h = conn.execute("SELECT * FROM webhooks").fetchone()
    assert not h["active"] and "404" in h["disabled_reason"]
    assert conn.execute("SELECT status FROM webhook_deliveries ORDER BY id DESC").fetchone()["status"] == "failed"
    upload(hooks.tc, hooks.build, "misery-r", "1.2", {"a.zip": b"x"})
    assert conn.execute("SELECT count(*) FROM webhook_deliveries").fetchone()[0] == 2   # disabled: nothing queued


def test_cli(hooks, capsys):
    hooks.site = hooks
    run(hooks, "webhook", "add", "raw", "https://ci.example.org/x", "--event", "publish", "--packages", "misery-*")
    out = capsys.readouterr().out
    assert "webhook 1 added" in out and "signing secret" in out
    run(hooks, "webhook", "test", "raw", "1")
    hooks.wh.run_once()
    assert hooks.rx.bodies()[0]["event"] == "ping"
    run(hooks, "webhook", "list", "raw")
    assert "misery-*" in capsys.readouterr().out
    run(hooks, "webhook", "deliveries", "raw", "1")
    assert "delivered" in capsys.readouterr().out
    run(hooks, "webhook", "remove", "raw", "1")
    assert webhooks.list_hooks(hooks.repo.db.connect(), 1) == []


@pytest.fixture
def people(hooks):
    hooks.cfg.accounts.issuer = ISSUER
    hooks.cfg.accounts.client_id = "alloy"
    hooks.cfg.accounts.client_secret = "s3cret"
    hooks.cfg.accounts.admin_subjects = ["u-gage"]
    hooks.idp = FakeProvider()
    hooks.app = create_app(hooks.cfg, hooks.repo, resign_interval=0, oidc_transport=httpx.MockTransport(hooks.idp.handler),
                           webhook_transport=httpx.MockTransport(hooks.rx.handler))
    hooks.wh = hooks.app.state.webhooks
    hooks.browsers = {}
    for name in ("gage", "bob", "carol"):
        hooks.idp.claims = {"sub": f"u-{name}", "preferred_username": name, "name": name.title(),
                            "email": f"{name}@example.test"}
        b = TestClient(hooks.app, follow_redirects=False)
        sign_in(hooks, b)
        hooks.browsers[name] = b
    hooks.repo.create_repository("huefox")
    run(hooks, "repo", "set", "huefox", "--owner", "bob")
    return hooks


def test_page_for_repository_admins_only(people):
    bob, carol = people.browsers["bob"], people.browsers["carol"]
    assert TestClient(people.app, follow_redirects=False).get("/repos/huefox/webhooks").status_code == 303
    assert carol.get("/repos/huefox/webhooks").status_code == 404
    assert carol.post("/repos/huefox/webhooks", data={"csrf": csrf(carol), "url": DISCORD,
                                                     "events": ["publish"]}).status_code == 404
    assert "/repos/huefox/webhooks" in bob.get("/browse/huefox/").text
    assert "/repos/huefox/webhooks" not in carol.get("/browse/huefox/").text
    page = bob.get("/repos/huefox/webhooks")
    assert page.status_code == 200 and "Add a webhook" in page.text
    assert bob.post("/repos/huefox/webhooks", data={"csrf": "x", "url": DISCORD}).status_code == 403
    bad = bob.post("/repos/huefox/webhooks", data={"csrf": csrf(bob), "url": "https://127.0.0.1/", "events": ["publish"]})
    assert bad.status_code == 400 and "private or local" in bad.text
    r = bob.post("/repos/huefox/webhooks", data={"csrf": csrf(bob), "url": DISCORD, "events": ["publish"],
                                                 "label": "#releases"})
    assert r.status_code == 200 and "#releases" in r.text and "abcdefghijkl" not in r.text
    (h,) = webhooks.list_hooks(people.repo.db.connect(), 2)
    r = bob.post(f"/repos/huefox/webhooks/{h['id']}", data={"csrf": csrf(bob), "action": "test"})
    assert r.status_code == 303
    people.wh.run_once()
    assert people.rx.bodies()[0]["embeds"][0]["title"] == "Webhook test from huefox"
    page = bob.get("/repos/huefox/webhooks").text
    assert "test message" in page and "delivered" in page
    did = people.repo.db.connect().execute("SELECT id FROM webhook_deliveries").fetchone()[0]
    bob.post(f"/repos/huefox/webhooks/{h['id']}", data={"csrf": csrf(bob), "action": "redeliver", "delivery": did})
    people.wh.run_once()
    assert len(people.rx.requests) == 2
    bob.post(f"/repos/huefox/webhooks/{h['id']}", data={"csrf": csrf(bob), "action": "disable"})
    assert not webhooks.list_hooks(people.repo.db.connect(), 2)[0]["active"]
    bob.post(f"/repos/huefox/webhooks/{h['id']}", data={"csrf": csrf(bob), "action": "delete"})
    assert webhooks.list_hooks(people.repo.db.connect(), 2) == []
    # Site admins manage every repository's webhooks.
    assert people.browsers["gage"].get("/repos/huefox/webhooks").status_code == 200


def test_api(people):
    from test_personal_tokens import make_token

    bob = people.browsers["bob"]
    _, tok = make_token(people, bob, ["huefox"], actions=("publish",))
    hdr = {"Authorization": f"Bearer {tok}"}
    tc = TestClient(people.app)
    r = tc.post("/v1/repositories/huefox/webhooks", json={"url": "https://ci.example.org/h", "events": ["publish"],
                                                          "packages": "huefox-*"}, headers=hdr)
    assert r.status_code == 201, r.text
    hid, secret = r.json()["id"], r.json()["secret"]
    assert secret and tc.get("/v1/repositories/huefox/webhooks", headers=hdr).json()["webhooks"][0]["packages"] == "huefox-*"
    assert "secret" not in json.dumps(tc.get("/v1/repositories/huefox/webhooks", headers=hdr).json()["webhooks"][0]
                                      ).replace("has_secret", "")
    assert tc.patch(f"/v1/repositories/huefox/webhooks/{hid}", json={"active": False}, headers=hdr).json()["active"] == 0
    assert tc.post(f"/v1/repositories/huefox/webhooks/{hid}/test", headers=hdr).status_code == 202
    people.wh.run_once()
    assert people.rx.bodies()[0]["event"] == "ping"     # a test is sent even while the hook is disabled
    assert tc.get(f"/v1/repositories/huefox/webhooks/{hid}/deliveries", headers=hdr).json()["deliveries"][0]["status"] \
        == "delivered"
    # Someone else's repository, a token not chosen for it, or a build token: refused.
    assert tc.get("/v1/repositories/raw/webhooks", headers=hdr).status_code == 403
    assert tc.get("/v1/repositories/huefox/webhooks",
                  headers={"Authorization": f"Bearer {people.build}"}).status_code == 403
    assert tc.get("/v1/repositories/huefox/webhooks",
                  headers={"Authorization": f"Bearer {people.admin}"}).status_code == 200
    assert tc.delete(f"/v1/repositories/huefox/webhooks/{hid}", headers=hdr).json() == {"deleted": hid}


def test_npm_publish_and_dist_tag(hooks):
    from test_npm import bearer, publish_doc

    hooks.repo.create_repository("js", "hosted", "npm")
    with hooks.repo.db.connect() as conn:
        prom = auth.create_token(conn, "prom", ["publish:*", "promote:*"])
    add(hooks, repo="js")
    assert hooks.tc.put("/npm/js/@everyone%2fpkg", json=publish_doc("@everyone/pkg"), headers=bearer(prom)).status_code == 200
    assert hooks.tc.put("/npm/js/-/package/@everyone%2fpkg/dist-tags/next", json="1.0.0",
                        headers=bearer(prom)).status_code == 200
    hooks.wh.run_once()
    a, b = hooks.rx.bodies()
    assert a["embeds"][0]["title"] == "@everyone/pkg 1.0.0 published" and a["allowed_mentions"] == {"parse": []}
    assert {f["name"]: f["value"] for f in a["embeds"][0]["fields"]}["Tags"] == "latest"
    assert b["embeds"][0]["title"] == "@everyone/pkg 1.0.0 → next"


def test_apt_architectures_merge_and_copy(hooks):
    from test_apt import apt_upload, make_deb

    hooks.repo.create_repository("tg11", "hosted", "apt")
    hooks.repo.apt.generate_key("Alloy apt test key")
    with hooks.repo.db.connect() as conn:
        tok = auth.create_token(conn, "debs", ["publish:alloy-*", "promote:alloy-*"])
    add(hooks, repo="tg11")
    debs = [make_deb(hooks.tmp, "alloy-tool", "1.0-1", arch) for arch in ("amd64", "arm64")]
    assert apt_upload(hooks.tc, tok, "tg11", "testing", *debs).status_code == 201
    assert hooks.tc.post("/v1/apt/tg11/dists/stable/copy", json={"from": "testing", "package": "alloy-tool",
                                                                  "version": "1.0-1"},
                         headers={"Authorization": f"Bearer {tok}"}).status_code == 200
    hooks.wh.run_once()
    pub, promo = hooks.rx.bodies()
    f = {x["name"]: x["value"] for x in pub["embeds"][0]["fields"]}
    assert pub["embeds"][0]["title"] == "alloy-tool 1.0-1 published"
    assert f["Architectures"] == "amd64, arm64" and f["Distribution"] == "testing"
    assert "alloy-tool_1.0-1_amd64.deb" in f["Files"]
    assert promo["embeds"][0]["title"] == "alloy-tool 1.0-1 → stable"
    assert {x["name"]: x["value"] for x in promo["embeds"][0]["fields"]}["Distribution"] == "testing → stable"


def test_background_thread_delivers(hooks):
    import time

    add(hooks)
    with TestClient(hooks.app) as tc:          # runs the lifespan: the webhook thread starts
        assert upload(tc, hooks.build, "misery-bg", "1.0", {"a.zip": b"x"}).status_code == 201
        deadline = time.time() + 5
        while not hooks.rx.requests and time.time() < deadline:
            time.sleep(0.05)
    assert hooks.rx.bodies()[0]["embeds"][0]["title"] == "misery-bg 1.0 published"
    assert hooks.wh._thread is None             # stopped with the app
