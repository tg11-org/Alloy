import base64
import ipaddress

import pytest
from fastapi.testclient import TestClient

from alloy.config import RateLimitConfig, from_dict
from alloy.server import auth
from alloy.server.app import create_app
from alloy.server.ratelimit import Buckets, RateLimiter, token_in, visitor


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def limited(env, **kw):
    env.cfg.ratelimit = RateLimitConfig(enabled=True, **kw)
    app = create_app(env.cfg, env.repo, resign_interval=0)
    clock = Clock()
    app.state.limiter.buckets.clock = clock
    app.state.limiter.clock = clock
    return TestClient(app), clock


def test_buckets_refill():
    c = Clock()
    b = Buckets(c)
    assert [b.take("k", 60, 3) for _ in range(3)] == [0, 0, 0]
    wait = b.take("k", 60, 3)
    assert wait == pytest.approx(1.0)
    c.t += 1
    assert b.take("k", 60, 3) == 0
    assert b.take("other", 60, 3) == 0


def test_sweep_forgets_full_buckets():
    c = Clock()
    b = Buckets(c, max_keys=2)
    for k in "abc":
        b.take(k, 60, 2)
    c.t += 100
    b.take("d", 60, 2)
    assert len(b._b) <= 2


def test_token_in():
    assert token_in({"authorization": "Bearer alloy_x"}) == "alloy_x"
    basic = base64.b64encode(b"__token__:alloy_y").decode()
    assert token_in({"authorization": f"Basic {basic}"}) == "alloy_y"
    assert token_in({"authorization": "Bearer nope"}) is None
    assert token_in({"authorization": "Basic !!!"}) is None
    assert token_in({}) is None


def test_off_by_default(env):
    assert env.cfg.ratelimit.enabled is False
    tc = TestClient(create_app(env.cfg, env.repo, resign_interval=0))
    for _ in range(50):
        assert tc.get("/v1/metadata/timestamp.json").status_code != 429


def test_reads_limited_per_ip(env):
    tc, clock = limited(env, requests_per_minute=60, burst=5)
    codes = [tc.get("/v1/metadata/timestamp.json").status_code for _ in range(6)]
    assert codes[:5] == [200] * 5 and codes[5] == 429
    r = tc.get("/v1/metadata/timestamp.json")
    assert r.status_code == 429 and r.headers["retry-after"] == "1" and "too many" in r.json()["error"]
    assert tc.get("/healthz").status_code == 200  # exempt
    clock.t += 2
    assert tc.get("/v1/metadata/timestamp.json").status_code == 200


def test_tokens_get_their_own_bucket_admin_exempt(env):
    with env.repo.db.connect() as conn:
        demo = auth.create_token(conn, "demo", ["publish:demo-*"])
    tc, _ = limited(env, requests_per_minute=60, burst=2, token_requests_per_minute=600)
    for _ in range(2):
        tc.get("/v1/metadata/timestamp.json")
    assert tc.get("/v1/metadata/timestamp.json").status_code == 429
    h = {"Authorization": f"Bearer {demo}"}
    assert all(tc.get("/v1/metadata/timestamp.json", headers=h).status_code == 200 for _ in range(20))
    # an invalid token gets no bonus
    assert tc.get("/v1/metadata/timestamp.json", headers={"Authorization": "Bearer alloy_fake"}).status_code == 429
    admin = {"Authorization": f"Bearer {env.admin}"}
    assert all(tc.get("/v1/metadata/timestamp.json", headers=admin).status_code == 200 for _ in range(50))


def test_writes_and_signin(env):
    tc, _ = limited(env, writes_per_minute=2, signin_per_minute=1)
    assert tc.post("/v1/uploads", json={}).status_code != 429
    assert tc.post("/v1/uploads", json={}).status_code != 429
    assert tc.post("/v1/uploads", json={}).status_code == 429
    assert tc.post("/support", data={}).status_code != 429
    assert tc.post("/support", data={}).status_code == 429
    assert tc.get("/").status_code == 200  # reads are a separate bucket


def test_trusted_proxy_without_header_not_limited():
    lim = RateLimiter(RateLimitConfig(enabled=True, requests_per_minute=1, burst=1), lambda t: None,
                      [ipaddress.ip_network("127.0.0.1/32")], Clock())
    assert all(lim.check("GET", "/", "127.0.0.1", {}) == 0 for _ in range(5))
    assert lim.check("GET", "/", "203.0.113.9", {}) == 0
    assert lim.check("GET", "/", "203.0.113.9", {}) > 0
    lim2 = RateLimiter(RateLimitConfig(enabled=True, requests_per_minute=1, burst=1, exempt_ips=["198.51.100.0/24"]),
                       lambda t: None, [], Clock())
    assert all(lim2.check("GET", "/", "198.51.100.7", {}) == 0 for _ in range(5))


def test_config_parse():
    cfg = from_dict({"ratelimit": {"enabled": True, "requests_per_minute": 100, "burst": 50,
                                   "exempt_ips": ["10.0.0.0/8"]}})
    assert cfg.ratelimit.enabled and cfg.ratelimit.requests_per_minute == 100.0 and cfg.ratelimit.burst == 50
    assert cfg.ratelimit.exempt_ips == ["10.0.0.0/8"] and cfg.ratelimit.writes_per_minute == 60


def test_an_ipv6_network_is_one_visitor():
    assert visitor("2001:db8:1:2:3:4:5:6") == visitor("2001:db8:1:2::9") == "2001:db8:1:2::/64"
    assert visitor("2001:db8:1:3::9") != visitor("2001:db8:1:2::9")
    assert visitor("::ffff:192.0.2.1") == visitor("192.0.2.1") == "192.0.2.1"
    assert visitor("testclient") == "testclient" and visitor(None) is None
    lim = RateLimiter(RateLimitConfig(enabled=True, requests_per_minute=1, burst=2), lambda t: None, [], Clock())
    assert [lim.check("GET", "/", f"2001:db8::{i}", {}) > 0 for i in range(4)] == [False, False, True, True]
