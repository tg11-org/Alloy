"""Proxies refuse to connect to internal addresses, whatever an upstream's redirects, URLs or DNS say."""

import asyncio
import hashlib
import ipaddress
import json
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpcore
import httpx
import pytest
from fastapi.testclient import TestClient

from alloy import config
from alloy.server import netguard
from alloy.server.app import create_app
from alloy.server.apt import AptProxy
from alloy.server.cargo import CargoProxy
from alloy.server.docker import DockerProxy
from alloy.server.github import GithubProxy
from alloy.server.go import GoProxy
from alloy.server.iso import IsoProxy
from alloy.server.hf import HfProxy
from alloy.server.conda import CondaProxy
from alloy.server.maven import MavenProxy
from alloy.server.netguard import AllowList, GuardedBackend, is_internal
from alloy.server.npm import NpmProxy
from alloy.server.pypi import PypiProxy
from alloy.server.service import AlloyError
from alloy.server.snap import SnapProxy

PUBLIC = "93.184.216.34"


@pytest.fixture(autouse=True)
def no_env_proxy(monkeypatch):
    for k in ("http_proxy", "https_proxy", "all_proxy"):
        monkeypatch.delenv(k, raising=False)
        monkeypatch.delenv(k.upper(), raising=False)


@pytest.fixture
def dns(monkeypatch):
    """Host name -> list of answers; each answer is a list of addresses, the last one repeats."""
    table = {}
    real = socket.getaddrinfo

    def fake(host, port, *a, **kw):
        name = host.decode() if isinstance(host, bytes) else host
        if name not in table:
            return real(host, port, *a, **kw)
        answers = table[name]
        addrs = answers.pop(0) if len(answers) > 1 else answers[0]
        return [(socket.AF_INET6 if ":" in x else socket.AF_INET, socket.SOCK_STREAM, 6, "", (x, port)) for x in addrs]

    monkeypatch.setattr(socket, "getaddrinfo", fake)
    return table


@pytest.fixture
def web():
    """A real HTTP server on 127.0.0.1. `routes` maps path -> (status, headers, body); `hits` lists requests."""
    class H(BaseHTTPRequestHandler):
        def do_GET(self):
            self.server.hits.append((self.headers["Host"].split(":")[0], self.path))
            status, headers, body = self.server.routes.get(self.path, (404, {}, b""))
            self.send_response(status)
            for k, v in headers.items():
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass

    s = ThreadingHTTPServer(("127.0.0.1", 0), H)
    s.hits, s.routes, s.port = [], {}, s.server_address[1]
    threading.Thread(target=s.serve_forever, daemon=True).start()
    yield s
    s.shutdown()
    s.server_close()


@pytest.mark.parametrize("ip", [
    "127.0.0.1", "127.8.8.8", "0.0.0.0", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1",
    "224.0.0.1", "255.255.255.255", "240.0.0.1", "::1", "::", "fe80::1", "fc00::1", "fd00:ec2::254", "fec0::1", "ff02::1",
    "ff0e::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "::127.0.0.1", "64:ff9b::7f00:1", "64:ff9b::a9fe:a9fe",
    "2002:7f00:1::", "2002:a00:1::1"])
def test_internal(ip):
    assert is_internal(ipaddress.ip_address(ip))


@pytest.mark.parametrize("ip", ["1.1.1.1", PUBLIC, "2606:4700:4700::1111", "::ffff:1.1.1.1", "64:ff9b::101:101"])
def test_public(ip):
    assert not is_internal(ipaddress.ip_address(ip))


def test_allow_list():
    a = AllowList(["10.0.0.5", "192.168.1.0/24", "Nexus.LAN", "fd00::/8"])
    ok = lambda host, ip: a.permits(host, ipaddress.ip_address(ip))
    assert ok("x", "10.0.0.5") and ok("x", "::ffff:10.0.0.5") and ok("x", "192.168.1.77") and ok("x", "fd00::1")
    assert ok("nexus.lan", "172.16.0.1") and ok("NEXUS.lan.", "172.16.0.1") and ok("x", "1.1.1.1")
    assert not ok("x", "10.0.0.6") and not ok("evil.nexus.lan", "172.16.0.1") and not ok("x", "127.0.0.1")
    for bad in ("http://nexus.lan", "10.0.0.0/33", "10.0.0", "nexus.lan:8081", ""):
        with pytest.raises(ValueError):
            AllowList([bad])


def test_config():
    assert config.from_dict({}).proxy_allow_private == []
    assert config.from_dict({"proxy": {"allow_private": ["10.0.0.0/8"]}}).proxy_allow_private == ["10.0.0.0/8"]
    for bad in (True, "10.0.0.0/8", ["10.0.0.0/99"]):
        with pytest.raises(ValueError):
            config.from_dict({"proxy": {"allow_private": bad}})


class Recorder:
    """Stands in for httpcore's own backend: notes the addresses, fails for the ones in `down`."""

    def __init__(self, down=()):
        self.calls, self.down = [], down

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        self.calls.append((host, timeout))
        if host in self.down:
            raise httpcore.ConnectTimeout("no answer")
        return "stream"


def connect(inner, host, allow=(), timeout=30.0):
    return asyncio.run(GuardedBackend(inner, AllowList(list(allow))).connect_tcp(host, 443, timeout=timeout))


def test_connects_to_the_checked_address(dns):
    dns["rebind.test"] = [[PUBLIC], ["127.0.0.1"]]  # a second lookup would get the internal answer
    inner = Recorder()
    assert connect(inner, "rebind.test") == "stream"
    assert inner.calls == [(PUBLIC, 30.0)]
    with pytest.raises(httpcore.ConnectError, match="internal"):
        connect(inner, "rebind.test")
    assert len(inner.calls) == 1


def test_one_internal_answer_refuses_the_host(dns):
    dns["mixed.test"] = [[PUBLIC, "10.0.0.1"]]
    inner = Recorder()
    with pytest.raises(httpcore.ConnectError, match="internal"):
        connect(inner, "mixed.test")
    assert inner.calls == []


def test_tries_the_next_address(dns):
    dns["dual.test"] = [["2606:4700:4700::1111", PUBLIC]]
    inner = Recorder(down=("2606:4700:4700::1111",))
    assert connect(inner, "dual.test") == "stream"
    assert inner.calls == [("2606:4700:4700::1111", netguard.TRY_SECONDS), (PUBLIC, 30.0)]
    with pytest.raises(httpcore.ConnectTimeout):
        connect(Recorder(down=("2606:4700:4700::1111", PUBLIC)), "dual.test")


@pytest.mark.parametrize("host", ["127.0.0.1", "2130706433", "0x7f.1", "127.1", "localhost", "::1"])
def test_ways_to_write_loopback(host):
    inner = Recorder()
    with pytest.raises(httpcore.ConnectError):
        connect(inner, host)
    assert inner.calls == []


PROXIES = {"apt": AptProxy, "hf": HfProxy, "pypi": PypiProxy, "github": GithubProxy, "npm": NpmProxy, "cargo": CargoProxy, "docker": DockerProxy, "go": GoProxy, "maven": MavenProxy, "conda": CondaProxy,
           "iso": IsoProxy,
           "snap": lambda repo: SnapProxy(repo, None)}


@pytest.mark.parametrize("fmt", PROXIES)
def test_every_proxy_refuses_internal_redirects(env, dns, web, fmt):
    dns["up.test"] = [["127.0.0.1"]]
    env.cfg.proxy_allow_private = ["up.test"]  # stands in for a public upstream
    web.routes["/ok"] = (200, {}, b"fine")
    web.routes["/away"] = (302, {"Location": f"http://127.0.0.1:{web.port}/secret"}, b"")
    web.routes["/secret"] = (200, {}, b"internal")

    async def go():
        proxy = PROXIES[fmt](env.repo)
        c = proxy.client()
        try:
            assert (await c.get(f"http://up.test:{web.port}/ok")).text == "fine"
            with pytest.raises(httpx.ConnectError, match="internal"):
                await c.get(f"http://up.test:{web.port}/away", follow_redirects=True)
        finally:
            await proxy.close()

    asyncio.run(go())
    assert web.hits == [("up.test", "/ok"), ("up.test", "/away")]


def test_cargo_dl_url_to_an_internal_address(env, dns, web):
    dns["up.test"] = [["127.0.0.1"]]
    env.cfg.proxy_allow_private = ["up.test"]
    crate = b"not really a crate"
    entry = {"name": "demo", "vers": "1.0.0", "deps": [], "features": {}, "yanked": False,
             "cksum": hashlib.sha256(crate).hexdigest()}
    dl = f"http://127.0.0.1:{web.port}/internal"
    web.routes["/config.json"] = (200, {}, json.dumps({"dl": dl}).encode())
    web.routes["/de/mo/demo"] = (200, {}, json.dumps(entry).encode())
    web.routes["/internal/demo/1.0.0/download"] = (200, {}, crate)
    env.repo.create_repository("evil", "proxy", "cargo", config={"upstream": f"http://up.test:{web.port}"})
    url = "/cargo/evil/crates/demo/1.0.0/download"
    with TestClient(create_app(env.cfg, env.repo, resign_interval=0)) as tc:
        r = tc.get(url)
        assert r.status_code == 502 and "127.0.0.1" not in r.text
    assert web.hits and all(h == "up.test" for h, _ in web.hits)
    env.cfg.proxy_allow_private = ["up.test", "127.0.0.1"]
    with TestClient(create_app(env.cfg, env.repo, resign_interval=0)) as tc:
        assert tc.get(url).content == crate


def test_creating_a_proxy_for_an_internal_address(env):
    make = lambda name, **c: env.repo.create_repository(name, "proxy", "pypi", config=c)
    for i, up in enumerate(("http://10.0.0.5:8081/simple", "http://localhost:3141/simple")):
        with pytest.raises(AlloyError, match="allow_private"):
            make(f"lan{i}", upstream=up)
    with pytest.raises(AlloyError, match="allow_private"):
        make("elsewhere", upstream="https://pypi.org/simple", files_upstream="http://169.254.169.254")
    env.cfg.proxy_allow_private = ["10.0.0.0/8"]
    make("lan", upstream="http://10.0.0.5:8081/simple")


def test_env_proxy_still_used(env, monkeypatch, web):
    """HTTP_PROXY is usually an internal address itself; it makes the connections, so it isn't checked."""
    monkeypatch.setenv("HTTP_PROXY", f"http://127.0.0.1:{web.port}")
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setenv("no_proxy", "")
    web.routes["http://up.test/x"] = (200, {}, b"via proxy")

    async def go():
        async with netguard.upstream_client(env.cfg) as c:
            return (await c.get("http://up.test/x")).text

    assert asyncio.run(go()) == "via proxy"
