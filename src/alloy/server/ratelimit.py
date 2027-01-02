"""Rate limits: token buckets per client IP and per API token, kept in memory.

Off until `[ratelimit] enabled = true`. Three kinds of request, each with its own bucket:

* reads (GET, HEAD): `requests_per_minute` per client IP, or `token_requests_per_minute` per valid token;
* writes (POST, PUT, PATCH, DELETE): `writes_per_minute` per IP or token; `docker push` with a valid token gets the
  token's read limit instead, in a bucket of its own;
* sign-in and support (`/auth/login`, `/auth/callback`, `POST /support`, `POST /v1/cli/login`):
  `signin_per_minute` per IP, so nobody can flood the identity provider or the support inbox.

Each bucket holds `burst` requests (writes and sign-in: their per-minute figure) and refills at its rate. A full
bucket answers 429 with Retry-After. Tokens with the `admin` scope, `exempt_ips`, `/static/` and `/healthz` are
never limited. A request whose client IP is one of the trusted proxies themselves (the forwarded header was
missing, so every visitor would share one IP) is not limited either; Alloy logs it once.

An IPv6 visitor's IP is their /64 network, see visitor().

One process keeps its own buckets, which suits Alloy's single uvicorn worker. Behind Cloudflare the client IP
comes from CF-Connecting-IP, which only trusted proxies may set (`[server] trusted_proxies`).
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import logging
import math
import threading
import time

from ..config import RateLimitConfig

log = logging.getLogger("alloy.ratelimit")

SIGNIN_PATHS = {("GET", "/auth/login"), ("GET", "/auth/callback"), ("POST", "/support"), ("POST", "/v1/cli/login")}
BUILD_FACTOR = 4  # reads under these prefixes get this many times the read limit and burst
BUILD_PREFIXES = ("/cargo/", "/nuget/", "/go/", "/maven/", "/conda/")
EXEMPT_PREFIXES = ("/static/", "/healthz")
WRITE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}


def visitor(ip: str | None) -> str | None:
    """What counts as one visitor: an IPv4 address, or the /64 network of an IPv6 address. An IPv6 connection comes with
    a network of its own, and devices keep changing their address in it."""
    try:
        a = ipaddress.ip_address(ip or "")
    except ValueError:
        return ip
    if a.version == 4:
        return str(a)
    return str(a.ipv4_mapped or ipaddress.ip_network((int(a) >> 64 << 64, 64)))


class Buckets:
    """Token buckets by key. take() returns 0 if allowed, else seconds until one request is available."""

    def __init__(self, clock=time.monotonic, max_keys: int = 50_000):
        self.clock = clock
        self.max_keys = max_keys
        self._b: dict[str, tuple[float, float]] = {}
        self._lock = threading.Lock()

    def take(self, key: str, per_minute: float, burst: float) -> float:
        rate = per_minute / 60.0
        now = self.clock()
        with self._lock:
            tokens, last = self._b.get(key, (burst, now))
            tokens = min(burst, tokens + (now - last) * rate)
            if tokens >= 1:
                self._b[key] = (tokens - 1, now)
                if len(self._b) > self.max_keys:
                    self._sweep(now, rate, burst)
                return 0.0
            self._b[key] = (tokens, now)
            return (1 - tokens) / rate if rate > 0 else 3600.0

    def _sweep(self, now: float, rate: float, burst: float) -> None:
        """Forget buckets that have refilled (they'd start full anyway)."""
        for k, (t, last) in list(self._b.items()):
            if t + (now - last) * rate >= burst:
                del self._b[k]


def token_in(headers: dict[str, str]) -> str | None:
    """An Alloy token from `Authorization: Bearer alloy_...` or Basic `__token__:alloy_...` (pip, npm),
    the bare token (cargo), or `X-NuGet-ApiKey` (nuget push, choco push)."""
    key = headers.get("x-nuget-apikey", "").strip()
    if key.startswith("alloy_"):
        return key
    value = headers.get("authorization", "")
    kind, _, rest = value.partition(" ")
    rest = rest.strip()
    if not rest and kind.startswith("alloy_"):
        return kind
    if kind.lower() == "bearer" and rest.startswith("alloy_"):
        return rest
    if kind.lower() == "basic":
        try:
            user, _, pw = base64.b64decode(rest, validate=True).decode().partition(":")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            return None
        return pw if pw.startswith("alloy_") else None
    return None


class RateLimiter:
    def __init__(self, cfg: RateLimitConfig, lookup, trusted: list, clock=time.monotonic):
        """lookup(token) -> Principal | None. trusted: ip_network list of proxies that set the client IP."""
        self.cfg = cfg
        self.lookup = lookup
        self.trusted = trusted
        self.exempt = [ipaddress.ip_network(x, strict=False) for x in cfg.exempt_ips]
        self.buckets = Buckets(clock)
        self.clock = clock
        self._tokens: dict[str, tuple[float, int | None, bool]] = {}  # token -> (checked at, id, admin)
        self._warned = False

    def _in(self, ip: str | None, nets: list) -> bool:
        try:
            return ip is not None and any(ipaddress.ip_address(ip) in n for n in nets)
        except ValueError:
            return False

    def _token(self, token: str) -> tuple[int | None, bool]:
        """(token id or None if invalid, is admin), cached for a minute so a flood costs no database reads."""
        now = self.clock()
        hit = self._tokens.get(token)
        if hit is None or now - hit[0] > 60:
            p = self.lookup(token)
            hit = (now, p.token_id if p else None, bool(p and "admin" in p.scopes))
            if len(self._tokens) > 10_000:
                self._tokens.clear()
            self._tokens[token] = hit
        return hit[1], hit[2]

    def check(self, method: str, path: str, ip: str | None, headers: dict[str, str]) -> float:
        """0 to let the request through, else the Retry-After in seconds."""
        c = self.cfg
        if not c.enabled or path.startswith(EXEMPT_PREFIXES) or self._in(ip, self.exempt):
            return 0.0
        if ip is None or self._in(ip, self.trusted):
            if not self._warned:
                self._warned = True
                log.warning("rate limits skipped for requests that arrive from a trusted proxy without a client IP "
                            "header (CF-Connecting-IP / X-Forwarded-For); check [server] trusted_proxies")
            return 0.0
        ip = visitor(ip)
        if (method, path) in SIGNIN_PATHS:
            return self.buckets.take(f"signin:{ip}", c.signin_per_minute, max(1, c.signin_per_minute))
        tok = token_in(headers)
        who, rate, burst = f"ip:{ip}", c.requests_per_minute, c.burst
        if tok:
            tid, admin = self._token(tok)
            if admin:
                return 0.0
            if tid is not None:
                who, rate, burst = f"token:{tid}", c.token_requests_per_minute, max(c.burst, c.token_requests_per_minute / 2)
        if method in WRITE_METHODS and tok and tid is not None and path.startswith("/v2/"):
            # docker push needs three or more requests per layer, and gives up on a 429.
            return self.buckets.take("d" + who, rate, burst)
        if method in WRITE_METHODS:
            return self.buckets.take("w" + who, c.writes_per_minute, max(1, c.writes_per_minute))
        if path.startswith(BUILD_PREFIXES):
            # A cargo build fetches one small index file and one small .crate per dependency, all at once, and gives
            # up after three 429s; a big project has over a thousand. `dotnet restore`, go,
            # Maven, Gradle and conda (a file per package name) do much the same. So these reads have their own,
            # larger bucket.
            return self.buckets.take("c" + who, rate * BUILD_FACTOR, burst * BUILD_FACTOR)
        return self.buckets.take("r" + who, rate, burst)


class RateLimitMiddleware:
    """Pure ASGI, so streamed responses pass through untouched."""

    def __init__(self, app, limiter: RateLimiter, client_ip):
        self.app = app
        self.limiter = limiter
        self.client_ip = client_ip  # (peer ip, headers) -> client ip

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or not self.limiter.cfg.enabled:
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        peer = scope.get("client")[0] if scope.get("client") else None
        ip = self.client_ip(peer, headers)
        wait = self.limiter.check(scope["method"], scope["path"], ip, headers)
        if wait <= 0:
            return await self.app(scope, receive, send)
        retry = max(1, math.ceil(wait))
        body = json.dumps({"error": f"too many requests; try again in {retry} s"}).encode()
        await send({"type": "http.response.start", "status": 429, "headers": [
            (b"content-type", b"application/json"), (b"retry-after", str(retry).encode()),
            (b"content-length", str(len(body)).encode())]})
        await send({"type": "http.response.body", "body": body})
