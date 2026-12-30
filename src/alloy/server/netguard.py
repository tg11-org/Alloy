"""Keeps the proxies' requests off internal addresses.

A proxy follows its upstream's redirects and, for Cargo, the download URL in the upstream's config.json, so a
hostile (or taken over) upstream could point Alloy at 127.0.0.1, the LAN or a cloud metadata service. upstream_client()
builds the httpx client all proxies use. It looks up each host itself, refuses it if any of its addresses is
internal, and connects to the very addresses it checked: a DNS answer that changes in between makes no difference.
That happens on every new connection, so redirects are covered too.

``[proxy] allow_private`` lists the internal upstreams an operator does want, as addresses, CIDR ranges or host names.
"""

from __future__ import annotations

import ipaddress
import logging
import re
import socket
from urllib.parse import urlsplit

log = logging.getLogger("alloy.netguard")

NAT64 = ipaddress.ip_network("64:ff9b::/96")
V4_COMPATIBLE = ipaddress.ip_network("::/96")
HOST_RE = re.compile(r"^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$")
# With several addresses to try, how long one that doesn't answer may hold up the next.
TRY_SECONDS = 5.0


def is_internal(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """True for anything but a public unicast address: loopback, private, link-local, CGNAT, multicast, reserved."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped:
            return is_internal(ip.ipv4_mapped)
        if ip.is_site_local:
            return True
        # IPv6 forms that a gateway or the kernel may turn into the IPv4 address inside them.
        if ip in NAT64 or ip in V4_COMPATIBLE:
            return is_internal(ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF))
        if ip.sixtofour and is_internal(ip.sixtofour):
            return True
    return not ip.is_global or ip.is_multicast


class AllowList:
    """The parsed ``allow_private``. ValueError for an entry that is no address, CIDR range or host name."""

    def __init__(self, entries=()):
        if not isinstance(entries, (list, tuple)):
            raise ValueError('[proxy] allow_private must be a list, e.g. ["10.0.0.5", "192.168.1.0/24", "nexus.lan"]')
        self.networks = []
        self.hosts: set[str] = set()
        for e in entries:
            s = str(e).strip().lower().rstrip(".")
            try:
                self.networks.append(ipaddress.ip_network(s, strict=False))
            except ValueError:
                if not HOST_RE.match(s) or re.match(r"^[0-9.]+$", s):
                    raise ValueError(f"[proxy] allow_private: {e!r} is not an address, CIDR range or host name"
                                     " (no scheme, port or path)") from None
                self.hosts.add(s)

    def permits(self, host: str, ip) -> bool:
        if not is_internal(ip) or host.lower().rstrip(".") in self.hosts:
            return True
        ip = getattr(ip, "ipv4_mapped", None) or ip
        return any(ip.version == n.version and ip in n for n in self.networks)


def refused_url(url: str, allow: AllowList) -> str | None:
    """Why the proxies would refuse this URL, as far as can be told without DNS, else None."""
    host = (urlsplit(url).hostname or "").rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        if host != "localhost" and not host.endswith(".localhost"):
            return None
        ip = ipaddress.ip_address("127.0.0.1")
    if allow.permits(host, ip):
        return None
    return f"{host} is an internal address; add it to allow_private under [proxy] in alloy.toml to proxy it"


class GuardedBackend:
    """An httpcore network backend that resolves, checks, and then connects by address.

    TLS is unaffected: httpcore takes the certificate's expected name from the URL, not from here."""

    def __init__(self, inner, allow: AllowList):
        self.inner = inner
        self.allow = allow

    async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        import anyio
        import httpcore

        try:
            with anyio.fail_after(timeout):
                infos = await anyio.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except TimeoutError:
            raise httpcore.ConnectTimeout(f"looking up {host} timed out") from None
        except (OSError, UnicodeError) as e:
            raise httpcore.ConnectError(f"cannot resolve {host}: {e}") from None
        addrs = list(dict.fromkeys(i[4][0] for i in infos))
        if not addrs:
            raise httpcore.ConnectError(f"{host} has no address")
        for a in addrs:
            if not self.allow.permits(host, ipaddress.ip_address(a.split("%")[0])):
                log.warning("refused to connect to %s: %s is an internal address (see [proxy] allow_private)", host, a)
                raise httpcore.ConnectError(f"{host} points at an internal address")
        for i, a in enumerate(addrs):
            last = i == len(addrs) - 1
            t = timeout if last else TRY_SECONDS if timeout is None else min(timeout, TRY_SECONDS)
            try:
                return await self.inner.connect_tcp(a, port, timeout=t, local_address=local_address,
                                                    socket_options=socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout):
                if last:
                    raise

    async def connect_unix_socket(self, *args, **kwargs):
        raise RuntimeError("proxies don't use unix sockets")

    async def sleep(self, seconds: float) -> None:
        await self.inner.sleep(seconds)


class GuardedSyncBackend:
    """GuardedBackend for httpx.Client (webhooks): resolve, check, then connect by address."""

    def __init__(self, inner, allow: AllowList):
        self.inner = inner
        self.allow = allow

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        import httpcore

        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except (OSError, UnicodeError) as e:
            raise httpcore.ConnectError(f"cannot resolve {host}: {e}") from None
        addrs = list(dict.fromkeys(i[4][0] for i in infos))
        if not addrs:
            raise httpcore.ConnectError(f"{host} has no address")
        for a in addrs:
            if not self.allow.permits(host, ipaddress.ip_address(a.split("%")[0])):
                log.warning("refused to connect to %s: %s is an internal address", host, a)
                raise httpcore.ConnectError(f"{host} points at a private or local address")
        for i, a in enumerate(addrs):
            last = i == len(addrs) - 1
            t = timeout if last else TRY_SECONDS if timeout is None else min(timeout, TRY_SECONDS)
            try:
                return self.inner.connect_tcp(a, port, timeout=t, local_address=local_address,
                                              socket_options=socket_options)
            except (httpcore.ConnectError, httpcore.ConnectTimeout):
                if last:
                    raise

    def connect_unix_socket(self, *args, **kwargs):
        raise RuntimeError("webhooks don't use unix sockets")

    def sleep(self, seconds: float) -> None:
        self.inner.sleep(seconds)


def guard_sync_client(client, allow: AllowList) -> None:
    """Make an httpx.Client (built without a transport of its own) connect only to addresses `allow` permits."""
    # See upstream_client(): if these attributes ever move, this raises instead of going unguarded.
    pool = client._transport._pool
    pool._network_backend = GuardedSyncBackend(pool._network_backend, allow)


def upstream_client(cfg, transport=None, **kwargs):
    """The httpx.AsyncClient for a proxy's upstream requests. A given `transport` (tests) is used as it is.

    With HTTP(S)_PROXY set, that proxy makes the connections and has to do this filtering itself."""
    import httpx

    class Body(httpx.AsyncByteStream):
        """A response body that lets go of its connection once closed.

        httpx's own body and response refer to each other, so after a download is cut short (the client went away, or
        the file is too big to cache) the closed connection stays in memory until Python's full garbage collection,
        which can be hundreds of downloads later. Each one keeps what the socket had already received: megabytes."""

        def __init__(self, stream):
            self.stream = stream

        async def __aiter__(self):
            if self.stream is not None:
                async for chunk in self.stream:
                    yield chunk

        async def aclose(self):
            stream, self.stream = self.stream, None
            if stream is not None:
                await stream.aclose()

    async def release_on_close(resp):
        resp.stream = Body(resp.stream)

    kwargs["event_hooks"] = {"response": [release_on_close]}
    client = httpx.AsyncClient(transport=transport, **kwargs)
    if transport is None:
        # httpx has no option for httpcore's network backend, and passing a transport of our own would turn
        # HTTP(S)_PROXY support off. If these attributes ever move, this raises instead of going unguarded.
        pool = client._transport._pool
        pool._network_backend = GuardedBackend(pool._network_backend, AllowList(cfg.proxy_allow_private))
    return client
