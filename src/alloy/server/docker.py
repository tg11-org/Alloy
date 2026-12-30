"""Docker (OCI) image proxy: a pull-through cache in front of Docker Hub, ghcr.io or another registry.

    docker pull alloy.tg11.org/<repo>/<image>[:tag]

The routes are in docker_web. What is cached, under cache/docker/<repo>/:

* `images/<image>/_tags/<tag>`: which manifest a tag points at, for `metadata_ttl` seconds. After that it is checked
  with a HEAD request, which Docker Hub doesn't count as a pull. Served stale while the upstream can't be reached.
* `images/<image>/_manifests/<alg>-<hex>`: manifests by digest. They never change.
* `blobs/<alg>/<hex>`: layers and image configs, shared between images, up to `max_file_bytes`. For a bigger one the
  client gets the upstream's own download redirect.
* `images/<image>/_layers/<alg>-<hex>`: empty; this image is known to have that blob. Without it, knowing a digest
  would be enough to read a layer of an image that `allow` or a read-only token rules out.

(No part of an image name starts with an underscore, so these can't clash with an image called `x/tags/y`.)

Layers add up quickly, so on top of `[proxy] max_cache_bytes` they have a limit of their own, `[docker] max_cache_bytes`,
which is enforced after every download and not just once an hour.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import fnmatch
import hashlib
import json
import logging
import re
import time
from pathlib import Path
from urllib.parse import parse_qsl, quote, urlencode, urlsplit

from .contentguard import passive_type
from .apt import UpstreamError
from .proxycache import CachedProxy
from .service import NotFound

log = logging.getLogger("alloy.docker")

HUB = "https://registry-1.docker.io"
HUB_ALIASES = {"docker.io", "www.docker.com", "hub.docker.com", "index.docker.io", "registry-1.docker.io"}
MAX_MANIFEST_BYTES = 4 * 1024**2  # what registries accept
MAX_LIST_BYTES = 8 * 1024**2
MANIFEST_TYPES = (
    "application/vnd.oci.image.index.v1+json",
    "application/vnd.docker.distribution.manifest.list.v2+json",
    "application/vnd.oci.image.manifest.v1+json",
    "application/vnd.docker.distribution.manifest.v2+json",
)
FOREVER = "public, max-age=31536000, immutable"

IMAGE_RE = re.compile(r"[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*)*")
TAG_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]{0,127}")
DIGEST_RE = re.compile(r"sha256:[0-9a-f]{64}|sha512:[0-9a-f]{128}")
RANGE_RE = re.compile(r"bytes=(\d+)-(\d*)")



def _site(url: str) -> str:
    """The last two labels of a URL's host (docker.io, ghcr.io, gitlab.com), or the whole host if it is an address."""
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    return host if host.replace(".", "").isdigit() or ":" in host else ".".join(host.split(".")[-2:])


def same_site(a: str, b: str) -> bool:
    return bool(_site(a)) and _site(a) == _site(b)


class ManifestUnknown(NotFound):
    code = "MANIFEST_UNKNOWN"


class BlobUnknown(NotFound):
    code = "BLOB_UNKNOWN"


class RateLimited(UpstreamError):
    status = 429


def parse_challenge(value: str) -> tuple[str, dict[str, str]]:
    """'Bearer realm="...",service="..."' -> ('bearer', {...})"""
    scheme, _, rest = value.strip().partition(" ")
    return scheme.lower(), {k.lower(): v for k, v in re.findall(r'([A-Za-z_]+)="([^"]*)"', rest)}


def next_page(link: str) -> str | None:
    """The query string of a registry's `Link: <...>; rel="next"`, reduced to the two parameters it may have."""
    m = re.match(r'\s*<([^>]*)>\s*;\s*rel="?next"?', link or "")
    if not m:
        return None
    return urlencode([(k, v) for k, v in parse_qsl(urlsplit(m[1]).query) if k in ("n", "last")]) or None


class DockerProxy(CachedProxy):
    fmt = "docker"
    agent = "container image proxy"

    def __init__(self, repo, transport=None):
        super().__init__(repo, transport)
        self._auth: dict[tuple, tuple[float, str]] = {}  # (repository id, upstream, image) -> (expires, header)

    def settings(self, r) -> dict:
        rc = self.rc(r)
        upstream = rc.get("upstream", HUB).rstrip("/")
        if (urlsplit(upstream).hostname or "").lower() in HUB_ALIASES:
            upstream = HUB
        return {
            "upstream": upstream,
            "host": "docker.io" if upstream == HUB else urlsplit(upstream).netloc,  # as image names spell it
            "ttl": int(rc.get("metadata_ttl", 0)) or self.cfg.proxy_metadata_ttl,
            "max_file": int(rc.get("max_file_bytes", 0)) or self.cfg.docker_max_file_bytes,
            "allow": [str(a).lower() for a in rc.get("allow", [])],
            "username": rc.get("username") or "",
            "token_file": rc.get("token_file") or "",
            "token_service": str(rc.get("token_service") or "").lower(),  # host of a token service on another site
        }

    def image(self, r, name: str) -> str:
        """The image's full name upstream, checked: Docker Hub's official images live under library/."""
        if len(name) > 255 or not IMAGE_RE.fullmatch(name):
            raise NotFound(f"not a valid image name: {name}")
        return f"library/{name}" if "/" not in name and self.settings(r)["upstream"] == HUB else name

    def allowed(self, r, image: str) -> None:
        allow = self.settings(r)["allow"]
        names = [image, image.removeprefix("library/")]
        if allow and not any(fnmatch.fnmatchcase(n, a) for a in allow for n in names):
            raise NotFound(f"{image} is not mirrored by this repository")

    # --- asking the upstream -------------------------------------------------------------------

    def _login(self, s: dict) -> tuple[str, str] | None:
        if not s["username"] or not s["token_file"]:
            return None
        try:
            return s["username"], Path(s["token_file"]).read_text().strip()
        except OSError as e:
            log.warning("cannot read registry token_file %s: %s", s["token_file"], e)
            return None

    async def _authorize(self, r, s: dict, image: str, challenge: str) -> str:
        """The Authorization header that answers a registry's 401. Public images need a token too, an anonymous one."""
        import httpx

        login = self._login(s)
        scheme, params = parse_challenge(challenge)
        expires = 60.0
        if scheme == "basic" and login:
            value = "Basic " + base64.b64encode(":".join(login).encode()).decode()
        elif scheme == "bearer" and params.get("realm"):
            realm = params["realm"]
            if not realm.startswith("https://") and s["upstream"].startswith("https://"):
                raise UpstreamError(f"{s['host']} wants its tokens fetched without TLS")
            query = {"scope": f"repository:{image}:pull"}
            if params.get("service"):
                query["service"] = params["service"]
            if login and not same_site(realm, s["upstream"]) \
                    and (urlsplit(realm).hostname or "").lower() != s["token_service"]:
                # The registry names its token service itself. The login is for the registry, so it only goes to a
                # token service of the same site (auth.docker.io for registry-1.docker.io) or to the host named in the
                # repository's `token_service` setting; elsewhere, ask without.
                log.warning("%s names a token service on another site (%s): asking without the login; if that is"
                            " right, set token_service on repository %s", s["host"], realm, r["name"])
                login = None
            try:
                resp = await self.client().get(realm, params=query, auth=login)
            except (httpx.HTTPError, httpx.InvalidURL) as e:
                raise UpstreamError(f"{s['host']} token service unreachable: {e.__class__.__name__}") from None
            if resp.status_code == 429:
                raise RateLimited(f"{s['host']} is limiting this server's requests; try again later")
            if resp.status_code == 401 and login:
                log.error("%s rejected the login configured for repository %s", s["host"], r["name"])
                raise UpstreamError(f"{s['host']} rejected this server's login")
            if resp.status_code in (400, 401, 403, 404):
                raise NotFound(f"{s['host']} has no public image {image}")
            try:
                data = resp.json() if resp.status_code == 200 else {}
                token = data.get("token") or data.get("access_token")
                expires = float(data.get("expires_in") or 60)
            except (ValueError, TypeError, AttributeError):
                token = None
            if not token or not isinstance(token, str):
                raise UpstreamError(f"{s['host']} token service answered HTTP {resp.status_code} without a token")
            value = f"Bearer {token}"
        else:
            raise NotFound(f"{s['host']} has no public image {image}")
        now = time.monotonic()
        if len(self._auth) > 2000:
            self._auth = {k: v for k, v in self._auth.items() if v[0] > now}
            if len(self._auth) > 2000:
                self._auth.clear()
        self._auth[r["id"], s["upstream"], image] = (now + max(expires - 15, 5), value)
        return value

    async def _ask(self, r, image: str, method: str, path: str, headers: dict | None = None, ok=(200,),
                   missing=NotFound, params=None):
        """A streamed response from the upstream with one of the `ok` codes: the caller closes it."""
        import httpx

        s = self.settings(r)
        client = self.client()
        expires, auth = self._auth.get((r["id"], s["upstream"], image), (0.0, None))
        if expires < time.monotonic():
            auth = None
        for attempt in (1, 2):
            h = {**(headers or {}), **({"Authorization": auth} if auth else {})}
            try:
                req = client.build_request(method, f"{s['upstream']}/v2/{image}/{path}", headers=h, params=params)
                resp = await client.send(req, stream=True)
            except (httpx.HTTPError, httpx.InvalidURL) as e:
                raise UpstreamError(f"{s['host']} unreachable: {e.__class__.__name__}") from None
            if resp.status_code in ok:
                return resp
            await resp.aclose()
            if resp.status_code == 401 and attempt == 1:
                auth = await self._authorize(r, s, image, resp.headers.get("www-authenticate", ""))
                continue
            break
        if resp.status_code in (401, 403, 404, 410):
            raise missing(f"{s['host']} has no public {image} {path}")
        if resp.status_code == 429:
            raise RateLimited(f"{s['host']} is limiting this server's pulls; try again later")
        raise UpstreamError(f"{s['host']} answered HTTP {resp.status_code}")

    async def _body(self, resp, limit: int) -> bytes:
        import httpx

        body = bytearray()
        try:
            async for chunk in resp.aiter_raw():
                body += chunk
                if len(body) > limit:
                    raise UpstreamError("the upstream registry's answer is too big")
        except httpx.HTTPError as e:
            raise UpstreamError(f"the upstream registry broke off: {e.__class__.__name__}") from None
        finally:
            await resp.aclose()
        return bytes(body)

    # --- manifests -----------------------------------------------------------------------------

    async def _fetch_manifest(self, r, image: str, ref: str) -> tuple[bytes, str, str]:
        """(body, digest, media type) from the upstream, cached. ref: a tag or a digest."""
        resp = await self._ask(r, image, "GET", f"manifests/{ref}", {"Accept": ", ".join(MANIFEST_TYPES)},
                               missing=ManifestUnknown)
        ctype = resp.headers.get("content-type", "").partition(";")[0].strip() or MANIFEST_TYPES[-1]
        body = await self._body(resp, MAX_MANIFEST_BYTES)
        alg = ref.partition(":")[0] if ":" in ref else "sha256"
        digest = f"{alg}:{hashlib.new(alg, body).hexdigest()}"
        if ":" in ref and digest != ref:
            raise UpstreamError(f"{image}: the upstream's manifest does not match its digest")
        self.store_bytes(r, f"images/{image}/_manifests/{digest.replace(':', '-')}", body, ctype=ctype)
        return body, digest, ctype

    async def resolve(self, r, image: str, tag: str) -> tuple[dict, str]:
        """({digest, type, size} of the manifest a tag points at, cache note)."""
        key = f"images/{image}/_tags/{tag}"
        row = self.cached(r, key)
        known = json.loads(self.local(r, key).read_bytes()) if row is not None else None
        if row is not None and self.age(row) < self.settings(r)["ttl"]:
            self.touch(r, key, row)
            return known, "hit"
        try:
            resp = await self._ask(r, image, "HEAD", f"manifests/{tag}", {"Accept": ", ".join(MANIFEST_TYPES)},
                                   missing=ManifestUnknown)
            await resp.aclose()
            digest, size = resp.headers.get("docker-content-digest", ""), resp.headers.get("content-length", "")
            ctype = resp.headers.get("content-type", "").partition(";")[0].strip()
            if DIGEST_RE.fullmatch(digest) and size.isdigit() and ctype:
                new = {"digest": digest, "type": ctype, "size": int(size)}
            else:  # a registry that doesn't say
                body, digest, ctype = await self._fetch_manifest(r, image, tag)
                new = {"digest": digest, "type": ctype, "size": len(body)}
        except NotFound:
            if row is not None:
                self.drop(r, key)
            raise
        except UpstreamError as e:
            if row is None:
                raise
            log.warning("%s:%s not checked (%s); serving the copy from %s", image, tag, e, row["fetched"])
            self.touch(r, key, row)
            return known, "stale"
        if new == known:
            self.touch(r, key, row, fetched=True)
            return new, "revalidated"
        self.store_bytes(r, key, json.dumps(new).encode())
        return new, "miss"

    async def manifest(self, r, image: str, ref: str, head: bool = False):
        from fastapi.responses import Response

        self.allowed(r, image)
        by_digest = ":" in ref
        if not (DIGEST_RE if by_digest else TAG_RE).fullmatch(ref):
            raise ManifestUnknown(f"not a valid tag or digest: {ref}")
        h = {"Cache-Control": FOREVER if by_digest else "public, no-cache"}
        digest, note = ref, "hit"
        if not by_digest:
            found, note = await self.resolve(r, image, ref)
            digest = found["digest"]
            if head:  # "is there a new version?" costs no pull
                h.update({"Docker-Content-Digest": digest, "ETag": f'"{digest}"', "X-Alloy-Cache": note,
                          "Content-Length": str(found["size"])})
                return Response(headers=h, media_type=passive_type(found["type"], MANIFEST_TYPES[-1]))
        key = f"images/{image}/_manifests/{digest.replace(':', '-')}"
        row = self.cached(r, key)
        if row is not None:
            self.touch(r, key, row)
            body, ctype = self.local(r, key).read_bytes(), row["content_type"]
        else:
            body, _, ctype = await self._fetch_manifest(r, image, digest)
            note = "miss"
        h.update({"Docker-Content-Digest": digest, "ETag": f'"{digest}"', "X-Alloy-Cache": note,
                  "Content-Length": str(len(body))})
        return Response(b"" if head else body, headers=h, media_type=passive_type(ctype, MANIFEST_TYPES[-1]))

    # --- layers and configs --------------------------------------------------------------------

    async def blob(self, r, image: str, digest: str, head: bool = False, range_: str | None = None):
        from fastapi.responses import FileResponse, Response, StreamingResponse

        self.allowed(r, image)
        if not DIGEST_RE.fullmatch(digest):
            raise BlobUnknown(f"not a valid digest: {digest}")
        alg, _, hexd = digest.partition(":")
        key, link = f"blobs/{alg}/{hexd}", f"images/{image}/_layers/{alg}-{hexd}"
        h = {"Docker-Content-Digest": digest, "ETag": f'"{digest}"'}
        ctype = "application/octet-stream"
        row, linked = self.cached(r, key), self.cached(r, link)
        if row is not None:
            if linked is None:
                # Not followed: the redirect is to a URL signed for GET, and that there is one says enough.
                resp = await self._ask(r, image, "HEAD", f"blobs/{digest}", ok=(200, 301, 302, 303, 307, 308),
                                       missing=BlobUnknown)
                await resp.aclose()
                self.store_bytes(r, link, b"")
            else:
                self.touch(r, link, linked)
            self.touch(r, key, row)
            h.update({"X-Alloy-Cache": "hit", "Cache-Control": FOREVER})
            return FileResponse(self.local(r, key), media_type=ctype, headers=h)

        # A client that resumes a download gets the rest straight from the upstream; only whole files are cached.
        m = RANGE_RE.fullmatch((range_ or "").strip())
        part = m is not None and not head and (int(m[1]) > 0 or m[2] != "")
        resp = await self._ask(r, image, "GET", f"blobs/{digest}", {"Range": range_.strip()} if part else None,
                               ok=(200, 206) if part else (200,), missing=BlobUnknown)
        try:
            if linked is None:
                self.store_bytes(r, link, b"")
            length = resp.headers.get("content-length", "")
            crange = resp.headers.get("content-range", "") if resp.status_code == 206 else ""
            total = crange.rpartition("/")[2] if crange else length
            limit = self.settings(r)["max_file"]
            big = total.isdigit() and int(total) > limit
            if length.isdigit():
                h["Content-Length"] = length
            if head:
                await resp.aclose()
                return Response(headers={**h, "X-Alloy-Cache": "miss"}, media_type=ctype)
            if big and resp.history:  # already redirected to the registry's download host: send the client there
                url = str(resp.url)
                await resp.aclose()
                return Response(status_code=307, headers={"Location": url, "X-Alloy-Cache": "redirect",
                                                          "Cache-Control": "private, no-store"})
        except BaseException:
            await resp.aclose()
            raise
        h["X-Alloy-Cache"] = "miss"
        if crange:
            h["Content-Range"] = crange
            return StreamingResponse(self._pass(resp), status_code=206, media_type=ctype, headers=h)
        if big:
            return StreamingResponse(self._pass(resp), media_type=ctype, headers=h)
        return StreamingResponse(self._fill(r, key, resp, ctype, limit, alg, hexd), media_type=ctype, headers=h)

    @staticmethod
    async def _pass(resp):
        try:
            async for chunk in resp.aiter_raw():
                yield chunk
        finally:
            await resp.aclose()

    async def _fill(self, r, key: str, resp, ctype: str, limit: int, alg: str, hexd: str):
        want = {"want_sha256": hexd} if alg == "sha256" else {"want_digest": (alg, hexd)}
        async with contextlib.aclosing(self.tee(r, key, resp, ctype, limit, **want)) as chunks:
            async for chunk in chunks:
                yield chunk
        await asyncio.to_thread(self.trim)

    def trim(self) -> tuple[int, int]:
        """Drop the least recently used layers until all Docker repositories fit in `[docker] max_cache_bytes`."""
        conn = self.repo.db.connect()
        sql = "FROM proxy_cache c JOIN repositories r ON r.id=c.repository_id WHERE r.format='docker'"
        total = conn.execute(f"SELECT coalesce(sum(c.size),0) {sql}").fetchone()[0]
        if total <= self.cfg.docker_max_cache_bytes:
            return 0, 0
        n = freed = 0
        for x in conn.execute(f"SELECT c.path, c.size, r.id, r.name {sql} AND c.path LIKE 'blobs/%'"
                              " ORDER BY c.last_access, c.fetched").fetchall():
            if total - freed <= self.cfg.docker_max_cache_bytes:
                break
            self.drop(x, x["path"])
            n += 1
            freed += x["size"]
        log.info("docker cache: dropped %d layers (%d bytes)", n, freed)
        return n, freed

    # --- lists ---------------------------------------------------------------------------------

    async def tags(self, r, image: str, n: str | None, last: str | None) -> tuple[list[str], str | None]:
        """One page of the upstream's tags, not cached, and the query string of the next page."""
        self.allowed(r, image)
        params = {}
        if n and n.isdigit():
            params["n"] = str(min(int(n), 10_000))
        if last and TAG_RE.fullmatch(last):
            params["last"] = last
        resp = await self._ask(r, image, "GET", "tags/list", params=params)
        try:
            tags = json.loads(await self._body(resp, MAX_LIST_BYTES)).get("tags") or []
            tags = [t for t in tags if isinstance(t, str)]
        except (ValueError, AttributeError, TypeError):
            raise UpstreamError("the upstream registry sent an unexpected answer") from None
        return tags, next_page(resp.headers.get("link", ""))

    def cached_images(self, r) -> list[dict]:
        """Images whose tags were asked for through this repository, for its page."""
        images: dict[str, dict] = {}
        for c in self.repo.db.connect().execute(
                "SELECT path, fetched FROM proxy_cache WHERE repository_id=? AND path LIKE 'images/%/\\_tags/%' ESCAPE '\\'"
                " ORDER BY fetched DESC", (r["id"],)):
            image, _, tag = c["path"][len("images/"):].partition("/_tags/")
            images.setdefault(image, {"name": image, "tags": [], "fetched": c["fetched"]})["tags"].append(tag)
        return list(images.values())


def browse_href(r, path: str) -> str:
    """Where a cached path is downloaded from (for /browse/)."""
    m = re.fullmatch(r"images/(.+)/_(tags|manifests|layers)/(.+)", path)
    if not m:  # a layer by itself: only an image's address leads to it
        return f"/docker/{quote(r['name'])}/"
    ref = m[3] if m[2] == "tags" else m[3].replace("-", ":", 1)
    return f"/v2/{quote(r['name'])}/{m[1]}/{'blobs' if m[2] == 'layers' else 'manifests'}/{quote(ref, safe=':')}"
