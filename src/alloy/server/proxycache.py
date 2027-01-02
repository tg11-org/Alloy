"""Shared plumbing for pull-through caches: the proxy_cache table, files under cache/<format>/<repo>/,
an httpx client, and a streamed download that fills the cache as it goes.

Used by the GitHub Releases, npm, Cargo, NuGet, Docker, Go, Maven, Conda and ISO proxies. Cached files are pruned with the apt/hf/pypi ones
(`[proxy] max_cache_bytes`, `unused_days`, `alloy cache prune`), since apt.cached_path() finds them at
cache/<format>/<repo>/<key>.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import os
import re
import tempfile
from pathlib import Path

from .. import metadata as md
from .apt import UpstreamError, keep_within_limit
from .service import NotFound

log = logging.getLogger("alloy.proxycache")

SAFE_SEG = re.compile(r"^[A-Za-z0-9._+!~=@%-]+$")


class UpstreamBusy(UpstreamError):
    """The upstream limits our requests. 503, because build tools try that again and a 502 not."""
    status = 503


def refused(status: int) -> UpstreamError:
    if status == 429:
        return UpstreamBusy("the upstream is limiting Alloy's requests (HTTP 429); try again shortly")
    return UpstreamError(f"upstream answered HTTP {status}")


def safe_key(key: str) -> bool:
    return bool(key) and all(SAFE_SEG.match(s) and s not in (".", "..") for s in key.split("/"))


class CachedProxy:
    fmt = ""          # cache/<fmt>/
    agent = "proxy"   # User-Agent note

    def __init__(self, repo, transport=None):
        self.repo = repo
        self.cfg = repo.cfg
        self.root = self.cfg.cache_dir / self.fmt
        self._transport = transport
        self._client = None

    def client(self):
        if self._client is None:
            import httpx

            from .. import __version__
            from .netguard import upstream_client

            self._client = upstream_client(
                self.cfg, self._transport, follow_redirects=True,
                timeout=httpx.Timeout(30.0, read=120.0),
                headers={"User-Agent": f"Alloy/{__version__} ({self.agent})", "Accept-Encoding": "identity"},
            )
        return self._client

    async def close(self):
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    @staticmethod
    def rc(r) -> dict:
        return json.loads(r["config"] or "{}")

    def local(self, r, key: str) -> Path:
        return self.root / r["name"] / key

    def row(self, r, key: str):
        return self.repo.db.connect().execute(
            "SELECT * FROM proxy_cache WHERE repository_id=? AND path=?", (r["id"], key)).fetchone()

    def cached(self, r, key: str):
        """The cache row for key if its file is on disk, else None."""
        row = self.row(r, key)
        return row if row is not None and self.local(r, key).is_file() else None

    def age(self, row) -> float:
        return (md.utcnow() - md.parse_iso(row["fetched"])).total_seconds()

    def touch(self, r, key: str, row, fetched: bool = False) -> None:
        now = md.utcnow()
        if not fetched and row is not None and now - md.parse_iso(row["last_access"]) < dt.timedelta(hours=1):
            return
        cols = "last_access=?, fetched=?" if fetched else "last_access=?"
        args = (md.iso(now), md.iso(now)) if fetched else (md.iso(now),)
        with self.repo.db.connect() as conn:
            conn.execute(f"UPDATE proxy_cache SET {cols} WHERE repository_id=? AND path=?", (*args, r["id"], key))

    def tmpdir(self) -> Path:
        d = self.root / ".tmp"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def store_file(self, r, key: str, tmp: str, size: int, etag: str | None, ctype: str,
                   last_modified: str | None = None) -> None:
        local = self.local(r, key)
        local.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(tmp, 0o640)
        os.replace(tmp, local)
        now = md.iso(md.utcnow())
        with self.repo.db.connect() as conn:
            conn.execute(
                "INSERT INTO proxy_cache (repository_id, path, size, fetched, last_access, etag, last_modified,"
                " content_type) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(repository_id, path) DO UPDATE SET"
                " size=excluded.size, fetched=excluded.fetched, last_access=excluded.last_access,"
                " etag=excluded.etag, last_modified=excluded.last_modified, content_type=excluded.content_type",
                (r["id"], key, size, now, now, etag, last_modified, ctype))
        keep_within_limit(self.repo)

    def store_bytes(self, r, key: str, body: bytes, etag: str | None = None,
                    ctype: str = "application/json", last_modified: str | None = None) -> None:
        fd, tmp = tempfile.mkstemp(dir=self.tmpdir())
        with os.fdopen(fd, "wb") as f:
            f.write(body)
        self.store_file(r, key, tmp, len(body), etag, ctype, last_modified)

    def drop(self, r, key: str) -> None:
        p = self.local(r, key)
        if p.exists():
            p.unlink()
        with self.repo.db.connect() as conn:
            conn.execute("DELETE FROM proxy_cache WHERE repository_id=? AND path=?", (r["id"], key))

    async def tee(self, r, key: str, resp, ctype: str, max_bytes: int, want_sha256: str | None = None,
                  want_digest: tuple[str, str] | None = None, keep_if: tuple[str, str] | None = None,
                  etag: str | None = None, last_modified: str | None = None):
        """Stream resp to the client and into the cache. The file is kept only if the download finished,
        matched Content-Length (when sent), stayed under max_bytes and matched want_sha256 (when known).
        Its SHA-256 is kept in the cache row's etag column as "sha256:<hex>", or `etag` if that is given.

        want_digest, (algorithm, hex digest), is for clients that don't check the file themselves: the last piece is
        held back until the digest matches, so a wrong file ends in a broken download instead of being used.
        keep_if, the same pair, only decides whether the file is kept: the client still gets it."""
        fd, tmp = tempfile.mkstemp(dir=self.tmpdir())
        size = 0
        h = hashlib.sha256()
        strict = hashlib.new(want_digest[0]) if want_digest else None
        weak = hashlib.new(keep_if[0]) if keep_if else None
        held = b""
        ok = False
        out = os.fdopen(fd, "wb")
        try:
            async for chunk in resp.aiter_raw():
                size += len(chunk)
                if out is not None:
                    if size > max_bytes:
                        out.close()
                        out = None
                    else:
                        out.write(chunk)
                        h.update(chunk)
                        if weak is not None:
                            weak.update(chunk)
                if strict is not None:
                    strict.update(chunk)
                    chunk, held = held, chunk
                    if not chunk:
                        continue
                yield chunk
            if strict is not None and strict.hexdigest() != want_digest[1]:
                raise ValueError(f"{r['name']}/{key}: the upstream's file does not match its {want_digest[0]} hash")
            if out is not None:
                out.close()
                out = None
                length = resp.headers.get("content-length")
                digest = h.hexdigest()
                ok = (length is None or int(length) == size) and (not want_sha256 or want_sha256 == digest)
                if weak is not None and weak.hexdigest() != keep_if[1]:
                    log.warning("%s/%s does not match the upstream's %s; not kept", r["name"], key, keep_if[0])
                    ok = False
                if ok:
                    self.store_file(r, key, tmp, size, "sha256:" + digest if etag is None else etag, ctype, last_modified)
            if held:
                yield held
        finally:
            if out is not None:
                out.close()
            await resp.aclose()
            if not ok and os.path.exists(tmp):
                os.unlink(tmp)

    # --- whole requests, for formats whose cache key is the path under /<format>/<repo>/ ----------

    async def small(self, r, key: str, url: str, ttl: float | None, ctype: str,
                    max_bytes: int = 32 * 1024**2) -> tuple[bytes, str]:
        """(a small upstream document, cache note). Asked for again after ttl seconds (None: never changes), and
        served stale while the upstream doesn't answer."""
        import httpx

        row = self.cached(r, key)

        def load(note: str):
            self.touch(r, key, row, fetched=(note == "revalidated"))
            return self.local(r, key).read_bytes(), note

        if row is not None and (ttl is None or self.age(row) < ttl):
            return load("hit")
        headers = {"If-None-Match": row["etag"]} if row is not None and row["etag"] else {}
        client, body = self.client(), bytearray()
        try:
            resp = await client.send(client.build_request("GET", url, headers=headers), stream=True)
            try:
                if resp.status_code == 200:
                    async for chunk in resp.aiter_bytes():
                        body += chunk
                        if len(body) > max_bytes:
                            break
                elif resp.status_code in (404, 410) and resp.headers.get("content-type", "").startswith("text/plain"):
                    async for chunk in resp.aiter_bytes():
                        body += chunk
                        if len(body) > 2000:
                            break
            finally:
                await resp.aclose()
        except httpx.HTTPError as e:
            if row is not None:
                return load("stale")
            raise UpstreamError(f"upstream unreachable: {e.__class__.__name__}") from None
        if resp.status_code == 304 and row is not None:
            return load("revalidated")
        if resp.status_code in (404, 410):
            why = bytes(body).decode("utf-8", "replace").strip().partition("\n")[0][:500]
            raise NotFound(why or f"upstream has no {key}")
        problem = refused(resp.status_code) if resp.status_code != 200 else \
            UpstreamError(f"the upstream's {key} is too large") if len(body) > max_bytes else self.not_a_file(resp, key)
        if problem:
            if row is not None:
                log.warning("%s/%s: %s; serving a stale copy", r["name"], key, problem)
                return load("stale")
            raise problem
        self.store_bytes(r, key, bytes(body), resp.headers.get("etag"), ctype)
        return bytes(body), "miss"

    def not_a_file(self, resp, key: str) -> Exception | None:
        """For subclasses: why a 200 answer isn't the file that was asked for."""
        return None

    async def file(self, r, key: str, url: str, ttl: float | None, ctype: str, max_file: int, cache_control: str,
                   check=None):
        """The response for a file that may be big: from the cache, or streamed through it. Files over max_file are
        a redirect to the upstream. `await check(resp)` gives (more arguments for tee(), more response headers)."""
        from fastapi.responses import FileResponse, Response, StreamingResponse
        import httpx

        row = self.cached(r, key)

        def kept(note: str):
            self.touch(r, key, row)
            return FileResponse(self.local(r, key), media_type=ctype,
                                headers={"X-Alloy-Cache": note, "Cache-Control": cache_control})

        if row is not None and (ttl is None or self.age(row) < ttl):
            return kept("hit")
        client = self.client()
        try:
            resp = await client.send(client.build_request("GET", url), stream=True)
        except httpx.HTTPError as e:
            if row is not None:
                return kept("stale")
            raise UpstreamError(f"upstream unreachable: {e.__class__.__name__}") from None
        problem = NotFound(f"upstream has no {key}") if resp.status_code in (404, 410) else \
            refused(resp.status_code) if resp.status_code != 200 else self.not_a_file(resp, key)
        if problem:
            await resp.aclose()
            if row is not None and not isinstance(problem, NotFound):
                return kept("stale")
            raise problem
        length = resp.headers.get("content-length", "")
        if length.isdigit() and int(length) > max_file:
            await resp.aclose()
            return Response(status_code=302, headers={"Location": url, "X-Alloy-Cache": "redirect"})
        h = {"X-Alloy-Cache": "miss", "Cache-Control": cache_control}
        if length.isdigit():
            h["Content-Length"] = length
        more = {}
        if check is not None:
            try:
                more, extra = await check(resp)
            except BaseException:
                await resp.aclose()
                raise
            h |= extra
        return StreamingResponse(self.tee(r, key, resp, ctype, max_file, **more), media_type=ctype, headers=h)
