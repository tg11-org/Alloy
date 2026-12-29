"""Shared plumbing for pull-through caches: the proxy_cache table, files under cache/<format>/<repo>/,
an httpx client, and a streamed download that fills the cache as it goes.

Used by the GitHub Releases, npm, Cargo, NuGet and Docker proxies. Cached files are pruned with the apt/hf/pypi ones
(`[proxy] max_cache_bytes`, `unused_days`, `alloy cache prune`), since apt.cached_path() finds them at
cache/<format>/<repo>/<key>.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import tempfile
from pathlib import Path

from .. import metadata as md

SAFE_SEG = re.compile(r"^[A-Za-z0-9._+!~=@%-]+$")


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

    def store_file(self, r, key: str, tmp: str, size: int, etag: str | None, ctype: str) -> None:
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
                (r["id"], key, size, now, now, etag, None, ctype))

    def store_bytes(self, r, key: str, body: bytes, etag: str | None = None,
                    ctype: str = "application/json") -> None:
        fd, tmp = tempfile.mkstemp(dir=self.tmpdir())
        with os.fdopen(fd, "wb") as f:
            f.write(body)
        self.store_file(r, key, tmp, len(body), etag, ctype)

    def drop(self, r, key: str) -> None:
        p = self.local(r, key)
        if p.exists():
            p.unlink()
        with self.repo.db.connect() as conn:
            conn.execute("DELETE FROM proxy_cache WHERE repository_id=? AND path=?", (r["id"], key))

    async def tee(self, r, key: str, resp, ctype: str, max_bytes: int, want_sha256: str | None = None,
                  want_digest: tuple[str, str] | None = None):
        """Stream resp to the client and into the cache. The file is kept only if the download finished,
        matched Content-Length (when sent), stayed under max_bytes and matched want_sha256 (when known).
        Its SHA-256 is kept in the cache row's etag column as "sha256:<hex>".

        want_digest, (algorithm, hex digest), is for clients that don't check the file themselves: the last piece is
        held back until the digest matches, so a wrong file ends in a broken download instead of being used."""
        fd, tmp = tempfile.mkstemp(dir=self.tmpdir())
        size = 0
        h = hashlib.sha256()
        strict = hashlib.new(want_digest[0]) if want_digest else None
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
                if ok:
                    self.store_file(r, key, tmp, size, "sha256:" + digest, ctype)
            if held:
                yield held
        finally:
            if out is not None:
                out.close()
            await resp.aclose()
            if not ok and os.path.exists(tmp):
                os.unlink(tmp)
