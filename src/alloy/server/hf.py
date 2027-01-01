"""Hugging Face Hub proxy: point `HF_ENDPOINT` at `/hf/<repo>` and the Hub client talks to Alloy.

What gets cached on the server and what does not:

* Hub API answers (repo info, file trees) are kept for `metadata_ttl` seconds, or for good when they
  name a commit hash, and are served stale if the Hub is unreachable.
* Files up to `max_file_bytes` (configs, tokenizers, small models) are cached like apt pool files.
* Larger files (model weights) are not copied to the server: Alloy answers with the Hub's own redirect
  to its CDN, carrying the same `X-Repo-Commit` / `X-Linked-Etag` / `X-Linked-Size` / Xet headers the Hub
  sends, so the client downloads them straight from the CDN and checks them as usual. The weights land on
  whichever machine runs the client, not on the server.
* Requests that carry an `Authorization` header (gated or private Hub repos) are passed through and never
  cached, so one person's token never unlocks a file for someone else.

Only the Hub paths a client needs are fetched (`api/models|datasets/...`, `.../resolve/...`); Alloy is not an
open proxy.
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
from urllib.parse import urljoin, urlsplit

from .. import metadata as md
from .apt import keep_within_limit
from .contentguard import passive_type
from .ratelimit import token_in
from .service import AlloyError, NotFound
from .traffic import FromUpstream

log = logging.getLogger("alloy.hf")

DEFAULT_UPSTREAM = "https://huggingface.co"
DEFAULT_MAX_FILE_BYTES = 512 * 1024**2
MAX_API_BYTES = 64 * 1024**2

_SEG = r"[A-Za-z0-9][A-Za-z0-9._-]*"
_REPO = rf"(?P<repo>{_SEG}(?:/{_SEG})?)"
_REV = r"[^/?#]+"
_SHA = re.compile(r"^[0-9a-f]{40}$")

# (pattern, kind). Paths are raw (still percent-encoded), as the client sent them.
_ROUTES = [
    (re.compile(rf"^api/(?:models|datasets)/{_REPO}/xet-read-token/{_REV}$"), "nocache"),
    (re.compile(rf"^api/(?:models|datasets)/{_REPO}/tree/(?P<rev>{_REV})(?:/[^?#]*)?$"), "api"),
    (re.compile(rf"^api/(?:models|datasets)/{_REPO}/revision/(?P<rev>{_REV})$"), "api"),
    (re.compile(rf"^api/(?:models|datasets)/{_REPO}$"), "api"),
    (re.compile(rf"^datasets/{_REPO}/resolve/(?P<rev>{_REV})/[^?#]+$"), "file"),
    (re.compile(rf"^{_REPO}/resolve/(?P<rev>{_REV})/[^?#]+$"), "file"),
]

# Hub response headers a client relies on; everything else is dropped.
_PASS = ("x-repo-commit", "x-linked-etag", "x-linked-size", "etag", "x-xet-hash", "x-xet-refresh-route",
         "x-xet-cas-url", "x-xet-access-token", "x-xet-token-expiration", "link", "content-type",
         "x-error-code", "x-error-message", "accept-ranges")
MAX_QUERY = 512
_XET = ("x-xet-hash", "x-xet-refresh-route", "x-xet-cas-url", "x-xet-access-token", "x-xet-token-expiration")


class UpstreamError(FromUpstream, AlloyError):
    status = 502


def classify(path: str) -> tuple[str, bool] | None:
    """(kind, immutable) for an allowed Hub path, or None. kind is 'api', 'file' or 'nocache'."""
    if ".." in path.split("/"):
        return None
    for pattern, kind in _ROUTES:
        m = pattern.match(path)
        if m:
            rev = m.groupdict().get("rev")
            return kind, bool(rev and _SHA.match(rev))
    return None


def repo_name(path: str) -> str | None:
    """The model or dataset ('org/name') that an allowed Hub path is about."""
    return next((m["repo"] for m in (p.match(path) for p, _ in _ROUTES) if m), None)


def cache_file(root: Path, name: str, key: str) -> Path:
    """Hub paths overlap (a repo's info is a prefix of its tree), so cached bodies are stored by hash."""
    h = hashlib.sha256(key.encode()).hexdigest()
    return root / name / h[:2] / h


class HfProxy:
    def __init__(self, repo, transport=None):
        self.repo = repo
        self.cfg = repo.cfg
        self.root = self.cfg.cache_dir / "hf"
        self._transport = transport
        self._client = None

    def client(self):
        if self._client is None:
            import httpx

            from .. import __version__
            from .netguard import upstream_client

            self._client = upstream_client(
                self.cfg, self._transport, follow_redirects=False,
                timeout=httpx.Timeout(30.0, read=300.0),
                headers={"User-Agent": f"Alloy/{__version__} (huggingface proxy)"},
            )
        return self._client

    async def close(self):
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    # --- cache bookkeeping -------------------------------------------------------------
    def _row(self, r, key):
        return self.repo.db.connect().execute(
            "SELECT * FROM proxy_cache WHERE repository_id=? AND path=?", (r["id"], key)).fetchone()

    def _touch(self, r, key, row) -> None:
        now = md.utcnow()
        if row is not None and now - md.parse_iso(row["last_access"]) < dt.timedelta(hours=1):
            return
        with self.repo.db.connect() as conn:
            conn.execute("UPDATE proxy_cache SET last_access=? WHERE repository_id=? AND path=?",
                         (md.iso(now), r["id"], key))

    def _confirm(self, r, key: str, headers: dict):
        """Upstream still has the file kept here: note when, and the headers it sends now. Returns the new row."""
        now = md.iso(md.utcnow())
        with self.repo.db.connect() as conn:
            conn.execute("UPDATE proxy_cache SET last_access=?, fetched=?, headers=? WHERE repository_id=? AND path=?",
                         (now, now, json.dumps(headers, sort_keys=True), r["id"], key))
        return self._row(r, key)

    def _store(self, r, key: str, tmp: str, size: int, headers: dict) -> None:
        local = cache_file(self.root, r["name"], key)
        local.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(tmp, 0o640)
        os.replace(tmp, local)
        now = md.iso(md.utcnow())
        with self.repo.db.connect() as conn:
            conn.execute(
                "INSERT INTO proxy_cache (repository_id, path, size, fetched, last_access, etag, last_modified,"
                " content_type, headers) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(repository_id, path) DO UPDATE SET"
                " size=excluded.size, fetched=excluded.fetched, last_access=excluded.last_access,"
                " etag=excluded.etag, last_modified=excluded.last_modified, content_type=excluded.content_type,"
                " headers=excluded.headers",
                (r["id"], key, size, now, now, headers.get("x-linked-etag") or headers.get("etag"), None,
                 headers.get("content-type"), json.dumps(headers, sort_keys=True)))
        keep_within_limit(self.repo)

    # --- request handling --------------------------------------------------------------
    def _base(self, r) -> str:
        return f"{self.cfg.public_url}/hf/{r['name']}"

    def _out_headers(self, r, upstream: str, headers, drop_xet: bool = False) -> dict:
        out = {}
        for k in _PASS:
            v = headers.get(k)
            if v is None or (drop_xet and k in _XET):
                continue
            if k == "link":  # pagination and Xet token links point at the Hub: send them back through Alloy
                v = v.replace(upstream, self._base(r))
                if drop_xet:
                    v = ", ".join(p for p in v.split(",") if "xet-auth" not in p) or None
                if not v:
                    continue
            out[k] = passive_type(v) if k == "content-type" else v
        return out

    async def handle(self, r, method: str, path: str, query: str, req_headers):
        from fastapi.responses import Response
        import httpx

        found = classify(path)
        if found is None:
            raise NotFound("not a Hugging Face Hub path that Alloy proxies")
        kind, immutable = found
        rc = json.loads(r["config"] or "{}")
        upstream = rc.get("upstream", DEFAULT_UPSTREAM).rstrip("/")
        ttl = int(rc.get("metadata_ttl", self.cfg.proxy_metadata_ttl))
        max_file = int(rc.get("max_file_bytes", self.cfg.hf_max_file_bytes))
        # A file is the same whatever the query says, so it is kept (and asked for) without one: otherwise every
        # made-up "?x=1" would keep another copy. API answers do depend on it (paging, ?blobs=true).
        if kind == "file":
            query = ""
        elif len(query) > MAX_QUERY:
            raise NotFound("query too long")
        key = path + ("?" + query if query else "")
        url = f"{upstream}/{key}"
        fwd = {"Accept-Encoding": "identity"}
        auth = req_headers.get("authorization")
        if auth and token_in({"authorization": auth}):
            auth = None  # an Alloy token, for a private repository here: none of the Hub's business
        if auth:
            fwd["Authorization"] = auth
        rng = req_headers.get("range")
        cacheable = kind != "nocache" and not auth and not rng
        row = self._row(r, key) if cacheable else None
        local = cache_file(self.root, r["name"], key)
        have = row is not None and local.is_file()
        fresh = have and (immutable or (md.utcnow() - md.parse_iso(row["fetched"])).total_seconds() < ttl)

        def serve_local(note: str):
            from fastapi.responses import FileResponse

            self._touch(r, key, row)
            h = json.loads(row["headers"] or "{}")
            if "content-type" in h:  # entries kept by older versions have the Hub's own
                h["content-type"] = passive_type(h["content-type"])
            h["X-Alloy-Cache"] = note
            if method == "HEAD":
                h["Content-Length"] = str(row["size"])
                return Response(status_code=200, headers=h)
            ctype = passive_type(h.pop("content-type", None) or row["content_type"])
            return FileResponse(local, media_type=ctype, headers=h)

        if fresh:
            return serve_local("hit")

        client = self.client()

        # --- API answers and Xet tokens: small JSON, fetched whole ---------------------
        if kind in ("api", "nocache"):
            try:
                resp = await client.request("GET", url, headers=fwd, follow_redirects=True)
            except httpx.HTTPError as e:
                if have:
                    log.warning("hub %s failed (%s); serving stale copy", url, e)
                    return serve_local("stale")
                raise UpstreamError(f"Hugging Face unreachable: {e.__class__.__name__}") from None
            if resp.status_code >= 500 and have:
                return serve_local("stale")
            body = resp.content
            h = self._out_headers(r, upstream, resp.headers)
            if resp.status_code == 200 and cacheable and len(body) <= MAX_API_BYTES:
                fd, tmp = tempfile.mkstemp(dir=self._tmpdir())
                with os.fdopen(fd, "wb") as f:
                    f.write(body)
                self._store(r, key, tmp, len(body), h)
            h["X-Alloy-Cache"] = "miss" if cacheable else "pass"
            if method == "HEAD":
                h["Content-Length"] = str(len(body))
                body = b""
            return Response(body, status_code=resp.status_code, headers=h)

        # --- files: ask the Hub what the file is, then cache it or hand out its redirect ---
        try:
            meta, target = await self._head(client, url, fwd)
        except httpx.HTTPError as e:
            if have:
                return serve_local("stale")
            raise UpstreamError(f"Hugging Face unreachable: {e.__class__.__name__}") from None
        if meta.status_code >= 400:
            if meta.status_code >= 500 and have:
                return serve_local("stale")
            h = self._out_headers(r, upstream, meta.headers)
            return Response(status_code=meta.status_code, headers=h)

        etag = meta.headers.get("x-linked-etag") or meta.headers.get("etag")
        if have and etag and etag == row["etag"]:
            # The file is the same, but the commit that the branch points at may be a new one, and clients file the
            # download under the commit they are told.
            row = self._confirm(r, key, self._out_headers(r, upstream, meta.headers, drop_xet=True))
            return serve_local("revalidated")

        size_s = meta.headers.get("x-linked-size") or (None if meta.is_redirect else meta.headers.get("content-length"))
        size = int(size_s) if size_s and size_s.isdigit() else None
        keep = cacheable and size is not None and size <= max_file

        if meta.is_redirect and not keep:
            # Large (or private) file: the client goes to the Hub's CDN for the bytes.
            h = self._out_headers(r, upstream, meta.headers)
            h["Location"] = target
            h["X-Alloy-Cache"] = "redirect"
            return Response(status_code=302, headers=h)

        h = self._out_headers(r, upstream, meta.headers, drop_xet=True)  # bytes come from Alloy, not Xet
        if size is not None:
            h["Content-Length"] = str(size)
        if method == "HEAD":
            h["X-Alloy-Cache"] = "miss" if keep else "pass"
            return Response(status_code=200, headers=h)

        get_headers = {"Accept-Encoding": "identity"}
        if not meta.is_redirect and auth:
            get_headers["Authorization"] = auth  # never sent to the CDN: signed URLs carry their own access
        if rng:
            get_headers["Range"] = rng
        try:
            resp = await client.send(client.build_request("GET", target, headers=get_headers), stream=True)
        except httpx.HTTPError as e:
            raise UpstreamError(f"Hugging Face unreachable: {e.__class__.__name__}") from None
        return self._stream(r, key, resp, h, keep)

    async def _head(self, client, url: str, fwd: dict):
        """HEAD the file, following redirects that stay on the Hub (renamed repos, resolve-cache).

        Stops at a redirect that already describes the file (`X-Linked-Etag`) or leaves the Hub host: that one is
        where the bytes are. Returns (response, absolute URL of the bytes)."""
        host = urlsplit(url).netloc
        for _ in range(10):
            resp = await client.request("HEAD", url, headers=fwd)
            if not resp.is_redirect:
                return resp, url
            target = urljoin(url, resp.headers["location"])
            if "x-linked-etag" in resp.headers or urlsplit(target).netloc != host:
                return resp, target
            url = target
        raise UpstreamError("too many redirects from Hugging Face")

    def _tmpdir(self) -> Path:
        d = self.root / ".tmp"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _stream(self, r, key: str, resp, headers: dict, keep: bool):
        from fastapi.responses import Response, StreamingResponse

        if resp.status_code not in (200, 206):
            status = resp.status_code
            return Response(status_code=status if status >= 400 else 502, headers={"X-Alloy-Cache": "error"})
        h = dict(headers)
        if resp.status_code == 206:
            keep = False
            h["Content-Range"] = resp.headers.get("content-range", "")
            h["Content-Length"] = resp.headers.get("content-length", "")
        elif resp.headers.get("content-length"):
            h["Content-Length"] = resp.headers["content-length"]
        h["X-Alloy-Cache"] = "miss" if keep else "pass"
        if not h.get("Content-Length"):
            h.pop("Content-Length", None)
        stored = {k: v for k, v in headers.items() if k.lower() not in ("content-length",)}
        ctype = passive_type(h.pop("content-type", None) or resp.headers.get("content-type"))
        return StreamingResponse(self._tee(r, key, resp, stored, keep), status_code=resp.status_code,
                                 media_type=ctype, headers=h)

    async def _tee(self, r, key: str, resp, headers: dict, keep: bool):
        tmp = None
        out = None
        size = 0
        ok = False
        try:
            if keep:
                fd, tmp = tempfile.mkstemp(dir=self._tmpdir())
                out = os.fdopen(fd, "wb")
            async for chunk in resp.aiter_raw():
                if out:
                    out.write(chunk)
                size += len(chunk)
                yield chunk
            expected = resp.headers.get("content-length")
            ok = expected is None or int(expected) == size
            if out:
                out.close()
                out = None
                if ok:
                    self._store(r, key, tmp, size, headers)
                    tmp = None
        finally:
            if out:
                out.close()
            await resp.aclose()
            if tmp and os.path.exists(tmp):
                os.unlink(tmp)
