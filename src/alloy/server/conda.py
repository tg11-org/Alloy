"""Conda channel proxy: a pull-through cache in front of conda-forge (or another channel), for conda, mamba, micromamba,
pixi and everything else that reads a conda channel.

    https://alloy.tg11.org/conda/<repo>/<subdir>/<file>        (<subdir>: noarch, linux-64, osx-arm64...)

* The index of a subdir says which packages exist. It comes as one file (`repodata.json`, `repodata.json.zst`) or in
  shards: `repodata_shards.msgpack.zst` lists a small file per package name (CEP 16). Indexes are kept for
  `metadata_ttl`, then asked for again with their ETag, and served stale if the upstream is down. A whole index has
  tens of megabytes (hundreds uncompressed), so it goes from the upstream to the client and the disk piece by piece.
* A shard is named after its SHA-256, which Alloy checks. It never changes, so it is kept until pruned.
* Packages don't change either, normally. A channel can replace one, though, and clients would then refuse the old copy
  for its checksum until it is pruned. So Alloy asks once a day, with the ETag, whether its copy is still the one.
* An index may name another place for its packages (`base_url`, CEP 15) or shards (`shards_base_url`). Clients would go
  there and past Alloy, so it takes those out of the index and fetches from there itself.

Clients check every package against the index. What an index doesn't have (most channels lack one kind or another) is
remembered like an index, since clients ask for it each time. `.json.bz2` and `.jlap` indexes are not served: they hold
the same as the others, and every client goes on without them.
"""

from __future__ import annotations

import io
import json
import logging
import re
import time
from urllib.parse import quote, urljoin

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, HTMLResponse, Response, StreamingResponse

from .apt import UpstreamError
from .cachecontrol import is_shareable
from .nuget_web import AuthNeeded  # answered with a 401 that asks for Basic credentials
from .proxycache import CachedProxy, refused
from .service import NotFound
from .traffic import downloading

log = logging.getLogger("alloy.conda")

DEFAULT_UPSTREAM = "https://conda.anaconda.org/conda-forge"
SHARDS = "repodata_shards.msgpack.zst"
MAIN = ("repodata.json", "repodata.json.zst", SHARDS)  # a client can work with any one of these
PATH_RE = re.compile(r"(?P<dir>(?:label/[A-Za-z0-9][A-Za-z0-9._-]{0,99}/)?(?:noarch|[a-z0-9]{1,20}-[a-z0-9_]{1,20}))/(?P<file>[^/]+)")
INDEX_RE = re.compile(r"(?:repodata|current_repodata|repodata_from_packages|run_exports|patch_instructions)\.json(?:\.zst)?"
                      r"|repodata_shards\.msgpack\.zst")
TOP_RE = re.compile(r"channeldata\.json|notices\.json")
SHARD_RE = re.compile(r"([0-9a-f]{64})\.msgpack\.zst")
PACKAGE_RE = re.compile(r"(?P<name>[A-Za-z0-9_][A-Za-z0-9_.-]*)-(?P<version>[A-Za-z0-9_.!+~]+)-[A-Za-z0-9_.+~]+"
                        r"(?P<ext>\.conda|\.tar\.bz2)")
# The start of an index, and in it where its packages are. conda-index and anaconda.org write "info" first.
INFO_RE = re.compile(rb'\s*\{\s*"info"\s*:\s*\{[^{}]*\}')
BASE_RE = re.compile(rb'"base_url"\s*:\s*("(?:[^"\\]|\\.)*")\s*,?|,\s*"base_url"\s*:\s*("(?:[^"\\]|\\.)*")\s*(?=\})')
HEAD_BYTES = 8192
MAX_PEEK = 1024**2
MAX_SHARD_INDEX = 64 * 1024**2         # conda-forge's largest: 1 MB packed
MAX_INDEX = 4 * 1024**3                # conda-forge's largest: 0.5 GB, as plain JSON
PACKAGE_TTL = 86400.0
MAX_MISSING = 500                      # per repository; anybody can ask for any subdir
MISSING = "missing/"
BUSY_SECONDS = 900.0


class Wanted:
    """What a path in a channel is. NotFound for everything that isn't served."""

    def __init__(self, path: str):
        self.key = path
        self.package = self.version = self.sha256 = None
        self.dir, self.file = "", path
        self.index = bool(TOP_RE.fullmatch(path))
        if self.index:
            return
        m = PATH_RE.fullmatch(path) if len(path) <= 500 else None
        if m:
            self.dir, self.file = m["dir"], m["file"]
            self.index = bool(INDEX_RE.fullmatch(self.file))
            if self.index:
                return
            if s := SHARD_RE.fullmatch(self.file):
                self.sha256 = s[1]
                return
            if p := PACKAGE_RE.fullmatch(self.file):
                self.package, self.version = p["name"], p["version"]
                return
        raise NotFound(f"no {path}")


# --- where an index says its files are ------------------------------------------------------------------


def _mp_length(b: bytes, i: int) -> tuple[str, int, int]:
    """(kind, length, start of the content) of the MessagePack value at i; kind is map, array or data."""
    t = b[i]
    if t <= 0x7F or t >= 0xE0 or 0xC0 <= t <= 0xC3:
        return "data", 0, i + 1
    if t <= 0x8F:
        return "map", t & 15, i + 1
    if t <= 0x9F:
        return "array", t & 15, i + 1
    if t <= 0xBF:
        return "data", t & 31, i + 1
    fixed = {0xCA: 4, 0xCB: 8, 0xCC: 1, 0xCD: 2, 0xCE: 4, 0xCF: 8, 0xD0: 1, 0xD1: 2, 0xD2: 4, 0xD3: 8,
             0xD4: 2, 0xD5: 3, 0xD6: 5, 0xD7: 9, 0xD8: 17}
    if t in fixed:
        return "data", fixed[t], i + 1
    size, kind, extra = {0xC4: (1, "data", 0), 0xC5: (2, "data", 0), 0xC6: (4, "data", 0),
                         0xC7: (1, "data", 1), 0xC8: (2, "data", 1), 0xC9: (4, "data", 1),
                         0xD9: (1, "data", 0), 0xDA: (2, "data", 0), 0xDB: (4, "data", 0),
                         0xDC: (2, "array", 0), 0xDD: (4, "array", 0), 0xDE: (2, "map", 0), 0xDF: (4, "map", 0)}[t]
    return kind, int.from_bytes(b[i + 1:i + 1 + size], "big") + extra, i + 1 + size


def _mp_end(b: bytes, i: int) -> int:
    """Where the value at i ends."""
    left = 1
    while left:
        kind, n, i = _mp_length(b, i)
        left -= 1
        if kind == "data":
            i += n
        else:
            left += n * (2 if kind == "map" else 1)
        if i > len(b):
            raise IndexError("cut short")
    return i


def _mp_items(b: bytes, i: int):
    """(key, start, end) of the values of the map at i."""
    kind, n, i = _mp_length(b, i)
    if kind != "map":
        raise ValueError("not a map")
    for _ in range(n):
        end = _mp_end(b, i)
        key = b[_mp_length(b, i)[2]:end]
        i, start = _mp_end(b, end), end
        yield key, start, i


def local_shard_index(body: bytes) -> tuple[bytes, dict[str, str]]:
    """A shard index whose files are next to it, and where they were: {"base_url": ..., "shards_base_url": ...}.
    The body comes back unchanged if they were there already. ValueError if it isn't a shard index."""
    import zstandard

    try:
        raw = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(body)).read(MAX_SHARD_INDEX + 1)
        if len(raw) > MAX_SHARD_INDEX:
            raise ValueError("too large")
        bases, cuts = {}, []
        names = set()
        for key, start, _ in _mp_items(raw, 0):
            names.add(key)
            if key != b"info":
                continue
            for k, s, e in _mp_items(raw, start):
                if k in (b"base_url", b"shards_base_url"):
                    value = raw[_mp_length(raw, s)[2]:e].decode() if raw[s] != 0xC0 else ""
                    if value:
                        bases[k.decode()] = value
                        cuts.append((s, e))
        if not {b"info", b"shards"} <= names:
            raise ValueError("no shards in it")
    except (zstandard.ZstdError, IndexError, KeyError, UnicodeDecodeError) as e:
        raise ValueError(f"not readable ({e.__class__.__name__})") from None
    if not cuts:
        return body, {}
    for s, e in reversed(cuts):
        raw = raw[:s] + b"\xa0" + raw[e:]  # an empty string: next to the index
    return zstandard.ZstdCompressor(level=6).compress(raw), bases


def take_base_url(head: bytes) -> tuple[bytes, str | None]:
    """The start of a repodata.json without its base_url, blanked out so that the length stays, and that URL."""
    info = INFO_RE.match(head)
    m = BASE_RE.search(head, 0, info.end()) if info else None
    if m is None:
        return head, None
    try:
        base = json.loads(m[1] or m[2])
    except ValueError:
        base = ""
    return head[:m.start()] + b" " * (m.end() - m.start()) + head[m.end():], base


class Body:
    """An upstream response whose body was looked at, and maybe changed, on its way. Stands in for it in tee()."""

    def __init__(self, resp, chunks, same_length: bool):
        self.resp = resp
        self.chunks = chunks
        self.headers = dict(resp.headers) if same_length else {}

    def aiter_raw(self):
        return self.chunks

    async def aclose(self):
        await self.resp.aclose()


async def _chain(head: bytes, rest):
    if head:
        yield head
    async for chunk in rest:
        yield chunk


async def _repack(head: bytes, rest):
    """A .zst index without its base_url. Unpacked and packed again a piece at a time, without ever holding it all."""
    import zstandard

    unpack = zstandard.ZstdDecompressor().decompressobj()
    pack = zstandard.ZstdCompressor(level=6).compressobj()
    start = b""
    async for chunk in _chain(head, rest):
        for i in range(0, len(chunk), 16384):
            out = unpack.decompress(chunk[i:i + 16384]) if not unpack.eof else b""
            if start is not None:
                start += out
                if len(start) < HEAD_BYTES:
                    continue
                out, start = take_base_url(start)[0], None
            if out := pack.compress(out):
                yield out
    if not unpack.eof:
        raise ValueError("the upstream's index ends in the middle")
    yield (pack.compress(take_base_url(start)[0]) if start is not None else b"") + pack.flush()


async def local_repodata(resp, packed: bool) -> tuple[Body, str | None]:
    """(the response, base_url or None) for an index whose packages are to come from next to it."""
    import zstandard

    encoded = resp.headers.get("content-encoding", "identity").lower() != "identity"  # asked not to, but some do
    chunks = (resp.aiter_bytes() if encoded else resp.aiter_raw()).__aiter__()
    head, text = b"", b""
    async for chunk in chunks:
        head += chunk
        if packed:
            try:
                text = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(head)).read(HEAD_BYTES)
            except zstandard.ZstdError:
                break  # clients will say so
        else:
            text = head
        if len(text) >= HEAD_BYTES or len(head) > MAX_PEEK:
            break
    edited, base = take_base_url(text)
    if not base:
        return Body(resp, _chain(head, chunks), not encoded), None
    if packed:
        return Body(resp, _repack(head, chunks), False), base
    return Body(resp, _chain(edited, chunks), not encoded), base


# --- the proxy ------------------------------------------------------------------------------------------


def same_version(request_headers, etag: str | None, modified: str | None) -> bool:
    """Does the client have this version already? (If-None-Match, If-Modified-Since)"""
    bare = lambda s: s.strip().removeprefix("W/")  # noqa: E731
    if (theirs := request_headers.get("if-none-match")) is not None:
        return bool(etag) and bare(etag) in map(bare, theirs.split(","))
    return bool(modified) and request_headers.get("if-modified-since") == modified


class CondaProxy(CachedProxy):
    fmt = "conda"
    agent = "conda proxy"

    def __init__(self, repo, transport=None):
        super().__init__(repo, transport)
        self.busy: dict[tuple[int, str], float] = {}  # indexes being fetched: since when

    def settings(self, r) -> dict:
        rc = self.rc(r)
        return {"upstream": rc.get("upstream", DEFAULT_UPSTREAM).rstrip("/"),
                "ttl": int(rc.get("metadata_ttl", 0)) or self.cfg.proxy_metadata_ttl,
                "max_file": int(rc.get("max_file_bytes", 0)) or self.cfg.conda_max_file_bytes}

    async def get(self, r, w: Wanted, scope: str, request_headers, head: bool = False):
        s = self.settings(r)
        url = f"{s['upstream']}/{quote(w.key)}"
        if w.index:
            ttl, cc, limit = s["ttl"], f"{scope}, no-cache", max(s["max_file"], MAX_INDEX)
        else:
            base = self.base(r, w.dir, "packages" if w.package else "shards")
            url = base + quote(w.file) if base else url
            ttl, cc, limit = (PACKAGE_TTL, f"{scope}, max-age=86400", s["max_file"]) if w.package else \
                (None, f"{scope}, max-age=31536000, immutable", s["max_file"])
        ctype = "application/json" if w.file.endswith(".json") else "application/octet-stream"
        row = self.cached(r, w.key)

        def kept(note: str):
            self.touch(r, w.key, row, fetched=(note == "revalidated"))
            etag = None if (row["etag"] or "").startswith("sha256:") else row["etag"]
            h = {"X-Alloy-Cache": note, "Cache-Control": cc}
            if etag:
                h["ETag"] = etag
            if row["last_modified"]:
                h["Last-Modified"] = row["last_modified"]
            if same_version(request_headers, etag, row["last_modified"]):
                return Response(status_code=304, headers=h)
            return FileResponse(self.local(r, w.key), media_type=ctype, headers=h)

        checkable = row is not None and bool(row["etag"] or row["last_modified"])
        if row is not None and (ttl is None or self.age(row) < ttl or (w.package and not checkable)):
            return kept("hit")
        mark = self.cached(r, MISSING + w.key) if w.index else None
        if mark is not None and self.age(mark) < ttl:
            raise NotFound(f"upstream has no {w.key}")
        if row is not None and time.monotonic() - self.busy.get((r["id"], w.key), -BUSY_SECONDS) < BUSY_SECONDS:
            return kept("updating")  # somebody is fetching the new one right now; once is enough

        ask = {}
        if checkable and row["etag"]:
            ask["If-None-Match"] = row["etag"]
        elif checkable:
            ask["If-Modified-Since"] = row["last_modified"]
        try:
            resp = await self.ask(url, ask, head)
            code = resp.status_code
            if code == 304 and row is not None:
                await resp.aclose()
                return kept("revalidated")
            if code == 200 and resp.headers.get("content-type", "").startswith("text/html"):
                code = 404  # a page that says so
            if code != 200:
                await resp.aclose()
            if code in (404, 410):
                if row is not None:
                    self.drop(r, w.key)
                if w.index:
                    self.remember_missing(r, w.key, mark)
                raise NotFound(f"upstream has no {w.key}")
            if code != 200:
                problem = refused(code)
                if row is not None:
                    log.warning("%s/%s: %s; serving a stale copy", r["name"], w.key, problem)
                # S3 answers 403 for what isn't there. If it is a real refusal, repodata.json will say so.
                elif code == 403 and w.index and w.file != "repodata.json":
                    raise NotFound(f"upstream has no {w.key}")
                raise problem
        except UpstreamError:
            if row is not None:
                return kept("stale")
            if mark is not None or (w.index and any(self.cached(r, f"{w.dir}/{f}") for f in MAIN if w.dir)):
                raise NotFound(f"no {w.key} here, and the upstream can't be reached") from None
            raise
        if mark is not None:
            self.drop(r, MISSING + w.key)

        etag, modified = resp.headers.get("etag"), resp.headers.get("last-modified")
        h = {"X-Alloy-Cache": "miss", "Cache-Control": cc}
        if etag and w.sha256 is None:
            h["ETag"] = etag
        if modified:
            h["Last-Modified"] = modified
        length = resp.headers.get("content-length", "")
        if w.index and same_version(request_headers, etag, modified):
            await resp.aclose()
            return Response(status_code=304, headers=h)
        if length.isdigit() and int(length) > limit:
            await resp.aclose()
            return Response(status_code=302, headers={"Location": url, "X-Alloy-Cache": "redirect"})
        if head:
            await resp.aclose()
            return StreamingResponse(iter(()), media_type=ctype,  # a plain Response would claim a length of 0
                                     headers=h | ({"Content-Length": length} if length.isdigit() else {}))
        if w.file == SHARDS:
            return Response(await self.shard_index(r, w, resp, url, etag, modified), media_type=ctype, headers=h)
        base = None
        if w.index and w.file.startswith(("repodata", "current_repodata")):
            resp, base = await self.peek(resp, w)
        if "content-length" in resp.headers:
            h["Content-Length"] = resp.headers["content-length"]
        more = {"want_digest": ("sha256", w.sha256)} if w.sha256 else {"etag": etag or "", "last_modified": modified}
        # Without an index that names another place for its packages, they couldn't be found.
        chunks = self.tee(r, w.key, resp, ctype, limit, **more, needed=bool(base))
        if w.index:
            chunks = self.whole_index(r, w.key, chunks, {"packages": self.join(url, base)} if base else None)
        return StreamingResponse(chunks, media_type=ctype, headers=h)

    async def ask(self, url: str, headers: dict, head: bool):
        import httpx

        client = self.client()
        try:
            resp = await client.send(client.build_request("HEAD" if head else "GET", url, headers=headers), stream=True)
            if head and resp.status_code in (405, 501):
                await resp.aclose()
                resp = await client.send(client.build_request("GET", url, headers=headers), stream=True)
            return resp
        except httpx.HTTPError as e:
            raise UpstreamError(f"upstream unreachable: {e.__class__.__name__}") from None

    async def peek(self, resp, w: Wanted):
        import httpx

        try:
            return await local_repodata(resp, w.file.endswith(".zst"))
        except httpx.HTTPError as e:
            await resp.aclose()
            raise UpstreamError(f"the upstream broke off: {e.__class__.__name__}") from None
        except BaseException:
            await resp.aclose()
            raise

    async def whole_index(self, r, key: str, chunks, bases: dict | None):
        """Marks the index as being fetched while `chunks` runs, and notes where its packages are."""
        mine = self.busy[r["id"], key] = time.monotonic()
        try:
            async for chunk in chunks:
                yield chunk
            self.note_bases(r, key, bases)
        finally:
            await chunks.aclose()
            if self.busy.get((r["id"], key)) == mine:
                del self.busy[r["id"], key]

    async def shard_index(self, r, w: Wanted, resp, url: str, etag, modified) -> bytes:
        import httpx

        body = bytearray()
        try:
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > MAX_SHARD_INDEX:
                    raise UpstreamError(f"the upstream's {w.key} is too large")
            out, bases = local_shard_index(bytes(body))
        except httpx.HTTPError as e:
            raise UpstreamError(f"the upstream broke off: {e.__class__.__name__}") from None
        except ValueError as e:
            raise UpstreamError(f"the upstream's {w.key} is {e}") from None
        finally:
            await resp.aclose()
        self.store_bytes(r, w.key, out, etag, "application/octet-stream", modified)
        self.note_bases(r, w.key, {new: self.join(url, bases[old]) for old, new in
                                   (("base_url", "packages"), ("shards_base_url", "shards")) if old in bases})
        return out

    @staticmethod
    def join(index_url: str, base: str) -> str | None:
        """Where files are for an index at index_url that says `base`; None: next to it."""
        full = urljoin(index_url, base.rstrip("/") + "/")
        return None if full == index_url.rpartition("/")[0] + "/" or not full.startswith(("http://", "https://")) else full

    def note_bases(self, r, key: str, bases: dict | None) -> None:
        bases = {k: v for k, v in (bases or {}).items() if v}
        with self.repo.db.connect() as conn:
            conn.execute("UPDATE proxy_cache SET headers=? WHERE repository_id=? AND path=?",
                         (json.dumps(bases) if bases else None, r["id"], key))

    def base(self, r, subdir: str, what: str) -> str | None:
        """Where the newest index of a subdir says its packages or shards are, if not next to it."""
        names = [f"{subdir}/{f}" for f in ((SHARDS,) if what == "shards" else (*MAIN, "current_repodata.json",
                                                                              "current_repodata.json.zst"))]
        row = self.repo.db.connect().execute(
            f"SELECT headers FROM proxy_cache WHERE repository_id=? AND path IN ({','.join('?' * len(names))})"
            " ORDER BY fetched DESC LIMIT 1", (r["id"], *names)).fetchone()
        return json.loads(row["headers"] or "{}").get(what) if row is not None else None

    def remember_missing(self, r, key: str, mark) -> None:
        if mark is not None:
            return self.touch(r, MISSING + key, mark, fetched=True)
        n = self.repo.db.connect().execute(
            "SELECT count(*) FROM proxy_cache WHERE repository_id=? AND path LIKE ?", (r["id"], MISSING + "%")).fetchone()[0]
        if n < MAX_MISSING:
            self.store_bytes(r, MISSING + key, b"", ctype="text/plain")

    def cached_packages(self, r) -> list[dict]:
        """Packages in the cache with their versions and platforms, newest download first."""
        out: dict[str, dict] = {}
        for x in self.repo.db.connect().execute(
                "SELECT path, size FROM proxy_cache WHERE repository_id=? AND (path LIKE '%.conda' OR path LIKE '%.tar.bz2')"
                " ORDER BY fetched DESC", (r["id"],)):
            w = Wanted(x["path"])
            p = out.setdefault(w.package, {"name": w.package, "versions": [], "subdirs": [], "size": 0})
            for have, new in ((p["versions"], w.version), (p["subdirs"], w.dir.rpartition("/")[2])):
                if new not in have:
                    have.append(new)
            p["size"] += x["size"]
        return list(out.values())


def register(app: FastAPI, templates, repo, proxy: CondaProxy, access, find_repo) -> None:
    @app.get("/conda/{repository}/", response_class=HTMLResponse)
    @app.get("/conda/{repository}", response_class=HTMLResponse)
    def conda_page(request: Request, repository: str):
        r = find_repo(request, repository, "conda", "Conda", page=True)
        s = proxy.settings(r)
        return templates.TemplateResponse(request, "conda.html", {
            "r": dict(r), "upstream": s["upstream"], "max_file_bytes": s["max_file"],
            "needs_token": not is_shareable(repo.db.connect(), r), "packages": proxy.cached_packages(r)})

    @app.api_route("/conda/{repository}/{path:path}", methods=["GET", "HEAD"])
    async def conda_get(request: Request, repository: str, path: str):
        try:
            r = find_repo(request, repository, "conda", "Conda")
        except NotFound:  # the same answer for a private repository and one that doesn't exist
            raise AuthNeeded(f"no Conda repository {repository} that you may read; a private one needs an Alloy token"
                             " as password") from None
        w = Wanted(path)
        if w.package:  # indexes and shards describe every package of the channel, like an apt index
            access(request).check(r, w.package)
            downloading()
        scope = "public" if is_shareable(repo.db.connect(), r) else "private"
        return await proxy.get(r, w, scope, request.headers, request.method == "HEAD")
