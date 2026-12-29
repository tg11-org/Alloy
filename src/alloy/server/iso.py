"""ISO proxy: finds a Linux distribution's newest install image, checks it, and keeps a copy for the next machine.

    https://alloy.tg11.org/iso/<repo>/ubuntu/desktop/latest.iso?release=24.04

Paths served under /iso/<repo>/ (the distributions are in alloy.server.iso_sources):

* `<distro>/<edition>/latest.iso`: a redirect to the newest image that can really be downloaded. `latest.json` and
  `latest.iso.sha256` describe the same image. `?release=` and `?arch=` narrow it down.
* `<distro>/<file>`: that image, and `<file>.sha256` its hash. Only names the distribution lists (or that are cached)
  work, so this is not an open proxy.

Images are gigabytes, so they are handled differently from the other proxies' files:

* One download per image, however many clients want it. It runs on its own: clients read what has arrived so far, and
  one that disconnects can pick up where it left off (Range). It also continues after a broken upstream connection, and,
  on the next request, after a server restart.
* The last piece is held back until the whole file matches the distribution's SHA-256, so a bad file ends in a broken
  download, never in a finished one.
* They have a size limit of their own ([iso] max_cache_bytes), apart from the other caches', so one ISO can't push out
  thousands of packages. Room is made before a download starts. What doesn't fit is a redirect to the distribution.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import shutil
import time
from pathlib import Path
from urllib.parse import quote, urlsplit

from .apt import UpstreamError
from .iso_sources import ARCH_ALIASES, MIRRORS, SOURCES, VERSION_RE, Image, Source, vkey
from .netguard import AllowList, refused_url
from .proxycache import CachedProxy, safe_key
from .service import AlloyError, NotFound

log = logging.getLogger("alloy.iso")

MAX_TEXT_BYTES = 4 * 1024**2
PIECE = 1024**2            # written, hashed and announced to readers in pieces of this size
HOLD_BACK = 64 * 1024      # not sent before the hash is verified
AHEAD = 64 * 1024**2       # a client asking for bytes further ahead than this goes to the upstream instead of waiting
RETRIES = 5                # upstream connections in a row that bring nothing new
RETRY_SECONDS = 2.0
BAD_SECONDS = 600          # how long a file that failed its hash check isn't tried again
PARTIAL_SECONDS = 24 * 3600
MEDIA_TYPE = "application/x-iso9660-image"
GONE = (403, 404, 410)     # releases.ubuntu.com answers 403 for point releases it has withdrawn


def parse_range(header: str | None, size: int) -> tuple[int, int] | None:
    """(first, last) byte of a single-range header. None: send everything. ValueError: can't be satisfied."""
    m = re.fullmatch(r"bytes=(\d*)-(\d*)", (header or "").strip())
    if not m or not (m[1] or m[2]):
        return None
    if not m[1]:
        first, last = max(0, size - int(m[2])), size - 1
    else:
        first, last = int(m[1]), min(int(m[2]), size - 1) if m[2] else size - 1
        if m[2] and int(m[2]) < first:
            return None
    if first >= size or first > last:
        raise ValueError("range not satisfiable")
    return first, last


class Download:
    """One image on its way into the cache."""

    def __init__(self, proxy: IsoProxy, r, key: str, img: Image, size: int, partial: Path):
        self.proxy, self.r, self.key, self.img, self.size, self.partial = proxy, r, key, img, size, partial
        self.have = 0               # bytes on disk that have been hashed
        # What an interrupted download left. It takes seconds to hash, so its readers are better off waiting.
        self.left = partial.stat().st_size if partial.exists() else 0
        self.done = False
        self.error: Exception | None = None
        self.answered = asyncio.Event()  # the upstream has started sending, or the download failed
        self.tick = asyncio.Event()      # replaced at every step
        self.task: asyncio.Task | None = None

    def step(self) -> None:
        old, self.tick = self.tick, asyncio.Event()
        old.set()

    @property
    def readable(self) -> int:
        return self.size if self.done else min(self.have, max(0, self.size - HOLD_BACK))

    async def run(self) -> None:
        try:
            await self.fetch()
            self.done = True
            log.info("cached %s/%s (%d bytes)", self.r["name"], self.key, self.size)
        except asyncio.CancelledError:
            self.error = UpstreamError("the server is restarting; try again to continue the download")
            raise
        except Exception as e:
            self.error = e
            log.warning("download of %s failed after %d of %d bytes: %s", self.img.url, self.have, self.size, e)
        finally:
            self.proxy.downloads.pop((self.r["id"], self.key), None)
            self.answered.set()
            self.step()

    async def fetch(self) -> None:
        digest = hashlib.sha256()
        self.partial.parent.mkdir(parents=True, exist_ok=True)
        with open(self.partial, "a+b", buffering=0) as f:
            os.chmod(self.partial, 0o640)
            if f.seek(0, os.SEEK_END) > self.size:
                f.truncate(0)
            f.seek(0)
            while piece := await asyncio.to_thread(f.read, PIECE):  # left over from an interrupted download
                await asyncio.to_thread(digest.update, piece)
                self.have += len(piece)
                self.answered.set()
                self.step()

            def write(data: bytes) -> None:
                view = memoryview(data)
                while view:
                    view = view[f.write(view):]
                digest.update(data)

            idle = 0
            while self.have < self.size:
                before = self.have
                try:
                    await self.connection(write)
                    why = "the connection ended early"
                except UpstreamError as e:
                    why = str(e)
                idle = 0 if self.have > before else idle + 1
                if self.have < self.size:
                    if idle >= RETRIES:
                        raise UpstreamError(why)
                    log.info("%s at %d of %d bytes: %s; trying again", self.img.file, self.have, self.size, why)
                    await asyncio.sleep(RETRY_SECONDS * idle)
        if digest.hexdigest() != self.img.sha256:
            self.partial.unlink(missing_ok=True)
            self.proxy.bad[self.img.sha256] = time.monotonic()
            raise UpstreamError(f"{self.img.file} does not match the SHA-256 its distribution publishes")
        self.proxy.store_file(self.r, self.key, str(self.partial), self.size, "sha256:" + self.img.sha256, MEDIA_TYPE)

    async def connection(self, write) -> None:
        """Fetch from self.have on, until the file is complete or the connection ends."""
        import httpx

        client = self.proxy.client()
        headers = {"Range": f"bytes={self.have}-"} if self.have else {}
        try:
            resp = await client.send(client.build_request("GET", self.img.url, headers=headers), stream=True)
        except httpx.HTTPError as e:
            raise UpstreamError(f"{host(self.img.url)} unreachable: {e.__class__.__name__}") from None
        try:
            if resp.status_code in GONE:
                raise NotFound(f"{host(self.img.url)} no longer has {self.img.file}")
            skip = 0
            if resp.status_code == 206 and self.have:
                if resp.headers.get("content-range") != f"bytes {self.have}-{self.size - 1}/{self.size}":
                    raise UpstreamError(f"{host(self.img.url)} sent a different part of the file than asked for")
            elif resp.status_code == 200:
                skip = self.have  # it can't resume: pass over what is here already
                if resp.headers.get("content-length", str(self.size)) != str(self.size):
                    raise UpstreamError(f"{host(self.img.url)} sent a file of another size")
            else:
                raise UpstreamError(f"{host(self.img.url)} answered HTTP {resp.status_code}")
            self.answered.set()
            pending = bytearray()

            async def flush() -> None:
                data = bytes(pending)
                pending.clear()
                if self.have + len(data) > self.size:
                    raise UpstreamError(f"{host(self.img.url)} sent more than the file's size")
                if data:
                    await asyncio.to_thread(write, data)
                    self.have += len(data)
                    self.step()

            try:
                async for chunk in resp.aiter_raw():
                    if skip:
                        n = min(skip, len(chunk))
                        skip -= n
                        chunk = chunk[n:]
                    pending += chunk
                    if len(pending) >= PIECE:
                        await flush()
            except httpx.HTTPError as e:
                await flush()
                raise UpstreamError(f"connection to {host(self.img.url)} lost: {e.__class__.__name__}") from None
            await flush()
        finally:
            await resp.aclose()

    async def read(self, f, first: int, last: int):
        """Bytes first..last of the image, as they arrive."""
        try:
            pos = first
            while pos <= last:
                tick, n = self.tick, min(self.readable, last + 1) - pos
                if n > 0:
                    data = await asyncio.to_thread(os.pread, f.fileno(), min(n, PIECE // 4), pos)
                    if not data:
                        raise OSError(f"{self.partial} is shorter than expected")
                    pos += len(data)
                    yield data
                elif self.error is not None:
                    raise self.error  # ends the response early, which the client sees as a broken download
                else:
                    await tick.wait()
        finally:
            f.close()


def host(url: str) -> str:
    return urlsplit(url).hostname or url


class IsoProxy(CachedProxy):
    fmt = "iso"
    agent = "iso proxy"

    def __init__(self, repo, transport=None):
        super().__init__(repo, transport)
        self.downloads: dict[tuple[int, str], Download] = {}
        self.bad: dict[str, float] = {}                              # sha256 -> when it failed its check
        self.probes: dict[str, tuple[float, int, int | None]] = {}   # url -> when, status, size

    async def close(self):
        tasks = [d.task for d in self.downloads.values() if d.task]
        for t in tasks:
            t.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        await super().close()

    def settings(self, r) -> dict:
        rc = self.rc(r)
        return {
            "ttl": int(rc.get("metadata_ttl", 0)) or self.cfg.proxy_metadata_ttl,
            "max_file": int(rc.get("max_file_bytes", 0)) or self.cfg.iso.max_file_bytes,
            "distros": [s for s in SOURCES if not rc.get("allow") or s in rc["allow"]],
            "mirrors": rc.get("mirrors") or {},
        }

    def upstreams(self, r) -> dict[str, str]:
        """mirror name -> base URL, for the distributions this repository has."""
        s = self.settings(r)
        return {k: str(s["mirrors"].get(k, v)).rstrip("/") for d in s["distros"] for k, v in SOURCES[d].upstreams.items()}

    def source(self, r, distro: str) -> Source:
        if distro not in self.settings(r)["distros"]:
            raise NotFound(f"no distribution {distro} here; there is {', '.join(self.settings(r)['distros'])}")
        return SOURCES[distro]

    # --- finding images ------------------------------------------------------------------------

    async def text(self, r, url: str) -> str | None:
        """A small upstream file, cached; None if the upstream has none. An old copy beats an unreachable upstream."""
        import httpx

        u = urlsplit(url)
        key = f"meta/{u.netloc.replace(':', '_')}{u.path}" + ("index.html" if u.path.endswith("/") else "")
        if not safe_key(key):
            raise UpstreamError(f"cannot cache {url}")
        row = self.cached(r, key)

        def load(fetched: bool = False) -> str:
            self.touch(r, key, row, fetched=fetched)
            return self.local(r, key).read_text("utf-8", "replace")

        if row is not None and self.age(row) < self.settings(r)["ttl"]:
            return load()
        headers = {"If-None-Match": row["etag"]} if row is not None and row["etag"] else {}
        try:
            resp = await self.client().get(url, headers=headers)
        except httpx.HTTPError as e:
            if row is not None:
                return load()
            raise UpstreamError(f"{u.hostname} unreachable: {e.__class__.__name__}") from None
        if resp.status_code == 304 and row is not None:
            return load(True)
        if resp.status_code in GONE:
            return None
        if resp.status_code != 200 or len(resp.content) > MAX_TEXT_BYTES:
            if row is not None:
                log.warning("%s answered %s; using the stored copy", url, resp.status_code)
                return load()
            raise UpstreamError(f"{u.hostname} answered HTTP {resp.status_code}")
        self.store_bytes(r, key, resp.content, resp.headers.get("etag"), "text/plain")
        return resp.content.decode("utf-8", "replace")

    async def probe(self, url: str) -> tuple[int, int | None]:
        """(status, size) of an image upstream, remembered for a few minutes. UpstreamError if there's no telling."""
        import httpx

        now = time.monotonic()
        self.probes = {k: v for k, v in self.probes.items() if now - v[0] < self.cfg.proxy_metadata_ttl}
        if url not in self.probes:
            try:
                resp = await self.client().head(url)
            except httpx.HTTPError:
                try:  # Debian and Fedora send each request to one of many mirrors, and the next may be up
                    resp = await self.client().head(url)
                except httpx.HTTPError as e:
                    raise UpstreamError(f"{host(url)} unreachable: {e.__class__.__name__}") from None
            if resp.status_code not in (200, *GONE):
                raise UpstreamError(f"{host(url)} answered HTTP {resp.status_code}")
            n = resp.headers.get("content-length", "")
            self.probes[url] = (now, resp.status_code, int(n) if n.isdigit() else None)
        return self.probes[url][1:]

    def cached_image(self, r, img: Image):
        """The cache row of exactly this image (a rebuilt one with the same name doesn't count)."""
        row = self.cached(r, f"{img.distro}/{img.file}")
        return row if row is not None and row["etag"] == "sha256:" + img.sha256 else None

    def _args(self, src: Source, edition: str, arch: str | None, release: str | None) -> tuple[str, str, str | None]:
        if edition not in src.editions:
            raise NotFound(f"no {src.title} edition {edition}; there is {', '.join(src.editions)}")
        arch = ARCH_ALIASES.get(arch or "amd64", arch or "amd64")
        if arch not in src.arches:
            raise NotFound(f"no {src.title} images for {arch}; there is {', '.join(src.arches)}")
        release = (release or "").strip().lower() or None
        if release and not VERSION_RE.match(release) and not (release == "lts" and src.name == "ubuntu"):
            raise NotFound(f"not a {src.title} release: {release}")
        return edition, arch, release

    async def latest(self, r, distro: str, edition: str, arch: str | None = None, release: str | None = None) -> Image:
        """The newest image that is cached or that the upstream really hands out."""
        src = self.source(r, distro)
        edition, arch, release = self._args(src, edition, arch, release)
        problem = None
        async for img in src.images(lambda url: self.text(r, url), self.upstreams(r), edition, arch, release):
            if self.cached_image(r, img) is not None:
                return img
            if problem is None:  # after a hiccup only a cached image will do: an older one isn't the newest
                try:
                    status, _ = await self.probe(img.url)
                except UpstreamError as e:
                    problem = e
                    continue
                if status == 200:
                    return img
                log.info("%s lists %s but answers %s; looking at the one before", host(img.url), img.file, status)
        raise problem or NotFound(f"found no {src.title} {edition} image for {arch}" + (f" in {release}" if release else ""))

    async def find(self, r, distro: str, file: str) -> Image:
        """The image with this file name: as the distribution lists it, or else as it was cached."""
        src = self.source(r, distro)
        p = src.parse(file)
        if p is None:
            raise NotFound(f"not a {src.title} image: {file}")
        edition, arch, version = p
        row = self.cached(r, f"{distro}/{file}")
        problem = None
        try:
            async for img in src.images(lambda url: self.text(r, url), self.upstreams(r), edition, arch, version):
                if img.file == file:
                    return img
        except UpstreamError as e:
            problem = e
        if row is not None:  # no longer listed, or the upstream is down
            return Image(distro, edition, arch, version, file, "", row["etag"].removeprefix("sha256:"))
        raise problem or NotFound(f"{src.title} doesn't list {file}; try {edition}/latest.iso")

    # --- downloads -------------------------------------------------------------------------

    def partial(self, r, img: Image) -> Path:
        return self.root / ".partial" / f"{r['id']}-{img.sha256}"

    def interrupted(self) -> dict[Path, os.stat_result]:
        """Files of downloads that aren't running, for a later request to continue. Day-old ones are deleted."""
        busy = {d.partial for d in self.downloads.values()}
        left = {}
        for p in (self.root / ".partial").glob("*"):
            st = p.stat()
            if p in busy:
                continue
            if time.time() - st.st_mtime > PARTIAL_SECONDS:
                p.unlink(missing_ok=True)
            else:
                left[p] = st
        return left

    def make_room(self, size: int, own: Path) -> bool:
        """Drop the least recently used images until `size` more bytes fit. False, and nothing dropped, if they can't."""
        o = self.cfg.iso
        conn = self.repo.db.connect()
        rows = conn.execute(
            "SELECT c.path, c.size, r.id, r.name FROM proxy_cache c JOIN repositories r ON r.id=c.repository_id"
            " WHERE r.format='iso' AND c.path NOT LIKE 'meta/%' ORDER BY c.last_access").fetchall()
        left = self.interrupted()
        left.pop(own, None)
        kept = sum(x["size"] for x in rows) + sum(st.st_size for st in left.values())
        coming = sum(d.size for d in self.downloads.values()) + size
        self.root.mkdir(parents=True, exist_ok=True)
        free = shutil.disk_usage(self.root).free - o.min_free_bytes - size - sum(
            d.size - d.have for d in self.downloads.values()) + (own.stat().st_size if own.exists() else 0)
        over = max(kept + coming - o.max_cache_bytes, -free)  # how much has to go
        if over > kept:
            return False
        for p, st in left.items():
            if over > 0:
                p.unlink(missing_ok=True)
                over -= st.st_size
        for x in rows:
            if over > 0:
                log.info("dropping %s/%s to make room", x["name"], x["path"])
                self.drop({"id": x["id"], "name": x["name"]}, x["path"])
                over -= x["size"]
        return True

    async def serve(self, request, r, img: Image):
        from fastapi.responses import FileResponse, Response, StreamingResponse

        key = f"{img.distro}/{img.file}"
        base = {"ETag": f'"{img.sha256}"', "X-Alloy-SHA256": img.sha256, "Accept-Ranges": "bytes"}
        row = self.cached_image(r, img)
        if row is not None:
            self.touch(r, key, row)
            return FileResponse(self.local(r, key), media_type=MEDIA_TYPE, filename=img.file,
                                headers={**base, "X-Alloy-Cache": "hit", "Cache-Control": "public, max-age=86400"})
        # Until the copy here is complete, nothing on the way may keep one either.
        base["Cache-Control"] = "no-store"

        def upstream():
            return Response(status_code=302, headers={"Location": img.url, "X-Alloy-Cache": "redirect",
                                                      "X-Alloy-SHA256": img.sha256, "Cache-Control": "no-store"})

        if time.monotonic() - self.bad.get(img.sha256, -BAD_SECONDS) < BAD_SECONDS:
            raise UpstreamError(f"{img.file} from {host(img.url)} did not match its published SHA-256")
        where = (r["id"], key)
        d = self.downloads.get(where)
        if d is None:
            status, size = await self.probe(img.url)
            if status != 200:
                raise NotFound(f"{host(img.url)} no longer has {img.file}; try {img.edition}/latest.iso")
            if not size or size > self.settings(r)["max_file"]:
                return upstream()
            d = self.downloads.get(where)  # another request may have started it meanwhile
        # No await from here to where the download is registered.
        head = request.method == "HEAD"
        if d is None and not head:
            own = self.partial(r, img)
            if len(self.downloads) >= self.cfg.iso.max_downloads or not self.make_room(size, own):
                log.info("no room for %s right now; redirecting", img.file)
                return upstream()
            d = self.downloads[where] = Download(self, r, key, img, size, own)
            d.task = asyncio.create_task(d.run())
        size = d.size if d else size
        span = None
        if request.headers.get("if-range") in (None, base["ETag"]):
            try:
                span = parse_range(request.headers.get("range"), size)
            except ValueError:
                return Response(status_code=416, headers={**base, "Content-Range": f"bytes */{size}"})
        first, last = span or (0, size - 1)
        h = {**base, "X-Alloy-Cache": "miss", "Content-Length": str(last - first + 1),
             "Content-Disposition": f"attachment; filename*=UTF-8''{quote(img.file)}"}
        if span:
            h["Content-Range"] = f"bytes {first}-{last}/{size}"
        code = 206 if span else 200
        if head:
            return Response(status_code=code, headers=h, media_type=MEDIA_TYPE)
        await d.answered.wait()
        if d.error is not None:
            raise d.error
        if first > max(d.have, d.left) + AHEAD:
            return upstream()
        f = open(self.local(r, key) if d.done else d.partial, "rb", buffering=0)
        return StreamingResponse(d.read(f, first, last), status_code=code, media_type=MEDIA_TYPE, headers=h)

    # --- pages -------------------------------------------------------------------------------

    def describe(self, r, img: Image) -> dict:
        base = f"{self.cfg.public_url}/iso/{quote(r['name'])}/{img.distro}/{quote(img.file)}"
        row = self.cached_image(r, img)
        size = row["size"] if row is not None else self.probes.get(img.url, (0, 0, None))[2]
        return {"distro": img.distro, "edition": img.edition, "arch": img.arch, "version": img.version, "file": img.file,
                "size": size, "sha256": img.sha256, "url": base, "upstream_url": img.url or None, "cached": row is not None}

    def cached_images(self, r) -> list[dict]:
        out = []
        for c in self.repo.db.connect().execute(
                "SELECT path, size, etag, last_access FROM proxy_cache WHERE repository_id=? AND path NOT LIKE 'meta/%'",
                (r["id"],)):
            distro, _, file = c["path"].partition("/")
            p = SOURCES[distro].parse(file) if distro in SOURCES else None
            if p:
                out.append({"distro": distro, "title": SOURCES[distro].title, "version": p[2], "file": file,
                            "size": c["size"], "sha256": (c["etag"] or "").removeprefix("sha256:"),
                            "last_access": c["last_access"], "href": browse_href(r, c["path"])})
        return sorted(sorted(out, key=lambda x: vkey(x["version"]), reverse=True), key=lambda x: x["title"])

    def in_progress(self, r) -> list[dict]:
        return [{"file": d.img.file, "have": d.have, "size": d.size} for d in self.downloads.values() if d.r["id"] == r["id"]]


def check_config(config: dict, cfg) -> None:
    """Refuses mistakes in a new repository's `allow` (distributions) and `mirrors` (mirror name -> base URL)."""

    for given, known, what in ((config.get("allow") or [], SOURCES, "distribution"),
                               (config.get("mirrors") or {}, MIRRORS, "mirror")):
        for x in given:
            if x not in known:
                raise AlloyError(f"unknown {what} {x!r}; there is {', '.join(known)}")
    allow = AllowList(cfg.proxy_allow_private)
    for name, url in (config.get("mirrors") or {}).items():
        if not re.match(r"^https?://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$", str(url)):
            raise AlloyError(f"mirror {name} needs a URL like https://host/path")
        why = refused_url(url, allow)
        if why:
            raise AlloyError(why)


def upstream_hosts(config: dict) -> list[str]:
    """The hosts a repository with this config asks, for the pages that list upstreams."""
    allow, mirrors = config.get("allow"), config.get("mirrors") or {}
    return list(dict.fromkeys(host(mirrors.get(k, v)) for s in SOURCES.values() if not allow or s.name in allow
                              for k, v in s.upstreams.items()))


def browse_href(r, path: str) -> str:
    """Where a cached path is downloaded from (for /browse/)."""
    base = f"/iso/{quote(r['name'])}/"
    return base if path.startswith("meta/") else base + quote(path)
