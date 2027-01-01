"""Maven repository proxy: a pull-through cache in front of Maven Central (or another Maven 2 repository), for Maven,
Gradle, sbt and everything else that reads the Maven repository layout.

    https://alloy.tg11.org/maven/<repo>/<group/as/dirs>/<artifact>/<version>/<file>

* Files of a release version never change, so they are kept until pruned.
* `maven-metadata.xml` (which versions exist) and the files of a -SNAPSHOT version are kept for `metadata_ttl` and
  served stale if the upstream is down. Their checksums are worked out from the copy Alloy has, so the two always fit.
* A file is checked against the SHA-1 the upstream sends with it (Central: `X-Checksum-SHA1`), and a wrong one ends as
  a broken download: Gradle doesn't check that itself. Upstreams without the header have a `.sha1` file next to it; a
  file that doesn't match that is passed on (some old ones are wrong) but not kept.
* A file that a release turned out not to have is remembered with the release's POM, and is "not found" while the
  upstream is down too: Gradle asks for the jar of every plugin marker, which has only a POM, and stops at a 502.

Directory listings and search indexes (`.index/`) are not served.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import mimetypes
import re
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response

from .contentguard import passive_type
from .apt import UpstreamError
from .cachecontrol import is_shareable
from .nuget_web import AuthNeeded  # answered with a 401 that asks for Basic credentials; Maven waits for one
from .proxycache import CachedProxy, safe_key
from .service import NotFound
from .traffic import downloading

DEFAULT_UPSTREAM = "https://repo1.maven.org/maven2"
CENTRAL = {DEFAULT_UPSTREAM, "https://repo.maven.apache.org/maven2",
           "https://maven-central.storage-download.googleapis.com/maven2"}  # Central's two addresses, Google's mirror
METADATA = "maven-metadata.xml"
CATALOG = "archetype-catalog.xml"  # at the top, for `mvn archetype:generate`
SUMS = ("sha1", "md5", "sha256", "sha512")
SNAPSHOT = "-SNAPSHOT"
MAX_MISSING = 100  # names remembered per release; anybody can ask for any name
SHA1_RE = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{40}(?![0-9a-fA-F])")
TYPES = {"pom": "text/xml", "xml": "text/xml", "jar": "application/java-archive", "war": "application/java-archive",
         "aar": "application/java-archive", "module": "application/json", "asc": "text/plain",
         **{s: "text/plain" for s in SUMS}}


def content_type(name: str) -> str:
    """By file name. Maven and Gradle don't look at it; a browser shows text and downloads the rest."""
    ext = name.rpartition(".")[2].lower()
    return passive_type(TYPES.get(ext) or mimetypes.guess_type("x." + ext)[0])


def split_sum(path: str) -> tuple[str, str | None]:
    """'a/b.jar.sha1' -> ('a/b.jar', 'sha1'); no checksum file -> (path, None)."""
    base, _, ext = path.rpartition(".")
    return (base, ext) if base and ext in SUMS else (path, None)


class Coordinates:
    """What a path in the repository is. NotFound for paths that no Maven repository serves as a file."""

    def __init__(self, path: str):
        parts = path.split("/")
        if len(path) > 1000 or not safe_key(path) or any(p[0] == "." or len(p) > 240 for p in parts):
            raise NotFound(f"no {path}")
        base = split_sum(path)[0].split("/")[-1]
        dirs = parts[:-1]
        self.metadata = base == METADATA or (base == CATALOG and not dirs)
        self.name = parts[-1]
        self.version = None
        self.pom = None  # of a release, where the files it doesn't have are remembered
        if self.metadata:
            if len(dirs) > 2 and dirs[-1].endswith(SNAPSHOT):
                self.version = dirs.pop()
        elif len(dirs) >= 3:
            self.version = dirs.pop()
            if not self.version.endswith(SNAPSHOT):
                self.pom = f"{'/'.join(dirs)}/{self.version}/{dirs[-1]}-{self.version}.pom"
        if self.version is None and not self.metadata or base.startswith(METADATA + "."):  # its .asc would change too
            raise NotFound(f"no {path}; files are at <group>/<artifact>/<version>/<file>")
        # The metadata of a group (its plugins) reads as an artifact named like the group's last part.
        self.package = ".".join(dirs[:-1]) + "/" + dirs[-1] if len(dirs) > 1 else "/".join(dirs)
        # In a snapshot version, files that carry a time stamp instead of "SNAPSHOT" don't change.
        self.changes = self.metadata or (self.version.endswith(SNAPSHOT) and SNAPSHOT in base)


class MavenProxy(CachedProxy):
    fmt = "maven"
    agent = "maven proxy"

    def settings(self, r) -> dict:
        rc = self.rc(r)
        return {"upstream": rc.get("upstream", DEFAULT_UPSTREAM).rstrip("/"),
                "ttl": int(rc.get("metadata_ttl", 0)) or self.cfg.proxy_metadata_ttl,
                "max_file": int(rc.get("max_file_bytes", 0)) or self.cfg.maven_max_file_bytes}

    def not_a_file(self, resp, key: str) -> Exception | None:
        # Central answers a directory with a redirect to its listing. Kept as a file, that would stand where the
        # directory for the real files has to go.
        html = resp.headers.get("content-type", "").startswith("text/html") and not key.endswith((".html", ".htm"))
        return NotFound(f"{key} is not a file") if html or resp.url.path.endswith("/") else None

    async def get(self, r, path: str, c: Coordinates, scope: str):
        try:
            return await self.fetch(r, path, c, scope)
        except NotFound:
            self.remember_missing(r, c)
            raise
        except UpstreamError:
            if c.name in self.missing(r, c):
                raise NotFound(f"upstream has no {path}") from None
            raise

    def missing(self, r, c: Coordinates) -> list[str]:
        """Names the upstream said this release doesn't have. Releases don't change, so that stays true."""
        row = self.cached(r, c.pom) if c.pom else None
        return json.loads(row["headers"] or "{}").get("missing", []) if row is not None else []

    def remember_missing(self, r, c: Coordinates) -> None:
        """Only for releases whose POM is kept: before that, the release may just not be out yet."""
        if c.pom is None or self.cached(r, c.pom) is None:
            return
        names = self.missing(r, c)
        if c.name in names or len(names) >= MAX_MISSING:
            return
        with self.repo.db.connect() as conn:
            conn.execute("UPDATE proxy_cache SET headers=? WHERE repository_id=? AND path=?",
                         (json.dumps({"missing": [*names, c.name]}), r["id"], c.pom))

    async def fetch(self, r, path: str, c: Coordinates, scope: str):
        s = self.settings(r)
        base, sum_ = split_sum(path)
        url = lambda p: f"{s['upstream']}/{quote(p)}"  # noqa: E731
        ttl = s["ttl"] if c.changes else None
        cc = f"{scope}, no-cache" if c.changes else f"{scope}, max-age=31536000, immutable"

        def answer(body: bytes, note: str):
            return Response(body, media_type=content_type(path), headers={"X-Alloy-Cache": note, "Cache-Control": cc})

        if c.metadata:
            body, note = await self.small(r, base, url(base), ttl, "text/xml")
            return answer(hashlib.new(sum_, body).hexdigest().encode() if sum_ else body, note)
        if sum_ and c.changes and self.cached(r, base) is not None:
            return answer((await asyncio.to_thread(self.digest, r, base, sum_)).encode(), "hit")
        if sum_ or path.endswith(".asc"):
            return answer(*await self.small(r, path, url(path), ttl, "text/plain", 1024**2))

        async def check(resp):
            sha1 = resp.headers.get("x-checksum-sha1", "").strip().lower()
            if SHA1_RE.fullmatch(sha1):
                if not c.changes:
                    self.store_bytes(r, path + ".sha1", sha1.encode(), ctype="text/plain")
                return {"want_digest": ("sha1", sha1)}, {"X-Checksum-SHA1": sha1}
            if c.changes:
                return {}, {}
            try:
                body, _ = await self.small(r, path + ".sha1", url(path + ".sha1"), None, "text/plain", 1024**2)
            except (NotFound, UpstreamError):
                return {}, {}
            m = SHA1_RE.search(body.decode("latin-1"))
            return ({"keep_if": ("sha1", m[0].lower())} if m else {}), {}

        out = await self.file(r, path, url(path), ttl, content_type(path), s["max_file"], cc, check)
        if out.headers.get("x-alloy-cache") == "hit" and not c.changes and self.cached(r, path + ".sha1") is not None:
            m = SHA1_RE.search(self.local(r, path + ".sha1").read_text("latin-1"))
            if m:  # saves Maven the request for the .sha1 file
                out.headers["X-Checksum-SHA1"] = m[0].lower()
        return out

    def digest(self, r, key: str, algorithm: str) -> str:
        h = hashlib.new(algorithm)
        with self.local(r, key).open("rb") as f:
            while chunk := f.read(1024 * 1024):
                h.update(chunk)
        return h.hexdigest()

    def cached_artifacts(self, r) -> list[dict]:
        """Artifacts with files in the cache and their versions, newest download first."""
        out: dict[str, dict] = {}
        for x in self.repo.db.connect().execute(
                "SELECT path, size FROM proxy_cache WHERE repository_id=? ORDER BY fetched DESC", (r["id"],)):
            parts = x["path"].split("/")
            if len(parts) < 4 or split_sum(parts[-1])[0] == METADATA:
                continue
            name = ".".join(parts[:-3]) + ":" + parts[-3]
            a = out.setdefault(name, {"name": name, "versions": [], "size": 0})
            if parts[-2] not in a["versions"]:
                a["versions"].append(parts[-2])
            a["size"] += x["size"]
        return list(out.values())


def register(app: FastAPI, templates, repo, proxy: MavenProxy, access, find_repo) -> None:
    @app.get("/maven/{repository}/", response_class=HTMLResponse)
    @app.get("/maven/{repository}", response_class=HTMLResponse)
    def maven_page(request: Request, repository: str):
        r = find_repo(request, repository, "maven", "Maven", page=True)
        s = proxy.settings(r)
        return templates.TemplateResponse(request, "maven.html", {
            "r": dict(r), "upstream": s["upstream"], "max_file_bytes": s["max_file"],
            "central": s["upstream"] in CENTRAL,
            "needs_token": not is_shareable(repo.db.connect(), r), "artifacts": proxy.cached_artifacts(r)})

    @app.get("/maven/{repository}/{path:path}")
    async def maven_get(request: Request, repository: str, path: str):
        try:
            r = find_repo(request, repository, "maven", "Maven")
        except NotFound:  # the same answer for a private repository and one that doesn't exist
            raise AuthNeeded(f"no Maven repository {repository} that you may read; a private one needs an Alloy token"
                             " as password") from None
        c = Coordinates(path)
        access(request).check(r, c.package)
        if not c.metadata and split_sum(path)[1] is None and not path.endswith((".pom", ".asc", ".module")):
            downloading()
        return await proxy.get(r, path, c, "public" if is_shareable(repo.db.connect(), r) else "private")
