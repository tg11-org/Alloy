"""Go module proxy: a pull-through cache in front of proxy.golang.org and the checksum database sum.golang.org.

    export GOPROXY=https://alloy.tg11.org/go/<repo>

Paths under /go/<repo>/ (the GOPROXY protocol, https://go.dev/ref/mod#goproxy-protocol). In module paths and versions a
capital letter is written as `!` and the small one:

* `<module>/@v/list` and `<module>/@latest`: kept for `metadata_ttl`, served stale if the upstream is down.
* `<module>/@v/<version>.info|.mod|.zip`: a version never changes, so these are kept until pruned. `.info` also takes a
  branch or commit (`go get example.com/m@main`); that answer is kept like a list.
* `sumdb/sum.golang.org/...`: the checksum database, so a machine that only reaches Alloy can still check new modules.

Nothing here has to be trusted: go checks every .mod and .zip against go.sum, or against the checksum database, whose
answers are signed with a key built into go. Files pass through unchanged. Toolchains (`golang.org/toolchain`) are
modules too, so `GOTOOLCHAIN` downloads work.
"""

from __future__ import annotations

import re
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, Response

from .cachecontrol import is_shareable
from .nuget_web import AuthNeeded  # answered with a 401 that asks for Basic credentials
from .proxycache import CachedProxy
from .service import NotFound
from .traffic import downloading

DEFAULT_UPSTREAM = "https://proxy.golang.org"
SUMDBS = {"sum.golang.org": "https://sum.golang.org"}

ELEMENT_RE = re.compile(r"^(?:[a-z0-9._~-]|![a-z])+$")
VERSION_RE = re.compile(r"^(?:[a-z0-9._~+-]|![a-z])+$")
_ID = r"(?:[0-9a-z.-]|![a-z])+"
FIXED_RE = re.compile(rf"^v[0-9]+\.[0-9]+\.[0-9]+(?:-{_ID})?(?:\+incompatible)?$")  # not a branch or commit
SUM_FIXED_RE = re.compile(r"^tile/[0-9]{1,2}/(?:data|[0-9]{1,2})/(?:x[0-9]{3}/)*[0-9]{3}(?:\.p/[0-9]{1,3})?$")
TYPES = {"info": "application/json", "mod": "text/plain; charset=utf-8", "zip": "application/zip"}
TEXT = "text/plain; charset=utf-8"


def check_module(path: str) -> str:
    """An escaped module path, as it stands in URLs."""
    parts = path.split("/")
    if len(path) > 500 or "." not in parts[0] or not all(
            ELEMENT_RE.match(p) and p[0] != "." and p[-1] != "." and len(p) <= 200 for p in parts):
        raise NotFound(f"not a module path: {path}")
    return path


def check_version(version: str) -> str:
    if not VERSION_RE.match(version) or len(version) > 200 or version[0] == ".":
        raise NotFound(f"not a version: {version}")
    return version


def unescape(s: str) -> str:
    return re.sub(r"!([a-z])", lambda m: m[1].upper(), s)


class GoProxy(CachedProxy):
    fmt = "go"
    agent = "go module proxy"

    def settings(self, r) -> dict:
        rc = self.rc(r)
        return {"upstream": rc.get("upstream", DEFAULT_UPSTREAM).rstrip("/"),
                "ttl": int(rc.get("metadata_ttl", 0)) or self.cfg.proxy_metadata_ttl,
                "max_file": int(rc.get("max_file_bytes", 0)) or self.cfg.go_max_file_bytes}

    async def _small(self, r, key: str, url: str, ttl: float | None, ctype: str, scope: str):
        body, note = await self.small(r, key, url, ttl, ctype)
        cc = "max-age=31536000, immutable" if ttl is None else "no-cache"
        return Response(body, media_type=ctype, headers={"X-Alloy-Cache": note, "Cache-Control": f"{scope}, {cc}"})

    async def get(self, r, path: str, scope: str, check):
        """The answer to a GOPROXY request. check(module) raises if the request may not read that module."""
        if path.startswith("sumdb/"):
            return await self.sumdb(r, path, scope, check)
        s = self.settings(r)
        url = f"{s['upstream']}/{quote(path, safe='/!@+')}"
        if path.endswith("/@latest"):
            check(unescape(check_module(path[: -len("/@latest")])))
            return await self._small(r, path, url, s["ttl"], TYPES["info"], scope)
        module, sep, name = path.partition("/@v/")
        if not sep:
            raise NotFound(f"no {path}")
        check(unescape(check_module(module)))
        if name == "list":
            return await self._small(r, path, url, s["ttl"], TEXT, scope)
        version, _, kind = name.rpartition(".")
        if kind not in TYPES or not version:
            raise NotFound(f"no {path}")
        fixed = bool(FIXED_RE.match(check_version(version)))
        if not fixed and kind != "info":
            raise NotFound(f"{unescape(version)} is not a full version; ask for its .info first")
        if kind == "zip":
            downloading()
            return await self.file(r, path, url, None, TYPES[kind], s["max_file"], f"{scope}, max-age=31536000, immutable")
        return await self._small(r, path, url, None if fixed else s["ttl"], TYPES[kind], scope)

    async def sumdb(self, r, path: str, scope: str, check):
        db, _, rest = path[len("sumdb/"):].partition("/")
        if db not in SUMDBS:
            raise NotFound(f"no checksum database {db} here")  # go then asks it directly
        if rest == "supported":
            return Response(b"", media_type=TEXT, headers={"Cache-Control": f"{scope}, max-age=3600"})
        ttl = None
        if rest == "latest":
            ttl = self.settings(r)["ttl"]
        elif rest.startswith("lookup/"):
            module, _, version = rest[len("lookup/"):].partition("@")
            check(unescape(check_module(module)))
            if not FIXED_RE.match(check_version(version)):
                raise NotFound(f"not a full version: {version}")
        elif not SUM_FIXED_RE.match(rest):
            raise NotFound(f"no {path}")
        ctype = "application/octet-stream" if rest.startswith("tile/") else TEXT
        return await self._small(r, path, f"{SUMDBS[db]}/{quote(rest, safe='/!@+')}", ttl, ctype, scope)

    def cached_modules(self, r) -> list[dict]:
        """Modules whose source is in the cache, with their versions, newest download first."""
        out: dict[str, dict] = {}
        for x in self.repo.db.connect().execute(
                "SELECT path, size FROM proxy_cache WHERE repository_id=? AND path LIKE '%/@v/%.zip'"
                " ORDER BY fetched DESC", (r["id"],)):
            module, _, name = x["path"].partition("/@v/")
            m = out.setdefault(module, {"name": unescape(module), "versions": [], "size": 0})
            m["versions"].append(unescape(name[: -len(".zip")]))
            m["size"] += x["size"]
        return list(out.values())


def register(app: FastAPI, templates, repo, proxy: GoProxy, access, find_repo) -> None:
    @app.get("/go/{repository}/", response_class=HTMLResponse)
    @app.get("/go/{repository}", response_class=HTMLResponse)
    def go_page(request: Request, repository: str):
        r = find_repo(request, repository, "go", "Go", page=True)
        s = proxy.settings(r)
        return templates.TemplateResponse(request, "go.html", {
            "r": dict(r), "upstream": s["upstream"], "max_file_bytes": s["max_file"],
            "needs_token": not is_shareable(repo.db.connect(), r), "modules": proxy.cached_modules(r)})

    @app.get("/go/{repository}/{path:path}")
    async def go_get(request: Request, repository: str, path: str):
        try:
            r = find_repo(request, repository, "go", "Go")
        except NotFound:  # the same answer for a private repository; go would take a 404 for a missing module
            raise AuthNeeded(f"no Go repository {repository} that you may read; a private one needs an Alloy token") from None
        scope = "public" if is_shareable(repo.db.connect(), r) else "private"
        return await proxy.get(r, path, scope, lambda module: access(request).check(r, module))
