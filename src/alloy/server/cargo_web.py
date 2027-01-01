"""HTTP routes for Cargo repositories: /cargo/<repo>/ (sparse index, downloads, cargo's web API) and its page."""

from __future__ import annotations

import asyncio
import hashlib
import json
import tempfile
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from . import browse, traffic
from .cachecontrol import allow_shared, is_shareable
from .cargo import CargoProxy, check_name, check_version, index_name, is_index_path, PublishError
from .service import AlloyError, Forbidden, NotFound


class AuthNeeded(AlloyError):
    """cargo asks for config.json without a token first; this 401 makes it ask again with one."""
    status = 401


def register(app: FastAPI, templates, repo, cfg, proxy: CargoProxy, access, token_from, serve_blob, client_ip) -> None:
    """access(request) -> what it may read (alloy.server.access.Access); the other helpers are create_app's."""

    def find(name: str):
        return repo.db.connect().execute("SELECT * FROM repositories WHERE name=? AND format='cargo'", (name,)).fetchone()

    def members(r, ids=None) -> list:
        return browse.group_members(repo.db.connect(), r, ids)

    def private(r) -> bool:
        """Does cargo have to send a token? A group with one private member needs it too: left to itself cargo
        would ask without one, the private member would be skipped and a public crate of the same name used."""
        return not is_shareable(repo.db.connect(), r)

    def registry(name: str, request: Request):
        """The repository, for cargo itself: a group only with access to every member (see private())."""
        r, ids = find(name), access(request).ids
        if r is not None and r["id"] in ids and (r["type"] != "group" or all(m["id"] in ids for m in members(r))):
            allow_shared(request, is_shareable(repo.db.connect(), r))
            traffic.answering(r)
            return r
        # The same answer for a private repository and one that doesn't exist. 401 also for a valid token without
        # access: cargo then says the token was rejected and lets `cargo login` replace it (after a 404 it can't).
        if token_from(request.headers.get("authorization")) is None:
            raise AuthNeeded(f"no public Cargo repository {name}; a private one needs an Alloy token: cargo login")
        raise AuthNeeded(f"no Cargo repository {name} that this token may read")

    def writer(request: Request):
        who = token_from(request.headers.get("authorization"))
        if who is None:
            raise Forbidden("missing or invalid Alloy token; run cargo login --registry <name>")
        return who

    @app.exception_handler(AuthNeeded)
    async def auth_needed(request: Request, exc: AuthNeeded):
        return JSONResponse({"error": str(exc), "errors": [{"detail": str(exc)}]}, status_code=401,
                            headers={"WWW-Authenticate": f'Cargo login_url="{cfg.public_url}/account"'})

    async def answering(request: Request, r, name: str):
        """The repository that has the crate (r, or the member of a group), if the request may read the crate there."""
        m = await owner(r, name) if r["type"] == "group" else r
        traffic.answering(m)
        access(request).check(m, name, f"no crate {name} in {m['name']}")
        return m

    async def index(r, name: str) -> tuple[bytes, str | None]:
        """(index file, cache note) from r, which is no group: see answering()."""
        if r["type"] == "hosted":
            body = await asyncio.to_thread(repo.cargo.index, r, name)
            if body is None:
                raise NotFound(f"no crate {name} in {r['name']}")
            return body, None
        if r["type"] == "proxy":
            return await proxy.index(r, name)
        raise NotFound(f"no crate {name} in {r['name']}")

    async def owner(r, name: str):
        """The group member that answers for a crate. A member that can't be reached stops the search: going on
        could hand out another member's crate of the same name."""
        for m in members(r):
            traffic.answering(m)
            if m["type"] == "hosted":
                if await asyncio.to_thread(repo.cargo.claims, m, name):
                    return m
                continue
            try:
                await proxy.index(m, name)
                return m
            except NotFound:
                continue
        raise NotFound(f"no crate {name} in any member of {r['name']}")

    async def search(may_read, r, text: str, size: int) -> dict:
        found, total, seen = [], 0, set()
        for m in members(r) if r["type"] == "group" else [r]:
            if m["type"] == "hosted":
                hits = [{"name": x["name"], "max_version": x["latest"], "description": x["description"]}
                        for x in await asyncio.to_thread(repo.cargo.search, m["id"], text)]
                n = len(hits)
            else:
                hits, n = await proxy.search(m, text, size)
            # a crate hidden from this request still keeps later members' crates of its name out, as in the index
            new = [h for h in hits if h["name"] not in seen and may_read(m, h["name"])]
            seen |= {h["name"] for h in hits}
            found += new
            total += n - (len(hits) - len(new))
        return {"crates": found[:size], "meta": {"total": total}}

    @app.get("/cargo/{repository}/", response_class=HTMLResponse)
    @app.get("/cargo/{repository}", response_class=HTMLResponse)
    def cargo_page(request: Request, repository: str):
        r, ids = find(repository), access(request).full
        if r is None or r["id"] not in ids:
            raise NotFound(f"no Cargo repository {repository}")
        s = proxy.settings(r)
        shown = [{"name": m["name"], "type": m["type"], "upstream": json.loads(m["config"] or "{}").get("upstream")}
                 for m in members(r, ids)] if r["type"] == "group" else []
        return templates.TemplateResponse(request, "cargo.html", {
            "r": dict(r), "members": shown, "upstream": s["upstream"], "needs_token": private(r),
            "crates": repo.cargo.summary(r["id"]) if r["type"] == "hosted" else [],
            "cached": proxy.cached_crates(r) if r["type"] == "proxy" else []})

    @app.get("/cargo/{repository}/{path:path}")
    async def cargo_get(request: Request, repository: str, path: str):
        if path == "me":  # where `cargo login` sends people for a token
            return RedirectResponse("/account", status_code=302)
        r = registry(repository, request)
        scope = "private" if private(r) else "public"
        if path == "config.json":
            base = f"{cfg.public_url}/cargo/{quote(r['name'])}"
            conf = {"dl": f"{base}/crates", "api": base}
            if scope == "private":
                conf["auth-required"] = True
            return JSONResponse(conf, headers={"Cache-Control": f"{scope}, no-cache"})
        if is_index_path(path):
            body, note = await index(await answering(request, r, index_name(path)), index_name(path))
            etag = '"' + hashlib.sha256(body).hexdigest()[:32] + '"'
            h = {"ETag": etag, "Cache-Control": f"{scope}, no-cache"}  # cargo publish waits for its version here
            if note:
                h["X-Alloy-Cache"] = note
            asked = [t.strip().removeprefix("W/") for t in request.headers.get("if-none-match", "").split(",")]
            if etag in asked:
                return Response(status_code=304, headers=h)
            return Response(body, media_type="text/plain; charset=utf-8", headers=h)
        parts = path.split("/")
        if len(parts) == 4 and parts[0] == "crates" and parts[3] == "download":
            name, version = check_name(parts[1]), check_version(parts[2])
            traffic.downloading()
            m = await answering(request, r, name)
            cc = f"{scope}, max-age=31536000, immutable"
            if m["type"] == "proxy":
                return await proxy.crate(m, name, version, cc)
            row = repo.cargo.crate(m, name, version)
            return await asyncio.to_thread(serve_blob, row["sha256"], "application/gzip",
                                           {"Cache-Control": cc, "X-Alloy-SHA256": row["sha256"]},
                                           f"{row['name']}-{row['version']}.crate")
        if path == "api/v1/crates":
            q = request.query_params
            size = int(q["per_page"]) if q.get("per_page", "").isdecimal() else 10
            return await search(access(request).may_read, r, q.get("q", "")[:200], max(1, min(size, 100)))
        if path.startswith("api/v1/crates/") and path.endswith("/owners"):
            raise no_owners(r)
        raise NotFound(f"no {path}")

    def no_owners(r) -> AlloyError:
        return PublishError("Alloy has no owners per crate: who may publish is set by the repository's owner, members "
                            f"and tokens ({cfg.public_url}/cargo/{quote(r['name'])}/)")

    @app.put("/cargo/{repository}/api/v1/crates/new")
    async def cargo_publish(request: Request, repository: str):
        who = writer(request)
        r = registry(repository, request)
        limit = cfg.max_upload_bytes
        length = request.headers.get("content-length", "")
        if length.isdecimal() and int(length) > limit:
            raise PublishError(f"the crate is too large (at most {limit} bytes)")
        with tempfile.TemporaryFile() as f:
            size = 0
            async for chunk in request.stream():
                size += len(chunk)
                if size > limit:
                    raise PublishError(f"the crate is too large (at most {limit} bytes)")
                f.write(chunk)
            f.seek(0)
            return await asyncio.to_thread(repo.cargo.publish, who, r["name"], f, size, client_ip(request))

    async def set_yanked(request: Request, repository: str, name: str, version: str, yanked: bool):
        who = writer(request)
        r = registry(repository, request)
        await asyncio.to_thread(repo.cargo.yank, who, r["name"], check_name(name), check_version(version), yanked,
                                client_ip(request))
        return {"ok": True}

    @app.delete("/cargo/{repository}/api/v1/crates/{name}/{version}/yank")
    async def cargo_yank(request: Request, repository: str, name: str, version: str):
        return await set_yanked(request, repository, name, version, True)

    @app.put("/cargo/{repository}/api/v1/crates/{name}/{version}/unyank")
    async def cargo_unyank(request: Request, repository: str, name: str, version: str):
        return await set_yanked(request, repository, name, version, False)

    @app.put("/cargo/{repository}/api/v1/crates/{name}/owners")
    @app.delete("/cargo/{repository}/api/v1/crates/{name}/owners")
    async def cargo_owners(request: Request, repository: str, name: str):
        writer(request)
        raise no_owners(registry(repository, request))

    @app.delete("/v1/cargo/{repository}/crates/{name}/versions/{version}")
    def cargo_remove(request: Request, repository: str, name: str, version: str):
        who = writer(request)
        repo.cargo.remove(who, repository, check_name(name), check_version(version), client_ip(request))
        return {"removed": f"{name}@{version}"}
