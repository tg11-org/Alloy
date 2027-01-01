"""HTTP routes for NuGet repositories: /nuget/<repo>/v3/ (JSON), /nuget/<repo>/v2/ (OData, for Chocolatey), push,
and the repository's page."""

from __future__ import annotations

import asyncio
import json
import logging
import re
import tempfile
from urllib.parse import quote, urlencode

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse, Response

from .. import metadata as md
from . import browse, traffic
from . import nuget_feed as feed
from .apt import UpstreamError
from .cachecontrol import allow_shared, is_shareable
from .nuget import NugetProxy, PushError, check_id, check_version
from .service import AlloyError, NotFound

log = logging.getLogger("alloy.nuget")

PAGE = 100            # entries in one V2 answer; the rest behind a next link
MAX_TAKE = 1000       # V3 search
MAX_MEMBER_PAGES = 10  # V2 pages read from one group member to fill one answer
CALL_RE = re.compile(r"(Packages|Search|FindPackagesById)(?:\((.*)\))?(/\$count)?/?", re.S)
ARG_RE = re.compile(r"\s*(\w+)\s*=\s*('(?:[^']|'')*'|[\w.]+)\s*(?:,|$)", re.A)


class AuthNeeded(AlloyError):
    """NuGet clients ask without credentials first; this 401 makes them send some."""
    status = 401


class BadQuery(AlloyError):
    status = 400


def unquoted(s: str) -> str:
    s = s.strip()
    return s[1:-1].replace("''", "'") if len(s) >= 2 and s[0] == s[-1] == "'" else s


def number(s, default: int, most: int) -> int:
    return min(int(s), most) if str(s or "").isdecimal() and len(str(s)) < 10 else default


def register(app: FastAPI, templates, repo, cfg, proxy: NugetProxy, access, token_from, serve_blob, client_ip) -> None:
    """access(request) -> what it may read (alloy.server.access.Access); the other helpers are create_app's."""

    def find(name: str):
        return repo.db.connect().execute("SELECT * FROM repositories WHERE name=? AND format='nuget'", (name,)).fetchone()

    def members(r, ids=None) -> list:
        return browse.group_members(repo.db.connect(), r, ids)

    def private(r) -> bool:
        """A group with one private member counts: without a token that member would be skipped, and a public
        package of the same id used instead."""
        return not is_shareable(repo.db.connect(), r)

    def feed_repo(name: str, request: Request):
        """The repository, for a NuGet client: a group only with access to every member (see private())."""
        r, ids = find(name), access(request).ids
        if r is not None and r["id"] in ids and (r["type"] != "group" or all(m["id"] in ids for m in members(r))):
            allow_shared(request, is_shareable(repo.db.connect(), r))
            traffic.answering(r)
            return r
        # The same answer for a private repository and one that doesn't exist.
        raise AuthNeeded(f"no NuGet repository {name} that you may read; a private one needs an Alloy token as password")

    def writer(request: Request):
        key = request.headers.get("x-nuget-apikey")
        who = token_from(key.strip() if key else None) or token_from(request.headers.get("authorization"))
        if who is None:
            if key:
                raise PushForbidden("the API key is not a valid Alloy token")
            raise AuthNeeded("pushing needs an Alloy token: --api-key alloy_...")
        return who

    class PushForbidden(AlloyError):
        status = 403

    @app.exception_handler(AuthNeeded)
    async def auth_needed(request: Request, exc: AuthNeeded):
        return JSONResponse({"error": str(exc)}, status_code=401, headers={"WWW-Authenticate": 'Basic realm="Alloy"'})

    def base_url(r) -> str:
        return f"{cfg.public_url}/nuget/{quote(r['name'])}"

    # --- packages, whatever the repository's type ------------------------------------------------

    # `a` in these functions is the request's Access.

    async def owner(a, r, name: str):
        """The member of a group that answers for a package id (r itself if it is no group). A member that can't be
        reached stops the search: going on could hand out another member's package of the same id. NotFound if the
        request may not read the package there."""
        m = await holder(r, name)
        if not a.may_read(m, name):
            raise NotFound(f"no package {name} in {r['name']}")
        return m

    async def holder(r, name: str):
        check_id(name)
        if r["type"] != "group":
            return r
        for m in members(r):
            traffic.answering(m)
            if m["type"] == "hosted":
                if await asyncio.to_thread(repo.nuget.claims, m, name):
                    return m
                continue
            try:
                await proxy.version_list(m, name)
                return m
            except NotFound:
                continue
        raise NotFound(f"no package {name} in any member of {r['name']}")

    async def versions(a, r, name: str) -> tuple[list[dict], str | None]:
        m = await owner(a, r, name)
        if m["type"] == "proxy":
            entries, note = await proxy.versions(m, name)
        else:
            entries, note = await asyncio.to_thread(repo.nuget.versions, m, name), None
        if not entries:
            raise NotFound(f"no package {name} in {r['name']}")
        return feed.flag(entries), note

    async def download(a, r, name: str, version: str) -> Response:
        traffic.downloading()
        name, version = check_id(name), check_version(version)
        m = await owner(a, r, name)
        cc = f"{'private' if private(r) else 'public'}, max-age=31536000, immutable"
        if m["type"] == "proxy":
            return await proxy.package(m, name, version, cc)
        row = repo.nuget.package(m, name, version)
        return await asyncio.to_thread(serve_blob, row["sha256"], "application/octet-stream",
                                       {"Cache-Control": cc, "X-Alloy-SHA256": row["sha256"]},
                                       f"{row['name']}.{row['norm_version']}.nupkg")

    async def merged(r, get):
        """[(member, get(member))] for the members of a group that answer, for search: what a member that is down
        would have added is left out. (Installing doesn't go this way.)"""
        out = []
        for m in members(r):
            try:
                out.append((m, await get(m)))
            except UpstreamError as e:
                log.warning("search in %s: %s left out: %s", r["name"], m["name"], e)
        return out

    def first_claims(r, found: list[tuple]) -> list[tuple]:
        """Drops a member's packages that an earlier member answers for, as far as is known without asking upstreams."""
        out, seen, hosted = [], set(), []
        for m, entries in found:
            keep = [e for e in entries if e["id"].lower() not in seen
                    and not any(repo.nuget.claims(h, e["id"]) for h in hosted)]
            seen |= {e["id"].lower() for e in entries}
            if m["type"] == "hosted":
                hosted.append(m)
            out.append((m, keep))
        return out

    # --- V3 --------------------------------------------------------------------------------------

    async def search(a, r, text: str, pre: bool, skip: int, take: int, ptype: str, level2: bool) -> tuple[list[dict], int]:
        if r["type"] == "group":
            found = await merged(r, lambda m: search(a, m, text, pre, 0, min(skip + take, MAX_TAKE), ptype, level2))
            total = sum(n for _, (_, n) in found)
            kept = await asyncio.to_thread(first_claims, r, [(m, h) for m, (h, _) in found])
            hits = [e for _, es in kept for e in es]
            return hits[skip:skip + take], total - sum(len(h) for _, (h, _) in found) + len(hits)
        if r["type"] == "hosted":
            def look():
                hits = []
                for entries in repo.nuget.all(r["id"]):
                    if not a.may_read(r, entries[0]["id"]):
                        continue
                    live = [e for e in entries if e["listed"] and (pre or not feed.prerelease(e["version"]))
                            and (level2 or not feed.semver2(e["version"]))]
                    if not live:
                        continue
                    e = live[-1]
                    if feed.matches(e, text) and (not ptype or ptype.lower() in [t.lower() for t in e["types"] or ["Dependency"]]):
                        e["all"] = [[x["version"], 0] for x in live]
                        hits.append(e)
                return hits
            hits = await asyncio.to_thread(look)
            return hits[skip:skip + take], len(hits)
        if proxy.settings(r)["v3"]:
            hits, total = await proxy.search_v3(r, text, pre, skip, take, ptype, level2)
            shown = [e for e in hits if a.may_read(r, e["id"])]
            return shown, total - (len(hits) - len(shown))
        params = {"searchTerm": feed.odata_str(text), "targetFramework": "''", "includePrerelease": str(pre).lower(),
                  "$filter": "IsAbsoluteLatestVersion" if pre else "IsLatestVersion", "$skip": str(skip), "$top": str(take),
                  "$inlinecount": "allpages", **({"semVerLevel": "2.0.0"} if level2 else {})}
        hits, more, n = await proxy.query_v2(r, "Search", params)
        total = n if n is not None else skip + len(hits) + bool(more)
        shown = [e for e in hits[:take] if a.may_read(r, e["id"])]
        return shown, total - (len(hits[:take]) - len(shown))

    async def v3(request: Request, a, r, path: str) -> Response:
        base, q = base_url(r), request.query_params
        headers = {"Cache-Control": f"{'private' if private(r) else 'public'}, no-cache"}

        def answer(doc, note: str | None = None) -> Response:
            return JSONResponse(doc, headers=headers | ({"X-Alloy-Cache": note} if note else {}))

        if path == "index.json":
            proxies = [m for m in (members(r) if r["type"] == "group" else [r]) if m["type"] == "proxy"]
            return answer(feed.service_index(base, r["type"] == "hosted", any(proxy.settings(m)["v3"] for m in proxies)))
        parts = path.split("/")
        if parts[0] == "flat" and len(parts) == 3 and parts[2] == "index.json":
            m = await owner(a, r, parts[1])
            if m["type"] == "proxy":
                found, note = await proxy.version_list(m, parts[1])
                return answer({"versions": found}, note)
            entries, _ = await versions(a, m, parts[1])
            return answer({"versions": [feed.normalize(e["version"]).lower() for e in entries]})
        if parts[0] == "flat" and len(parts) == 4:
            name, version, low = check_id(parts[1]), check_version(parts[2]), parts[3].lower()
            if low == f"{name}.{parts[2]}.nupkg".lower():
                return await download(a, r, name, version)
            if low == f"{name}.nuspec".lower():
                m = await owner(a, r, name)
                body = await proxy.nuspec(m, name, version) if m["type"] == "proxy" else \
                    repo.nuget.package(m, name, version)["nuspec"]
                # Someone else's XML on Alloy's own origin: a browser must not run a script hidden in it.
                return Response(body, media_type="application/xml", headers=headers | {
                    "Content-Security-Policy": "sandbox; default-src 'none'", "X-Content-Type-Options": "nosniff",
                    "Content-Disposition": f'attachment; filename="{name}.nuspec"'})
        if parts[0] == "registration" and len(parts) == 3 and parts[2].endswith(".json"):
            entries, note = await versions(a, r, parts[1])
            if parts[2] == "index.json":
                return answer(feed.registration(base, entries), note)
            e = proxy.pick(entries, check_version(parts[2][:-len(".json")]))
            if e is None:
                raise NotFound(f"no {parts[1]} {parts[2][:-len('.json')]}")
            return answer(feed.leaf(base, e), note)
        if path in ("search", "autocomplete"):
            pre, level2 = q.get("prerelease", "").lower() == "true", q.get("semVerLevel", "").startswith("2")
            if path == "autocomplete" and q.get("id"):
                entries, _ = await versions(a, r, q["id"])
                return answer({"data": [e["version"] for e in entries if e.get("listed", True)
                                        and (pre or not feed.prerelease(e["version"]))
                                        and (level2 or not feed.semver2(e["version"]))]})
            hits, total = await search(a, r, q.get("q", "")[:500], pre, number(q.get("skip"), 0, 100_000),
                                       number(q.get("take"), 20, MAX_TAKE), q.get("packageType", "")[:100], level2)
            if path == "autocomplete":
                return answer({"totalHits": total, "data": [e["id"] for e in hits]})
            return answer({"totalHits": total, "data": [feed.search_result(base, e) for e in hits]})
        if parts[0] == "vulnerabilities":
            sources = [m for m in (members(r) if r["type"] == "group" else [r]) if m["type"] == "proxy"]
            if path == "vulnerabilities/index.json":
                out = []
                for m in sources:
                    for i, x in enumerate(await proxy.vulnerabilities(m)):
                        out.append({**x, "@name": f"{m['name']}-{x.get('@name') or i}",
                                    "@id": f"{base}/v3/vulnerabilities/{quote(m['name'])}/{i}.json"})
                return answer(out)
            m = next((m for m in sources if len(parts) == 3 and m["name"] == parts[1]), None)
            if m is not None and re.fullmatch(r"[0-9]{1,4}\.json", parts[2]):
                return answer(await proxy.vulnerability_file(m, int(parts[2][:-5])))
        raise NotFound(f"no {path}")

    # --- V2 --------------------------------------------------------------------------------------

    async def rows(a, r, call: str, q: dict, tree, skip: int, take: int) -> tuple[list[dict], int | None, int | None]:
        """(entries, the $skip that continues after them or None at the end, total or None) of a V2 query that isn't
        about known package ids. $skip counts what the upstream counts, which may be more than what the filter leaves."""
        def mine(entries: list[dict]) -> list[dict]:
            return [e for e in entries if a.may_read(r, e["id"])]

        text, pre, level2 = q["term"], q["pre"], q["level2"]
        if r["type"] == "group":
            async def member(m):
                got, at, total = [], 0, None
                for _ in range(MAX_MEMBER_PAGES):
                    part, at, n = await rows(a, m, call, q, tree, at, skip + take - len(got))
                    got, total = got + part, n if total is None else total
                    if at is None or len(got) >= skip + take:
                        break
                return got, at, total

            found = await merged(r, member)
            kept = await asyncio.to_thread(first_claims, r, [(m, es) for m, (es, _, _) in found])
            every = [e for _, es in kept for e in es]
            totals = [n for _, (_, _, n) in found]
            total = None if None in totals else sum(totals) - sum(len(es) for _, (es, _, _) in found) + len(every)
            more = len(every) > skip + take or any(at is not None for _, (_, at, _) in found)
            return every[skip:skip + take], skip + take if more else None, total
        if r["type"] == "hosted":
            def look():
                out = []
                for entries in repo.nuget.all(r["id"]):
                    if not a.may_read(r, entries[0]["id"]):
                        continue
                    out += [e for e in visible(entries, level2) if e["listed"]]
                if call == "Search":
                    out = [e for e in out if (pre or not feed.prerelease(e["version"])) and feed.matches(e, text)]
                return feed.order(select(out, tree), q["orderby"])
            out = await asyncio.to_thread(look)
            return out[skip:skip + take], skip + take if len(out) > skip + take else None, len(out)
        if proxy.settings(r)["v3"]:
            term = text if call == "Search" else feed.filter_term(tree) if tree else ""
            wants_pre = pre if call == "Search" else "isabsolutelatestversion" in q["filter"].lower()
            hits, total = await proxy.search_v3(r, term, wants_pre, skip, take, "", level2)
            return select(mine(hits), tree), skip + len(hits) if len(hits) >= take and skip + len(hits) < total else None, total
        params = {"$skip": str(skip), "$top": str(take)}
        params |= {k: v for k, v in (("$filter", q["filter"]), ("$orderby", q["orderby"])) if v}
        params |= {"semVerLevel": "2.0.0"} if level2 else {}
        params |= {"$inlinecount": "allpages"} if q["count"] else {}
        if call == "Search":
            params |= {"searchTerm": feed.odata_str(text), "targetFramework": feed.odata_str(q["framework"]),
                       "includePrerelease": str(pre).lower()}
        out, more, n = await proxy.query_v2(r, call, params)
        out = out[:take]
        return mine(out), skip + len(out) if out and (more or len(out) == take) else None, n

    def visible(entries: list[dict], level2: bool) -> list[dict]:
        return feed.flag([e for e in entries if level2 or not feed.semver2(e["version"])])

    def select(entries: list[dict], tree) -> list[dict]:
        return entries if tree is None else [e for e in entries if feed.evaluate(tree, feed.props(e))]

    def atom(body: str, kind: str, headers: dict) -> Response:
        return Response(body, media_type=f"application/atom+xml;type={kind};charset=utf-8",
                        headers=headers | {"DataServiceVersion": "2.0;"})

    async def v2(request: Request, a, r, path: str) -> Response:
        base = base_url(r) + "/v2"
        headers = {"Cache-Control": f"{'private' if private(r) else 'public'}, no-cache"}
        if path == "":
            return Response(feed.service_document(base), media_type="application/xml", headers=headers)
        if path == "$metadata":
            return Response(feed.metadata_document(), media_type="application/xml", headers=headers)
        parts = path.split("/")
        if parts[0] == "package" and len(parts) == 3:
            return await download(a, r, parts[1], parts[2])
        m = CALL_RE.fullmatch(path)
        if m is None:
            raise NotFound(f"no {path}")
        call, inner, counting = m[1], m[2] or "", bool(m[3])
        args = {k.lower(): unquoted(v) for k, v in ARG_RE.findall(inner)}
        if inner.strip() and ARG_RE.sub("", inner).strip():
            raise BadQuery(f"can't read {path}")
        if call == "Packages" and args:
            if set(args) != {"id", "version"}:
                raise BadQuery("Packages(...) takes Id and Version")
            e = proxy.pick((await versions(a, r, args["id"]))[0], check_version(args["version"]))
            if e is None:
                raise NotFound(f"no {args['id']} {args['version']}")
            return atom(feed.XML_HEAD + feed.write_entry(e, base), "entry", headers)
        params = dict(request.query_params)
        args |= {k.lower(): unquoted(v) for k, v in params.items() if not k.startswith("$")}
        q = {"term": args.get("searchterm", "")[:500], "pre": args.get("includeprerelease", "").lower() == "true",
             "level2": args.get("semverlevel", "").startswith("2"), "framework": args.get("targetframework", "")[:200],
             "filter": params.get("$filter", "").strip(), "orderby": params.get("$orderby", "")[:500],
             "count": counting or params.get("$inlinecount") == "allpages"}
        try:
            tree = feed.parse_filter(q["filter"]) if q["filter"] else None
        except feed.FeedError as e:
            raise BadQuery(str(e)) from None
        skip = number(params.get("$skip"), 0, 1_000_000)
        asked = number(params.get("$top"), 1_000_000, 1_000_000)
        take = min(asked, PAGE)
        ids = {args.get("id", "")} if call == "FindPackagesById" else feed.filter_ids(tree) if call == "Packages" and tree else None
        if ids is not None:
            if len(ids) > PAGE:
                raise BadQuery(f"at most {PAGE} package ids in one $filter")
            found = []
            for name in sorted(ids):
                try:
                    found += visible((await versions(a, r, name))[0], q["level2"])
                except NotFound:
                    continue
            found = feed.order(select(found, tree), q["orderby"])
            page, after, total = found[skip:skip + take], skip + take if len(found) > skip + take else None, len(found)
        else:
            page, after, total = await rows(a, r, call, q, tree, skip, 1 if counting else take)
        if counting:
            return Response(str(total if total is not None else len(page)), media_type="text/plain", headers=headers)
        next_url = None
        if after is not None and skip + asked > after:
            again = {k: v for k, v in params.items() if k not in ("$skip", "$top")} | {"$skip": after}
            if "$top" in params:
                again["$top"] = skip + asked - after
            next_url = f"{base}/{call}()?{urlencode(again)}"
        return atom(feed.write_feed(page, base, call, md.iso(md.utcnow()), next_url, total if q["count"] else None),
                    "feed", headers)

    # --- routes ----------------------------------------------------------------------------------

    @app.get("/nuget/{repository}/", response_class=HTMLResponse)
    @app.get("/nuget/{repository}", response_class=HTMLResponse)
    def nuget_page(request: Request, repository: str):
        r, ids = find(repository), access(request).full
        if r is None or r["id"] not in ids:
            raise NotFound(f"no NuGet repository {repository}")
        s = proxy.settings(r)
        shown = [{"name": m["name"], "type": m["type"], "upstream": json.loads(m["config"] or "{}").get("upstream")}
                 for m in members(r, ids)] if r["type"] == "group" else []
        return templates.TemplateResponse(request, "nuget.html", {
            "r": dict(r), "members": shown, "upstream": s["upstream"], "needs_token": private(r),
            "choco": "choco" in r["name"] or r["type"] == "proxy" and "chocolatey" in s["upstream"],
            "packages": repo.nuget.summary(r["id"]) if r["type"] == "hosted" else [],
            "cached": proxy.cached_packages(r) if r["type"] == "proxy" else []})

    @app.get("/nuget/{repository}/{path:path}")
    async def nuget_get(request: Request, repository: str, path: str):
        r = feed_repo(repository, request)
        if path in ("index.json", "v3", "v3/"):
            return RedirectResponse(f"{base_url(r)}/v3/index.json", status_code=307)
        if path.startswith("v3/"):
            return await v3(request, access(request), r, path[3:])
        if path == "v2" or path.startswith("v2/"):
            return await v2(request, access(request), r, path[3:].strip("/"))
        raise NotFound(f"no {path}; the feeds are v3/index.json and v2/")

    # `choco push -s <the V2 feed>` and nuget.exe with a V2 source use the feed's own URL; V3 clients PackagePublish.
    @app.put("/nuget/{repository}/v2")
    @app.put("/nuget/{repository}/v2/")
    @app.put("/nuget/{repository}/v2/package")
    @app.put("/nuget/{repository}/v2/package/")
    async def nuget_push(request: Request, repository: str):
        who = writer(request)
        r = feed_repo(repository, request)
        too_large = PushError(f"the package is too large (at most {cfg.max_upload_bytes} bytes)")
        length = request.headers.get("content-length", "")
        if length.isdecimal() and int(length) > cfg.max_upload_bytes + 64 * 1024:
            raise too_large
        if not request.headers.get("content-type", "").startswith("multipart/form-data"):
            with tempfile.TemporaryFile() as f:  # the bare .nupkg, as `curl -T` sends it
                size = 0
                async for chunk in request.stream():
                    size += len(chunk)
                    if size > cfg.max_upload_bytes:
                        raise too_large
                    f.write(chunk)
                f.seek(0)
                done = await asyncio.to_thread(repo.nuget.publish, who, r["name"], f, client_ip(request))
            return JSONResponse(done, status_code=201)
        async with request.form(max_files=1, max_fields=10) as form:
            file = next((v for v in form.values() if not isinstance(v, str)), None)
            if file is None:
                raise PushError("no package in the request")
            done = await asyncio.to_thread(repo.nuget.publish, who, r["name"], file.file, client_ip(request))
        return JSONResponse(done, status_code=201)

    async def set_listed(request: Request, repository: str, name: str, version: str, listed: bool) -> Response:
        who = writer(request)
        r = feed_repo(repository, request)
        await asyncio.to_thread(repo.nuget.set_listed, who, r["name"], check_id(name), version, listed, client_ip(request))
        return Response(status_code=200 if listed else 204)

    @app.delete("/nuget/{repository}/v2/{name}/{version}")
    @app.delete("/nuget/{repository}/v2/package/{name}/{version}")
    async def nuget_unlist(request: Request, repository: str, name: str, version: str):
        return await set_listed(request, repository, name, version, False)

    @app.post("/nuget/{repository}/v2/package/{name}/{version}")
    async def nuget_relist(request: Request, repository: str, name: str, version: str):
        return await set_listed(request, repository, name, version, True)

    @app.delete("/v1/nuget/{repository}/packages/{name}/versions/{version}")
    def nuget_remove(request: Request, repository: str, name: str, version: str):
        who = writer(request)
        repo.nuget.remove(who, repository, check_id(name), version, client_ip(request))
        return {"removed": f"{name}@{version}"}
