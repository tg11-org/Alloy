"""HTTP API and download pages."""

from __future__ import annotations

import asyncio
import base64
import binascii
import contextlib
import hashlib
import ipaddress
import json
import logging
import sys
import urllib.parse
from pathlib import Path

import httpx
from fastapi import FastAPI, File, Form, Header, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markdown_it import MarkdownIt

from .. import __version__, metadata as md
from ..openpgp import armored_keyring, keyring
from ..config import Config
from . import admin, auth, browse, highlight, hooks_web, orgs, personal, site, sshkeys, stats, traffic, \
    uploads as uploads_mod, webhooks
from .accounts import Accounts, LoginFailed, SESSION_COOKIE, STATE_COOKIE, can_read, check_package_readable, \
    readable_repo_ids, safe_next, User
from .access import Access
from .contentguard import ContentGuardMiddleware, mark_page
from .apt import UpstreamError, package_in_path
from .service import AlloyError, Forbidden, NotFound, Repository, Upload
from .storage import StorageUnavailable

log = logging.getLogger("alloy")
HERE = Path(__file__).parent
_md = MarkdownIt("commonmark", {"html": False, "linkify": False, "highlight": highlight.markdown_fence})
_md.add_render_rule("code_block", highlight.markdown_indented)


def create_app(cfg: Config, repo: Repository | None = None, resign_interval: float = 3600,
               upstream_transport=None, oidc_transport=None, webhook_transport=None) -> FastAPI:
    repo = repo or Repository(cfg)
    dispatcher = webhooks.Dispatcher(repo, webhook_transport)
    accounts = Accounts(cfg, repo.db, oidc_transport)
    from .apt import AptProxy

    from .hf import HfProxy, classify as hf_kind, repo_name as hf_name

    from .pypi import PypiProxy

    proxy = AptProxy(repo, upstream_transport)
    hf_proxy = HfProxy(repo, upstream_transport)
    pypi_proxy = PypiProxy(repo, upstream_transport)
    from .snap import SnapProxy

    snap_proxy = SnapProxy(repo, proxy, upstream_transport)
    from .github import GithubProxy

    github_proxy = GithubProxy(repo, upstream_transport)
    from .npm import NpmProxy

    npm_proxy = NpmProxy(repo, upstream_transport)
    from .cargo import CargoProxy

    cargo_proxy = CargoProxy(repo, upstream_transport)
    from .nuget import NugetProxy

    nuget_proxy = NugetProxy(repo, upstream_transport)
    from . import conda, go, maven

    go_proxy = go.GoProxy(repo, upstream_transport)
    maven_proxy = maven.MavenProxy(repo, upstream_transport)
    conda_proxy = conda.CondaProxy(repo, upstream_transport)
    from .docker import DockerProxy

    docker_proxy = DockerProxy(repo, upstream_transport)
    from .iso import IsoProxy, upstream_hosts

    iso_proxy = IsoProxy(repo, upstream_transport)

    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI):
        task = None
        if resign_interval > 0:
            async def loop():
                while True:
                    try:
                        done = await asyncio.to_thread(repo.resign_if_needed)
                        if done:
                            log.info("re-signed: %s", ", ".join(done))
                        warning = repo.root_expiry_warning()
                        if warning:
                            log.warning("%s", warning)
                    except Exception:  # keep serving; the next pass retries
                        log.exception("re-sign failed")
                    await asyncio.to_thread(repo.refresh_export)  # backstop; logs its own errors
                    await asyncio.to_thread(repo.write_ssh_keys)  # drops expired keys; logs its own errors
                    await asyncio.to_thread(app.state.uploads.cleanup)  # unfinished uploads older than a day
                    try:
                        n, freed = await asyncio.to_thread(repo.docker.cleanup)
                        if n:
                            log.info("docker: dropped %d layers no image needs (%d bytes)", n, freed)
                    except Exception:
                        log.exception("docker cleanup failed")
                    try:
                        up, left = await asyncio.to_thread(repo.storage.flush_pending)
                        if up or left:
                            log.info("object storage: uploaded %d queued files, %d still queued", up, left)
                        n, freed = await asyncio.to_thread(repo.storage.prune_local)
                        if n:
                            log.info("blob cache: dropped %d local copies (%d bytes); the bucket keeps them", n, freed)
                        await asyncio.to_thread(repo.storage.packed.expire, cfg.packing.keep_rebuilt_hours)
                    except Exception:
                        log.exception("blob cache prune failed")
                    try:
                        iso_proxy.interrupted()  # deletes what's left of day-old downloads
                        await asyncio.to_thread(repo.room.clean)
                        n, freed = await asyncio.to_thread(proxy.prune)
                        if n:
                            log.info("proxy cache: dropped %d files (%d bytes)", n, freed)
                    except Exception:
                        log.exception("proxy cache prune failed")
                    await asyncio.sleep(resign_interval)
            task = asyncio.create_task(loop())
        async def count_loop():
            while True:
                await asyncio.sleep(traffic.FLUSH_SECONDS)
                try:
                    await asyncio.to_thread(app.state.traffic.flush)
                except Exception:
                    log.exception("could not save the traffic counts; they are kept for the next try")
        counting = asyncio.create_task(count_loop())
        if cfg.webhooks.enabled:
            repo.on_event = dispatcher.wake
            dispatcher.start()
        yield
        if task:
            task.cancel()
        counting.cancel()
        try:
            await asyncio.to_thread(app.state.traffic.flush)
        except Exception:
            log.exception("could not save the last traffic counts")
        repo.on_event = None
        await asyncio.to_thread(dispatcher.stop)
        await proxy.close()
        await hf_proxy.close()
        await pypi_proxy.close()
        await snap_proxy.close()
        await github_proxy.close()
        await npm_proxy.close()
        await cargo_proxy.close()
        await nuget_proxy.close()
        await go_proxy.close()
        await maven_proxy.close()
        await conda_proxy.close()
        await docker_proxy.close()
        await iso_proxy.close()

    app = FastAPI(title="Alloy", version=__version__, lifespan=lifespan, docs_url="/api/docs", redoc_url=None)
    app.state.repo = repo
    app.state.proxy = proxy
    app.state.iso = iso_proxy
    app.state.accounts = accounts
    app.state.webhooks = dispatcher
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    def viewer(request: Request):
        """The signed-in user for this request, or None for guests."""
        if not hasattr(request.state, "viewer"):
            request.state.viewer = accounts.user_for_session(request.cookies.get(SESSION_COOKIE))
        return request.state.viewer

    def page_context(request: Request) -> dict:
        return {"viewer": viewer(request), "accounts_enabled": accounts.enabled,
                "provider_name": cfg.accounts.provider_name, "here": request.url.path,
                "session_csrf": personal.csrf_token(request.cookies.get(SESSION_COOKIE))}

    class PageTemplates(Jinja2Templates):
        """Whatever is rendered from a template is one of Alloy's pages (see contentguard)."""

        def TemplateResponse(self, request, *args, **kwargs):
            mark_page(request)
            return super().TemplateResponse(request, *args, **kwargs)

    templates = PageTemplates(directory=HERE / "templates", context_processors=[page_context])
    templates.env.filters["markdown"] = lambda text: _md.render(text or "")
    templates.env.filters["filesize"] = _filesize
    templates.env.filters["code"] = _code_filter
    templates.env.globals["site_name"] = cfg.site_name
    templates.env.globals["public_url"] = cfg.public_url
    templates.env.globals["alloy_version"] = __version__
    # Cache-busting: browsers and Cloudflare keep /static/alloy.css for hours, so a style change
    # could stay invisible after a deploy. A hash of the file in the URL changes whenever the file does.
    templates.env.globals["css_version"] = hashlib.sha256((HERE / "static" / "alloy.css").read_bytes()).hexdigest()[:12]

    trusted = [ipaddress.ip_network(p, strict=False) for p in cfg.trusted_proxies]

    def ip_from(peer: str | None, headers) -> str | None:
        try:
            if peer and any(ipaddress.ip_address(peer) in n for n in trusted):
                for h in ("cf-connecting-ip", "x-forwarded-for"):
                    if headers.get(h):
                        return headers[h].split(",")[0].strip()
        except ValueError:
            pass
        return peer

    def client_ip(request: Request) -> str | None:
        return ip_from(request.client.host if request.client else None, request.headers)

    def token_lookup(token: str):
        with repo.db.connect() as conn:
            return auth.lookup(conn, token)

    app.state.traffic = traffic.Traffic(repo.db)
    app.add_middleware(traffic.TrafficMiddleware, traffic=app.state.traffic)

    from .bodylimit import BodyLimitMiddleware
    from .ratelimit import RateLimiter, RateLimitMiddleware

    app.state.limiter = RateLimiter(cfg.ratelimit, token_lookup, trusted)
    app.add_middleware(BodyLimitMiddleware, lookup=token_lookup)
    app.add_middleware(RateLimitMiddleware, limiter=app.state.limiter, client_ip=ip_from)

    from .cachecontrol import CacheControlMiddleware, allow_shared, is_shareable

    app.add_middleware(CacheControlMiddleware)
    app.add_middleware(ContentGuardMiddleware)

    site.register(app, templates, repo, cfg, viewer, client_ip)

    def principal(authorization: str | None) -> auth.Principal:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise Forbidden("missing bearer token")
        with repo.db.connect() as conn:
            p = auth.lookup(conn, authorization[7:].strip())
        if p is None:
            raise Forbidden("invalid or revoked token")
        return p

    def check_readable(request: Request, package: str, authorization: str | None = None) -> None:
        conn = repo.db.connect()
        check_package_readable(conn, viewer(request), package, token_from(authorization))
        r = conn.execute("SELECT r.* FROM packages p JOIN repositories r ON r.id=p.repository_id WHERE p.name=?",
                         (package,)).fetchone()
        allow_shared(request, r is not None and is_shareable(conn, r))
        if r is not None:
            traffic.answering(r)

    def serve_blob(sha256: str, media_type: str = "application/octet-stream", headers: dict | None = None,
                   filename: str | None = None):
        try:
            return repo.storage.serve(sha256, media_type, headers, filename)
        except FileNotFoundError:
            raise NotFound("file missing from storage") from None

    def error_body(request: Request, message: str) -> dict:
        body: dict = {"error": message}
        if request.url.path.startswith("/cargo/"):
            body["errors"] = [{"detail": message}]  # what cargo shows
        return body

    from . import docker_web

    @app.exception_handler(StorageUnavailable)
    async def storage_error(request: Request, exc: StorageUnavailable):
        log.error("%s", exc)
        traffic.problem(exc)
        return JSONResponse(error_body(request, "this file is unavailable right now; try again shortly"), status_code=503,
                            headers={"Retry-After": "30"})

    @app.exception_handler(AlloyError)
    async def alloy_error(request: Request, exc: AlloyError):
        if isinstance(exc, traffic.FromUpstream):
            traffic.problem(exc)
        if request.url.path.startswith("/go/"):  # go shows the user an error's text only if it is plain text
            return Response(str(exc) + "\n", status_code=exc.status, media_type="text/plain")
        body = error_body(request, str(exc))
        if request.url.path.startswith("/v2/"):
            body["errors"] = docker_web.errors(exc)
        return JSONResponse(body, status_code=exc.status)

    def meta_response(body: bytes | None, max_age: int = 60) -> Response:
        if body is None:
            raise NotFound("not published yet")
        return Response(body, media_type="application/json", headers={"Cache-Control": f"public, max-age={max_age}"})

    # --- signed metadata ---------------------------------------------------------------
    @app.get("/v1/metadata/root.json")
    def root_latest():
        return meta_response(repo.latest_meta("root"), 300)

    @app.get("/v1/metadata/{version}.root.json")
    def root_version(version: int):
        return meta_response(repo.meta_version("root", version), 86400)

    @app.get("/v1/metadata/timestamp.json")
    def timestamp(request: Request, authorization: str | None = Header(None)):
        """Everyone gets the packages of public repositories. Who may read packages of private ones gets a timestamp
        with those added: same version and expiry, signed by the same key."""
        conn = repo.db.connect()
        private = [x["name"] for x in conn.execute(
            "SELECT p.name FROM packages p JOIN repositories r ON r.id=p.repository_id"
            " WHERE coalesce(r.visibility, 'public') != 'public' ORDER BY p.name")]
        if not private:
            return meta_response(repo.public_timestamp(), 30)
        mine = []
        user, token = viewer(request), token_from(authorization)
        for name in private:
            try:
                check_package_readable(conn, user, name, token)
                mine.append(name)
            except NotFound:
                pass
        body = repo.timestamp_with(mine) if mine else repo.public_timestamp()
        if body is None:
            raise NotFound("not published yet")
        # The answer depends on who asks, so no shared cache may keep it, the public one included.
        return Response(body, media_type="application/json",
                        headers={"Cache-Control": "private, max-age=30", "Vary": "Authorization, Cookie"})

    def package_meta_response(package: str, body: bytes | None, max_age: int) -> Response:
        if body is None:  # the same words as for a package this request may not read
            raise NotFound(f"no package {package}")
        return meta_response(body, max_age)

    @app.get("/v1/metadata/packages/{package}.json")
    def package_meta(request: Request, package: str, authorization: str | None = Header(None)):
        check_readable(request, package, authorization)
        return package_meta_response(package, repo.latest_meta("package", package), 30)

    @app.get("/v1/metadata/packages/{package}/{version}.json")
    def package_meta_version(request: Request, package: str, version: int, authorization: str | None = Header(None)):
        check_readable(request, package, authorization)
        return package_meta_response(package, repo.meta_version("package", version, package), 86400)

    # --- write API ---------------------------------------------------------------------
    @app.post("/v1/packages/{package}/versions/{version}", status_code=201)
    def publish(
        request: Request,
        package: str,
        version: str,
        files: list[UploadFile] = File(...),
        repository: str | None = Form(None),
        description: str | None = Form(None),
        changelog: str = Form(""),
        readme: str = Form(""),
        channel: str | None = Form(None),
        authorization: str | None = Header(None),
    ):
        who = principal(authorization)
        uploads = [Upload(f.filename or "", f.file) for f in files]
        return repo.publish(who, package, version, uploads, repository, description, changelog, readme,
                            channel, client_ip(request))

    # --- chunked uploads (for proxies that cap a request's size, like Cloudflare's 100 MB) -------------
    upl = uploads_mod.Uploads(cfg.data_dir / "uploads", cfg.max_upload_bytes)
    app.state.uploads = upl

    def uploader(authorization: str | None) -> auth.Principal:
        p = principal(authorization)
        if not ("admin" in p.scopes or any(s.startswith("publish:") for s in p.scopes)):
            raise Forbidden("token may not publish anything")
        return p

    @app.post("/v1/uploads", status_code=201)
    def upload_start(authorization: str | None = Header(None)):
        return upl.start(uploader(authorization).token_id)

    @app.get("/v1/uploads/{upload_id}")
    def upload_status(upload_id: str, authorization: str | None = Header(None)):
        return {"id": upload_id, "size": upl.size(upload_id, uploader(authorization).token_id)}

    @app.put("/v1/uploads/{upload_id}")
    async def upload_chunk(request: Request, upload_id: str, offset: int = 0, authorization: str | None = Header(None)):
        p = await asyncio.to_thread(uploader, authorization)
        length = request.headers.get("content-length")
        if length is not None and length.isdigit() and int(length) > uploads_mod.MAX_CHUNK:
            raise AlloyError(f"a chunk may be at most {uploads_mod.MAX_CHUNK} bytes")
        parts, n = [], 0
        async for piece in request.stream():  # capped as it arrives, also for chunked transfer-encoding
            n += len(piece)
            if n > uploads_mod.MAX_CHUNK:
                raise AlloyError(f"a chunk may be at most {uploads_mod.MAX_CHUNK} bytes")
            parts.append(piece)
        body = b"".join(parts)
        try:
            size = await asyncio.to_thread(upl.append, upload_id, p.token_id, offset, [body])
        except uploads_mod.Conflict409 as e:
            return JSONResponse({"error": str(e), "size": e.current}, status_code=409)
        return {"id": upload_id, "size": size}

    @app.delete("/v1/uploads/{upload_id}")
    def upload_cancel(upload_id: str, authorization: str | None = Header(None)):
        upl.delete(upload_id, uploader(authorization).token_id)
        return {"deleted": upload_id}

    @app.post("/v1/packages/{package}/versions/{version}/from-uploads", status_code=201)
    async def publish_from_uploads(request: Request, package: str, version: str,
                                   authorization: str | None = Header(None)):
        try:
            body = await request.json()
        except ValueError:
            raise AlloyError("expected a JSON body") from None
        if not isinstance(body, dict) or not isinstance(body.get("files"), list) or not body["files"]:
            raise AlloyError("give files: [{upload, name, size, sha256}, ...]")
        ip = client_ip(request)

        def run():
            who = principal(authorization)
            opened, ids = [], []
            try:
                for f in body["files"]:
                    if not isinstance(f, dict):
                        raise AlloyError("each file is {upload, name, size, sha256}")
                    try:
                        size = int(f.get("size", -1))
                    except (TypeError, ValueError):
                        raise AlloyError("size must be a number") from None
                    fh = upl.open_verified(str(f.get("upload", "")), who.token_id, size, str(f.get("sha256", "")))
                    opened.append(Upload(str(f.get("name", "")), fh))
                    ids.append(str(f["upload"]))
                opt = lambda k: body.get(k) if isinstance(body.get(k), str) else None  # noqa: E731
                r = repo.publish(who, package, version, opened, opt("repository"), opt("description"),
                                 opt("changelog") or "", opt("readme") or "", opt("channel"), ip)
            finally:
                for u in opened:
                    u.stream.close()
            for i in ids:
                upl.delete(i)
            return r

        return await asyncio.to_thread(run)

    @app.put("/v1/packages/{package}/channels/{channel}")
    async def set_channel(request: Request, package: str, channel: str, authorization: str | None = Header(None)):
        body = await request.json()
        who = principal(authorization)
        await asyncio.to_thread(repo.set_channel, who, package, channel, str(body.get("version", "")), client_ip(request))
        return {"package": package, "channel": channel, "version": body.get("version")}

    @app.delete("/v1/packages/{package}/versions/{version}")
    def delete_version(request: Request, package: str, version: str, authorization: str | None = Header(None)):
        repo.delete_version(principal(authorization), package, version, client_ip(request))
        return {"deleted": f"{package}@{version}"}

    # --- read API ----------------------------------------------------------------------
    def describe(package: str, ref: str) -> dict:
        r = repo.resolve(package, ref)
        v = r["version"]["version"]
        return {
            "package": package,
            "ref": ref,
            "version": v,
            "published": r["version"]["created"],
            "assets": [
                {**a, "url": f"{cfg.public_url}/files/{package}/{v}/{a['name']}"} for a in r["assets"]
            ],
            "manifest": f"{cfg.public_url}/v1/metadata/packages/{package}.json",
            "note": "Unsigned convenience view. Verify with alloyctl or the signed manifest.",
        }

    @app.get("/v1/{package}/{channel}/latest")
    def latest(request: Request, package: str, channel: str, authorization: str | None = Header(None)):
        check_readable(request, package, authorization)
        return JSONResponse(describe(package, channel), headers={"Cache-Control": "public, max-age=30"})

    @app.get("/files/{package}/{version}/{name}")
    def download(request: Request, package: str, version: str, name: str, authorization: str | None = Header(None)):
        check_readable(request, package, authorization)
        traffic.downloading()
        a, _ = repo.asset(package, version, name)
        resp = serve_blob(a["sha256"], filename=name,
                          headers={"Cache-Control": "public, max-age=31536000, immutable", "X-Alloy-SHA256": a["sha256"]})
        repo.count_download(a["pid"], a["vid"])
        return resp

    # --- deltas: patches from another version of the package (alloy.server.deltas) ---------
    @app.get("/v1/packages/{package}/versions/{version}/deltas")
    def deltas(request: Request, package: str, version: str, authorization: str | None = Header(None)):
        check_readable(request, package, authorization)
        return JSONResponse({"deltas": repo.deltas.listing(package, version)}, headers={"Cache-Control": "no-cache"})

    @app.get("/v1/packages/{package}/versions/{version}/deltas/{name}/{old}")
    def delta_file(request: Request, package: str, version: str, name: str, old: str,
                   authorization: str | None = Header(None)):
        check_readable(request, package, authorization)
        a, _ = repo.asset(package, version, name)
        path = repo.deltas.path(package, version, name, old)
        if path is None:
            raise NotFound("no delta from that file")
        repo.count_download(a["pid"], a["vid"])
        traffic.downloading()
        return FileResponse(path, media_type="application/octet-stream",
                            headers={"Cache-Control": "public, max-age=86400"})  # private packages: cachecontrol

    # --- apt -------------------------------------------------------------------------
    # Every active apt key, back to back: during a rollover the old and the new key are both here, and
    # every InRelease carries a signature from each, so a keyring holding either one keeps working.
    def apt_keys():
        keys = repo.apt.signing_keys()
        if not keys:
            repo.apt.signing_key()  # raises NotReady
        return keys

    @app.get("/apt/keys/alloy.asc")
    def apt_key_armored():
        keys = apt_keys()
        return Response(armored_keyring(keys), media_type="application/pgp-keys",
                        headers={"Cache-Control": "public, max-age=300",
                                 "X-Alloy-Fingerprint": ",".join(k.fingerprint for k in keys)})

    @app.get("/apt/keys/alloy.gpg")
    def apt_key_binary():
        keys = apt_keys()
        return Response(keyring(keys), media_type="application/octet-stream",
                        headers={"Cache-Control": "public, max-age=300",
                                 "X-Alloy-Fingerprint": ",".join(k.fingerprint for k in keys)})

    @app.post("/v1/apt/{repository}/upload", status_code=201)
    def apt_upload(
        request: Request,
        repository: str,
        files: list[UploadFile] = File(...),
        dist: str = Form(...),
        component: str = Form("main"),
        authorization: str | None = Header(None),
    ):
        who = principal(authorization)
        uploads = [Upload(f.filename or "", f.file) for f in files]
        return {"repository": repository, "dist": dist, "component": component,
                "packages": repo.apt.upload(who, repository, dist, component, uploads, client_ip(request))}

    @app.delete("/v1/apt/{repository}/dists/{dist}/packages/{package}")
    def apt_remove(request: Request, repository: str, dist: str, package: str, version: str | None = None,
                   arch: str | None = None, authorization: str | None = Header(None)):
        n = repo.apt.remove(principal(authorization), repository, dist, package, version, arch, client_ip(request))
        return {"removed": n}

    @app.post("/v1/apt/{repository}/dists/{dist}/copy")
    async def apt_copy(request: Request, repository: str, dist: str, authorization: str | None = Header(None)):
        body = await request.json()
        who = principal(authorization)
        n = await asyncio.to_thread(repo.apt.copy, who, repository, str(body.get("from", "")), dist,
                                    str(body.get("package", "")), str(body.get("version", "")), client_ip(request))
        return {"copied": n}

    def apt_repo(name: str, request: Request, page: bool = False):
        return find_repo(request, name, "apt", "apt", page)

    def members_info(request: Request, r) -> list[dict]:
        """For a group page: each readable member, with what it holds (hosted apt: its dists)."""
        if r["type"] != "group":
            return []
        out = []
        for m in members_for(request, r, page=True):
            d = {"name": m["name"], "type": m["type"], "format": m["format"],
                 "upstream": json.loads(m["config"] or "{}").get("upstream")}
            if m["format"] == "apt" and m["type"] == "hosted":
                d["dists"] = [x["dist"] for x in repo.apt.dists(m["id"])]
            out.append(d)
        return out

    @app.get("/apt/{repository}/", response_class=HTMLResponse)
    @app.get("/apt/{repository}", response_class=HTMLResponse)
    async def apt_page(request: Request, repository: str):
        r = apt_repo(repository, request, page=True)
        rc = json.loads(r["config"] or "{}")
        ppa = None
        if rc.get("ppa"):
            ppa = {"name": rc["ppa"], "slug": rc["ppa"].replace("/", "-")}
            try:
                ppa["fingerprint"], _ = await proxy.ppa_key(r)
            except AlloyError as e:
                ppa["error"] = str(e)
        keys = repo.apt.signing_keys()
        keyring = None
        if r["type"] == "hosted":
            row = repo.db.connect().execute(
                "SELECT package, filename FROM apt_packages WHERE repository_id=? AND package LIKE '%-archive-keyring'"
                " ORDER BY (dist='stable') DESC, id DESC LIMIT 1", (r["id"],)).fetchone()
            if row:
                keyring = {"package": row["package"], "filename": row["filename"],
                           "name": row["filename"].rsplit("/", 1)[-1]}
        return templates.TemplateResponse(request, "apt.html", {
            "keyring": keyring, "members": members_info(request, r), "ppa": ppa,
            "r": dict(r), "rc": rc, "dists": repo.apt.dists(r["id"]) if r["type"] == "hosted" else [],
            "fingerprint": keys[0].fingerprint if keys else None,
            "fingerprints": [k.fingerprint for k in keys],
        })

    @app.get("/apt/{repository}/key.asc")
    async def apt_ppa_key(request: Request, repository: str):
        """A PPA proxy's signing key, checked against the fingerprint Launchpad gives for the PPA."""
        r = apt_repo(repository, request)
        fpr, key = await proxy.ppa_key(r)
        return Response(key, media_type="application/pgp-keys",
                        headers={"X-Alloy-Fingerprint": fpr, "Cache-Control": "public, max-age=3600"})

    @app.get("/apt/{repository}/{path:path}")
    async def apt_get(request: Request, repository: str, path: str):
        r = apt_repo(repository, request)
        if r["type"] != "group":
            return await apt_serve(request, r, path)
        # Group: ask each member in order; the first that has the path answers (hosted dists and pool
        # files are local lookups, proxies ask upstream). Members the viewer can't read are skipped.
        upstream_error = None
        for m in members_for(request, r):
            try:
                return await apt_serve(request, m, path)
            except NotFound:
                continue
            except UpstreamError as e:
                upstream_error = e
        raise upstream_error or NotFound(f"no {path} in any member of {repository}")

    async def apt_serve(request: Request, r, path: str):
        """The signed indexes name every package, and can't be cut down without breaking their signature, so a token
        for some packages still gets them; it can't get the other packages' files."""
        traffic.answering(r)
        if path.startswith("pool/"):
            traffic.downloading()
        if r["type"] == "proxy":
            package = package_in_path(path)
            if package is not None and not access(request).may_read(r, package):
                raise NotFound(f"no {path}")
            return await proxy.get(r, path)
        parts = path.split("/")
        if len(parts) >= 3 and parts[0] == "dists":
            body = repo.apt.dist_file(r["id"], parts[1], "/".join(parts[2:]))
            if body is None:
                raise NotFound(f"no {path}")
            ctype = "application/gzip" if path.endswith(".gz") else "text/plain; charset=utf-8"
            return Response(body, media_type=ctype, headers={"Cache-Control": "public, max-age=60"})
        if parts[0] == "pool":
            found = repo.apt.pool_file(r["id"], path)
            if found is None:
                raise NotFound(f"no {path}")
            access(request).check(r, found[0]["package"], f"no {path}")
            return await asyncio.to_thread(
                serve_blob, found[0]["sha256"], "application/vnd.debian.binary-package",
                {"Cache-Control": "public, max-age=31536000, immutable", "X-Alloy-SHA256": found[0]["sha256"]})
        raise NotFound(f"no {path}")

    # --- snap ------------------------------------------------------------------------
    def snap_repo(name: str, request: Request, page: bool = False, snap: str | None = None):
        r = find_repo(request, name, "snap", "snap", page)
        if snap is not None:
            access(request).check(r, snap)
        return r

    @app.get("/snap/{repository}/", response_class=HTMLResponse)
    @app.get("/snap/{repository}", response_class=HTMLResponse)
    def snap_page(request: Request, repository: str):
        r = snap_repo(repository, request, page=True)
        return templates.TemplateResponse(request, "snap.html", {
            "r": dict(r), "upstream": snap_proxy.upstream(r), "cached": snap_proxy.cached_names(r)})

    @app.get("/snap/{repository}/info/{name}")
    async def snap_info(request: Request, repository: str, name: str):
        info, note = await snap_proxy.info(snap_repo(repository, request, snap=name), name)
        return JSONResponse(info, headers={"X-Alloy-Cache": note, "Cache-Control": "public, max-age=60"})

    @app.get("/snap/{repository}/resolve/{name}")
    async def snap_resolve(request: Request, repository: str, name: str, channel: str = "stable",
                           arch: str = "amd64"):
        r = snap_repo(repository, request, snap=name)
        return await snap_proxy.resolve(r, name, channel, arch, cfg.public_url.rstrip("/"))

    @app.get("/snap/{repository}/download/{filename}")
    async def snap_download(request: Request, repository: str, filename: str):
        r = snap_repo(repository, request)
        traffic.downloading()
        if r["id"] not in access(request).full:
            access(request).check(r, await asyncio.to_thread(snap_proxy.name_of, r, filename) or "")
        return await snap_proxy.download(r, filename)

    @app.get("/snap/{repository}/assertions/{filename}")
    async def snap_assertions(request: Request, repository: str, filename: str):
        if not filename.endswith(".assert"):
            raise NotFound("want <sha3-384 hex>.assert")
        body = await snap_proxy.assertions(snap_repo(repository, request), filename[:-7])
        return Response(body, media_type="application/x.ubuntu.assertion",
                        headers={"Cache-Control": "public, max-age=3600"})

    def hf_repo(name: str, request: Request, page: bool = False):
        r = find_repo(request, name, "hf", "Hugging Face", page)
        # With a Hub token the answer can be a gated or private model that only this client may read.
        allow_shared(request, "authorization" not in request.headers)
        return r

    @app.get("/hf/{repository}/", response_class=HTMLResponse)
    @app.get("/hf/{repository}", response_class=HTMLResponse)
    def hf_page(request: Request, repository: str):
        r = hf_repo(repository, request, page=True)
        rc = json.loads(r["config"] or "{}")
        return templates.TemplateResponse(request, "hf.html", {
            "r": dict(r), "members": members_info(request, r), "upstream": rc.get("upstream", "https://huggingface.co"),
            "max_file_bytes": int(rc.get("max_file_bytes", cfg.hf_max_file_bytes)),
        })

    @app.api_route("/hf/{repository}/{path:path}", methods=["GET", "HEAD"])
    async def hf_get(request: Request, repository: str, path: str):
        r = hf_repo(repository, request)
        # The raw path keeps the client's encoding (revisions like refs%2Fpr%2F1 must reach the Hub as sent).
        raw = request.scope.get("raw_path", b"").decode("latin-1")
        prefix = f"/hf/{repository}/"
        raw = raw[len(prefix):] if raw.startswith(prefix) else path
        a, model = access(request), hf_name(raw) or ""
        if (hf_kind(raw) or ("",))[0] == "file":
            traffic.downloading()
        if r["type"] != "group":
            a.check(r, model)
            return await hf_proxy.handle(r, request.method, raw, request.url.query, request.headers)
        # Group: first member that knows the model or file answers; the Hub says 401/404 for unknown repos.
        last = None
        for m in members_for(request, r):
            traffic.answering(m)
            allowed = a.may_read(m, model)
            try:
                answer = await hf_proxy.handle(m, request.method if allowed else "HEAD", raw, request.url.query, request.headers)
            except NotFound:
                continue
            if answer.status_code not in (401, 404):
                a.check(m, model)
                return answer
            last = answer if allowed else last
        if last is None:
            raise NotFound(f"no member of {repository} has {path}")
        return last

    # --- Python (PyPI simple index) -------------------------------------------------
    def token_from(authorization: str | None) -> auth.Principal | None:
        """pip, twine and uv send HTTP Basic (user `__token__`, password the Alloy token); also take Bearer, and
        the bare token cargo sends."""
        if not authorization:
            return None
        scheme, _, value = authorization.partition(" ")
        if scheme.lower() == "basic":
            try:
                value = base64.b64decode(value.strip(), validate=True).decode().partition(":")[2]
            except (binascii.Error, UnicodeDecodeError):
                return None
        elif not value and scheme.startswith("alloy_"):
            value = scheme
        elif scheme.lower() != "bearer":
            return None
        with repo.db.connect() as conn:
            return auth.lookup(conn, value.strip())

    def access(request: Request) -> Access:
        """What this request may read: the signed-in viewer's repositories, plus a token's. A personal token reads
        the repositories it was made for; an admin server token reads every repository; a token with read:<glob>
        scopes reads only the packages they match (see alloy.server.access)."""
        if not hasattr(request.state, "access"):
            # nuget and choco push send the token in the second header
            request.state.access = access_with(request, *(token_from(request.headers.get(h))
                                                          for h in ("authorization", "x-nuget-apikey")))
        return request.state.access

    def access_with(request: Request, *tokens: auth.Principal | None) -> Access:
        conn = repo.db.connect()
        found = Access(readable_repo_ids(conn, viewer(request)))
        for p in tokens:
            if p is not None:
                found.add_token(p, {r["id"] for r in conn.execute("SELECT id FROM repositories")})
        return found

    def find_repo(request: Request, name: str, fmt: str, label: str, page: bool = False):
        """The repository if this request sees it. Its pages list every package, so they need full access."""
        conn = repo.db.connect()
        row = conn.execute("SELECT * FROM repositories WHERE name=? AND format=?", (name, fmt)).fetchone()
        a = access(request)
        if row is None or row["id"] not in (a.full if page else a.ids):
            raise NotFound(f"no {label} repository {name}")
        allow_shared(request, is_shareable(conn, row))
        traffic.answering(row)
        return row

    def members_for(request: Request, r, page: bool = False) -> list:
        a = access(request)
        return browse.group_members(repo.db.connect(), r, a.full if page else a.ids)

    def pypi_repo(name: str, request: Request, page: bool = False):
        return find_repo(request, name, "pypi", "Python", page)

    @app.get("/pypi/{repository}/", response_class=HTMLResponse)
    @app.get("/pypi/{repository}", response_class=HTMLResponse)
    def pypi_page(request: Request, repository: str):
        r = pypi_repo(repository, request, page=True)
        rc = json.loads(r["config"] or "{}")
        members = [{"name": m["name"], "type": m["type"], "format": m["format"],
                    "upstream": json.loads(m["config"] or "{}").get("upstream")} for m in members_for(request, r, page=True)] \
            if r["type"] == "group" else []
        from .pypi import DEFAULT_UPSTREAM

        return templates.TemplateResponse(request, "pypi.html", {
            "r": dict(r), "members": members, "upstream": rc.get("upstream", DEFAULT_UPSTREAM),
            "projects": repo.pypi.summary(r["id"]) if r["type"] == "hosted" else [],
            "max_file_bytes": int(rc.get("max_file_bytes", cfg.pypi_max_file_bytes)),
        })

    @app.post("/pypi/{repository}/")
    @app.post("/pypi/{repository}/legacy/")
    @app.post("/pypi/{repository}")
    async def pypi_upload(request: Request, repository: str):
        """The legacy upload API (`twine upload`, `uv publish`, `poetry publish`): one file per POST."""
        who = token_from(request.headers.get("authorization"))
        if who is None:
            return Response("an Alloy token is needed: username __token__, password alloy_...", status_code=401,
                            headers={"WWW-Authenticate": 'Basic realm="Alloy"'})
        try:  # long READMEs arrive as the `description` field; Starlette's default part limit is 1 MiB
            form = await request.form(max_part_size=16 * 1024**2)
        except TypeError:  # Starlette older than 0.40
            form = await request.form()
        try:
            content = form.get("content")
            if content is None or isinstance(content, str):
                raise AlloyError("no file in the 'content' field")
            fields = {k: v for k, v in form.items() if isinstance(v, str)}
            return await asyncio.to_thread(repo.pypi.upload, who, repository, fields,
                                           Upload(content.filename or "", content.file), client_ip(request))
        finally:
            await form.close()

    @app.delete("/v1/pypi/{repository}/projects/{project}/versions/{version}")
    def pypi_remove(request: Request, repository: str, project: str, version: str, filename: str | None = None,
                    authorization: str | None = Header(None)):
        who = token_from(authorization)
        if who is None:
            raise Forbidden("missing or invalid token")
        return {"removed": repo.pypi.remove(who, repository, project, version, filename, client_ip(request))}

    async def pypi_project(request: Request, r, project: str):
        """(repository that answered, display name, files, versions, cache note) or NotFound."""
        traffic.answering(r)
        if r["type"] == "hosted":
            found = repo.pypi.project_files(r, project)
            if found is None:
                raise NotFound(f"no project {project} in {r['name']}")
            access(request).check(r, project, f"no project {project} in {r['name']}")
            return (r, *found, None)
        if r["type"] == "proxy":
            found = await pypi_proxy.project(r, project)
            access(request).check(r, project)
            return (r, *found)
        # Group: the first member that has the project answers for all of it. Never merged, so a name
        # published here can't be taken over by an upload of the same name to PyPI.
        upstream_error = None
        for m in members_for(request, r):
            try:
                return await pypi_project(request, m, project)
            except NotFound:
                continue
            except UpstreamError as e:
                upstream_error = e
        raise upstream_error or NotFound(f"no project {project} in any member of {r['name']}")

    def pypi_names(request: Request, r) -> list[str]:
        if r["type"] == "hosted":
            return [n for n in repo.pypi.projects(r["id"]) if access(request).may_read(r, n)]
        if r["type"] == "proxy":
            return [n for n in pypi_proxy.cached_projects(r) if access(request).may_read(r, n)]
        return [n for m in members_for(request, r) for n in pypi_names(request, m)]

    async def pypi_file(request: Request, r, kind: str, path: str):
        """kind 'packages' = hosted files (<project>/<filename>), 'files' = a proxy's upstream files."""
        traffic.answering(r)
        if not path.endswith(".metadata"):
            traffic.downloading()
        a = access(request)
        if r["type"] == "proxy" and kind == "files":
            if r["id"] not in a.full and await pypi_proxy.project_of(r, path, lambda p: a.may_read(r, p)) is None:
                raise NotFound(f"no {path}")
            return await pypi_proxy.file(r, path)
        if r["type"] == "group":
            upstream_error = None
            for m in members_for(request, r):
                try:
                    return await pypi_file(request, m, kind, path)
                except NotFound:
                    continue
                except UpstreamError as e:
                    upstream_error = e
            raise upstream_error or NotFound(f"no {path} in any member of {r['name']}")
        if r["type"] != "hosted" or kind != "packages":
            raise NotFound(f"no {kind}/{path}")
        project, _, filename = urllib.parse.unquote(path).partition("/")
        meta = filename.endswith(".metadata")
        f = repo.pypi.file(r["id"], project, filename[:-len(".metadata")] if meta else filename)
        if f is None:
            raise NotFound(f"no {path}")
        a.check(r, f["project"], f"no {path}")
        immutable = {"Cache-Control": "public, max-age=31536000, immutable"}
        if meta:
            if f["core_metadata"] is None:
                raise NotFound(f"no metadata for {f['filename']}")
            return Response(bytes(f["core_metadata"]), media_type="text/plain; charset=utf-8", headers=immutable)
        return await asyncio.to_thread(serve_blob, f["sha256"], "application/octet-stream",
                                       {**immutable, "X-Alloy-SHA256": f["sha256"]})

    @app.get("/pypi/{repository}/{path:path}")
    async def pypi_get(request: Request, repository: str, path: str):
        from . import pypi as py

        r = pypi_repo(repository, request)
        accept = request.headers.get("accept")
        parts = path.split("/")
        if parts[0] == "simple":
            fmt = py.choose_format(accept, request.query_params.get("format"))
            rest = [p for p in parts[1:] if p]
            if not rest:
                if path != "simple/":
                    return RedirectResponse(f"/pypi/{urllib.parse.quote(repository)}/simple/", status_code=301)
                return py.simple_response(py.render_index(pypi_names(request, r), fmt), fmt, accept)
            if len(rest) != 1:
                raise NotFound(f"no {path}")
            project = py.check_project(rest[0])
            if rest[0] != project or not path.endswith("/"):
                return RedirectResponse(f"/pypi/{urllib.parse.quote(repository)}/simple/{project}/", status_code=301)
            src, name, files, versions, note = await pypi_project(request, r, project)
            return py.simple_response(py.render_project(name, files, versions, fmt), fmt, accept, note)
        if parts[0] in ("packages", "files") and len(parts) > 1:
            # keep the client's percent-encoding (local versions: 1.0%2Bcpu) for the upstream request
            raw = request.scope.get("raw_path", b"").decode("latin-1")
            prefix = f"/pypi/{urllib.parse.quote(repository)}/{parts[0]}/"
            rest = raw[len(prefix):] if raw.startswith(prefix) else "/".join(parts[1:])
            return await pypi_file(request, r, parts[0], rest)
        raise NotFound(f"no {path}; the index is at /pypi/{repository}/simple/")

    # --- GitHub Releases proxy ---------------------------------------------------------------
    def github_repo(repository: str, request: Request, owner: str = "", name: str = ""):
        """For one GitHub project, or without one for the page that lists them."""
        r = find_repo(request, repository, "github", "GitHub Releases", page=not name)
        if name:
            access(request).check(r, f"{owner}/{name}")
        return r

    @app.get("/github/{repository}/", response_class=HTMLResponse)
    @app.get("/github/{repository}", response_class=HTMLResponse)
    def github_page(request: Request, repository: str):
        r = github_repo(repository, request)
        s = github_proxy.settings(r)
        return templates.TemplateResponse(request, "github.html", {
            "r": dict(r), "upstream": s["upstream"], "allow": s["allow"], "max_file_bytes": s["max_file"],
            "token": bool(s["token_file"]), "releases": github_proxy.cached_releases(r)})

    @app.get("/github/{repository}/api/repos/{owner}/{name}/releases")
    async def github_api_list(request: Request, repository: str, owner: str, name: str, page: int = 1,
                              per_page: int = 30):
        from .github import check_project

        r = github_repo(repository, request, owner, name)
        check_project(owner, name)
        github_proxy.allowed(r, owner, name)
        page, per_page = max(1, min(page, 100)), max(1, min(per_page, 100))
        data, note = await github_proxy.api(r, owner, name, "list", page, per_page)
        if not isinstance(data, list):
            raise UpstreamError("GitHub API sent an unexpected answer")
        return JSONResponse([github_proxy.rewrite_release(r, owner, name, x) for x in data],
                            headers={"X-Alloy-Cache": note})

    @app.get("/github/{repository}/api/repos/{owner}/{name}/releases/latest")
    @app.get("/github/{repository}/api/repos/{owner}/{name}/releases/tags/{tag:path}")
    async def github_api_one(request: Request, repository: str, owner: str, name: str, tag: str | None = None):
        from .github import check_project, check_tag

        r = github_repo(repository, request, owner, name)
        check_project(owner, name)
        github_proxy.allowed(r, owner, name)
        data, note = await github_proxy.api(r, owner, name, "tags/" + check_tag(tag) if tag else "latest")
        return JSONResponse(github_proxy.rewrite_release(r, owner, name, data), headers={"X-Alloy-Cache": note})

    @app.get("/github/{repository}/{owner}/{name}/releases/download/{tag:path}/{asset}")
    async def github_asset(request: Request, repository: str, owner: str, name: str, tag: str, asset: str):
        traffic.downloading()
        return await github_proxy.asset(github_repo(repository, request, owner, name), owner, name, tag, asset)

    @app.get("/github/{repository}/{owner}/{name}/releases/latest/download/{asset}")
    async def github_latest(request: Request, repository: str, owner: str, name: str, asset: str):
        return await github_proxy.latest_asset(github_repo(repository, request, owner, name), owner, name, asset)

    @app.get("/github/{repository}/{owner}/{name}/archive/refs/tags/{tag_file:path}")
    async def github_archive(request: Request, repository: str, owner: str, name: str, tag_file: str):
        traffic.downloading()
        return await github_proxy.archive(github_repo(repository, request, owner, name), owner, name, tag_file)

    # --- npm ------------------------------------------------------------------------------------
    def npm_repo(name: str, request: Request, page: bool = False):
        return find_repo(request, name, "npm", "npm", page)

    def npm_token(request: Request) -> auth.Principal:
        who = token_from(request.headers.get("authorization"))
        if who is None:
            raise NpmAuthNeeded("an Alloy token is needed: npm login, or //host/npm/<repo>/:_authToken=alloy_... in .npmrc")
        return who

    class NpmAuthNeeded(AlloyError):
        status = 401

    def npm_write_repo(name: str, a: Access, who: auth.Principal | None):
        """The repository for a write. A token that may publish there doesn't have to be able to read it (a server token
        with only publish: scopes), as for twine and docker push. Which packages it may change is checked later."""
        r = repo.db.connect().execute("SELECT * FROM repositories WHERE name=? AND format='npm'", (name,)).fetchone()
        if r is not None and not a.sees(r["id"]):
            writes = who is not None and any(s.startswith(("publish:", "promote:")) for s in who.scopes)
            if not writes or r["type"] != "hosted" or not who.may_use_repo(r["id"], "publish"):
                r = None
        if r is None:
            raise NotFound(f"no npm repository {name}")
        return r

    async def npm_packument(request: Request, r, package: str, abbreviated: bool):
        """(body bytes, content type, cache note) from r, or for a group its first member that has the package."""
        traffic.answering(r)
        if r["type"] == "hosted":
            doc = await asyncio.to_thread(repo.npm.packument, r, package)
            if doc is None:
                raise NotFound(f"no package {package} in {r['name']}")
            access(request).check(r, package, f"no package {package} in {r['name']}")
            return json.dumps(doc, separators=(",", ":")).encode(), "application/json", None
        if r["type"] == "proxy":
            found = await npm_proxy.packument(r, package, abbreviated)
            access(request).check(r, package)
            return found
        upstream_error = None
        for m in members_for(request, r):
            try:
                body, ctype, note = await npm_packument(request, m, package, abbreviated)
                return npm_proxy.for_group(body, m, r), ctype, note
            except NotFound:
                continue
            except UpstreamError as e:
                upstream_error = e
        raise upstream_error or NotFound(f"no package {package} in any member of {r['name']}")

    async def npm_tarball(request: Request, r, package: str, filename: str):
        traffic.answering(r)
        traffic.downloading()
        if r["type"] == "hosted":
            row = repo.npm.tarball(r, package, filename)
            if row is None:
                raise NotFound(f"no {package}/-/{filename}")
            access(request).check(r, package, f"no {package}/-/{filename}")
            return await asyncio.to_thread(serve_blob, row["sha256"], "application/octet-stream",
                                           {"Cache-Control": "public, max-age=31536000, immutable",
                                            "X-Alloy-SHA256": row["sha256"]})
        if r["type"] == "proxy":
            if not access(request).may_read(r, package):
                await npm_proxy.packument(r, package, True)  # NotFound: a group goes on to its next member
                access(request).check(r, package)
            return await npm_proxy.tarball(r, package, filename)
        upstream_error = None
        for m in members_for(request, r):
            try:
                return await npm_tarball(request, m, package, filename)
            except NotFound:
                if m["type"] == "hosted" and repo.npm.has(m, package):
                    raise  # a version it doesn't have must not come from a public package of the same name
                continue
            except UpstreamError as e:
                upstream_error = e
        raise upstream_error or NotFound(f"no {package}/-/{filename} in any member of {r['name']}")

    def npm_first_proxy(request: Request, r):
        if r["type"] == "proxy":
            return r
        if r["type"] == "group":
            return next((m for m in members_for(request, r) if m["type"] == "proxy"), None)
        return None

    @app.get("/npm/{repository}/", response_class=HTMLResponse)
    @app.get("/npm/{repository}", response_class=HTMLResponse)
    def npm_page(request: Request, repository: str):
        r = npm_repo(repository, request, page=True)
        members = [{"name": m["name"], "type": m["type"],
                    "upstream": json.loads(m["config"] or "{}").get("upstream")} for m in members_for(request, r, page=True)] \
            if r["type"] == "group" else []
        s = npm_proxy.settings(r)
        return templates.TemplateResponse(request, "npm.html", {
            "r": dict(r), "members": members, "upstream": s["upstream"], "max_file_bytes": s["max_file"],
            "packages": repo.npm.summary(r["id"]) if r["type"] == "hosted" else [],
            "cached": npm_proxy.cached_packages(r) if r["type"] == "proxy" else []})

    @app.get("/npm/{repository}/{path:path}")
    async def npm_get(request: Request, repository: str, path: str):
        from . import npm as npm_mod

        r = npm_repo(repository, request)
        if path.startswith("-/"):
            rest = path[2:]
            if rest == "ping":
                return {}
            if rest == "whoami":
                who = npm_token(request)
                return {"username": who.user or who.name}
            if rest.startswith("package/") and rest.endswith("/dist-tags"):
                name = npm_mod.check_name(urllib.parse.unquote(rest[len("package/"):-len("/dist-tags")]))
                body, _, _ = await npm_packument(request, r, name, True)
                return json.loads(body).get("dist-tags", {})
            if rest == "v1/search":
                text = request.query_params.get("text", "")
                size = max(1, min(int(request.query_params.get("size", "20") or 20), 250))
                hosted = [r] if r["type"] == "hosted" else [m for m in members_for(request, r) if m["type"] == "hosted"]
                objects = [{"package": {"name": x["package"], "version": x["latest"], "description": x["description"],
                                        "date": x["updated"]}, "score": {"final": 1}, "searchScore": 1}
                           for h in hosted for x in repo.npm.search(h["id"], text, sys.maxsize)
                           if access(request).may_read(h, x["package"])][:size]
                prox = npm_first_proxy(request, r)
                if prox is not None and len(objects) < size:
                    try:
                        up = await npm_proxy.forward(prox, "GET", "-/v1/search", None,
                                                     params={"text": text, "size": size - len(objects)})
                        if up.status_code == 200:
                            objects += [o for o in json.loads(up.body).get("objects", [])
                                        if access(request).may_read(prox, o["package"]["name"])]
                    except (UpstreamError, ValueError, KeyError, TypeError):
                        pass
                return {"objects": objects, "total": len(objects), "time": md.iso(md.utcnow())}
            raise NotFound(f"no {path}")
        name, rest = npm_mod.split_path(path)
        if not rest:
            abbreviated = npm_mod.ABBREVIATED in (request.headers.get("accept") or "")
            body, ctype, note = await npm_packument(request, r, name, abbreviated)
            h = {"Cache-Control": "public, max-age=60", "Vary": "Accept, Authorization"}
            if note:
                h["X-Alloy-Cache"] = note
            return Response(body, media_type=ctype, headers=h)
        if len(rest) == 2 and rest[0] == "-":
            return await npm_tarball(request, r, name, rest[1])
        if len(rest) == 1:  # one version, or the version a dist-tag points at
            body, _, _ = await npm_packument(request, r, name, False)
            doc = json.loads(body)
            v = (doc.get("dist-tags") or {}).get(rest[0], rest[0])
            m = (doc.get("versions") or {}).get(v)
            if m is None:
                raise NotFound(f"no version {rest[0]} of {name}")
            return JSONResponse(m)
        raise NotFound(f"no {path}")

    @app.put("/npm/{repository}/{path:path}")
    async def npm_put(request: Request, repository: str, path: str):
        from . import npm as npm_mod

        login = path.startswith("-/user/org.couchdb.user:")
        who = token_from(request.headers.get("authorization"))
        r = None if login else npm_write_repo(repository, access(request), who)
        if login and not 0 < int(request.headers.get("content-length") or 0) <= 64 * 1024:
            raise npm_mod.PublishError("not a login request")
        raw = await request.body()
        if len(raw) > cfg.max_upload_bytes * 4 // 3 + 1024**2:
            raise npm_mod.PublishError("request too large")
        try:
            body = json.loads(raw or b"null")
        except ValueError:
            raise npm_mod.PublishError("body is not JSON") from None
        if login:
            # `npm login`: any user name, the Alloy token as the password; npm keeps it as _authToken. The request has no
            # token elsewhere, so this one decides whether there is such a repository.
            pw = body.get("password", "") if isinstance(body, dict) else ""
            who = token_from(f"Bearer {pw}")
            if who is None:
                raise NpmAuthNeeded("log in with any user name and an Alloy token (alloy_...) as the password")
            npm_write_repo(repository, access_with(request, who), who)
            return JSONResponse({"ok": True, "id": "org.couchdb.user:" + str(body.get("name", "")), "token": pw},
                                status_code=201)
        who = npm_token(request)
        if path.startswith("-/package/") and "/dist-tags/" in path:
            name, _, tag = path[len("-/package/"):].rpartition("/dist-tags/")
            name = npm_mod.check_name(urllib.parse.unquote(name))
            if not isinstance(body, str):
                raise npm_mod.PublishError("body must be the version, as a JSON string")
            return await asyncio.to_thread(repo.npm.set_tag, who, repository, name, tag, body, client_ip(request))
        name, rest = npm_mod.split_path(path)
        if not isinstance(body, dict):
            raise npm_mod.PublishError("body must be a package document")
        if rest and rest[0] == "-rev":  # npm deprecate / unpublish write the whole document back
            existing = await asyncio.to_thread(repo.npm.packument, r, name) if r["type"] == "hosted" else None
            if existing and set(existing["versions"]) - set(body.get("versions") or {}):
                raise npm_mod.PublishError("npm unpublish isn't supported; remove a version with "
                                           "`alloy npm remove` on the server")
        elif rest:
            raise NotFound(f"no {path}")
        return await asyncio.to_thread(repo.npm.publish, who, repository, name, body, client_ip(request))

    @app.delete("/npm/{repository}/{path:path}")
    async def npm_delete(request: Request, repository: str, path: str):
        from . import npm as npm_mod

        npm_write_repo(repository, access(request), token_from(request.headers.get("authorization")))
        who = npm_token(request)
        if path.startswith("-/package/") and "/dist-tags/" in path:
            name, _, tag = path[len("-/package/"):].rpartition("/dist-tags/")
            name = npm_mod.check_name(urllib.parse.unquote(name))
            return await asyncio.to_thread(repo.npm.set_tag, who, repository, name, tag, None, client_ip(request))
        raise npm_mod.PublishError("npm unpublish isn't supported; remove a version with `alloy npm remove` on the server")

    @app.post("/npm/{repository}/-/npm/v1/security/{rest:path}")
    async def npm_audit(request: Request, repository: str, rest: str):
        r = npm_repo(repository, request)
        if rest not in ("audits", "audits/quick", "advisories/bulk"):  # what npm, pnpm and yarn ask
            raise NotFound(f"no {rest}")
        body = await request.body()
        if len(body) > 16 * 1024**2:
            raise AlloyError("audit request too large")
        prox = npm_first_proxy(request, r)
        if prox is None or prox["id"] not in access(request).full:
            return {}
        h = {"Content-Type": request.headers.get("content-type", "application/json")}
        if request.headers.get("content-encoding"):
            h["Content-Encoding"] = request.headers["content-encoding"]
        return await npm_proxy.forward(prox, "POST", f"-/npm/v1/security/{rest}", body, headers=h)

    @app.delete("/v1/npm/{repository}/packages/{name:path}/versions/{version}")
    def npm_remove(request: Request, repository: str, name: str, version: str,
                   authorization: str | None = Header(None)):
        who = token_from(authorization)
        if who is None:
            raise Forbidden("missing or invalid token")
        repo.npm.remove(who, repository, name, version, client_ip(request))
        return {"removed": f"{name}@{version}"}

    from . import cargo_web

    cargo_web.register(app, templates, repo, cfg, cargo_proxy, access, token_from, serve_blob, client_ip)
    from . import nuget_web

    nuget_web.register(app, templates, repo, cfg, nuget_proxy, access, token_from, serve_blob, client_ip)
    go.register(app, templates, repo, go_proxy, access, find_repo)
    maven.register(app, templates, repo, maven_proxy, access, find_repo)
    conda.register(app, templates, repo, conda_proxy, access, find_repo)
    docker_web.register(app, templates, repo, cfg, docker_proxy, access, find_repo, token_from, serve_blob,
                        client_ip)

    from . import iso_web

    iso_web.register(app, templates, cfg, iso_proxy, find_repo, access)

    @app.get("/healthz")
    def healthz():
        repo.db.connect().execute("SELECT 1")
        root = repo.current_root()
        out = {"ok": True, "version": __version__, "root": root is not None}
        if root is not None:
            out["root_version"] = root["signed"]["version"]
            out["root_expires"] = root["signed"]["expires"]
            warning = repo.root_expiry_warning()
            if warning:
                out["warning"] = warning
        return out

    # --- pages -------------------------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    def index(request: Request):
        conn = repo.db.connect()
        readable = readable_repo_ids(conn, viewer(request))
        rows = conn.execute(
            "SELECT p.name, p.description, r.name repo, r.id repo_id,"
            " (SELECT v.version FROM channels c JOIN versions v ON v.id=c.version_id WHERE c.package_id=p.id AND c.name='stable') stable,"
            " (SELECT max(created) FROM versions WHERE package_id=p.id) updated,"
            " (SELECT coalesce(sum(count),0) FROM downloads WHERE package_id=p.id) downloads"
            " FROM packages p JOIN repositories r ON r.id=p.repository_id ORDER BY p.name"
        ).fetchall()
        rows = [r for r in rows if r["repo_id"] in readable]
        apt_repos = [dict(r) for r in conn.execute(
            "SELECT id, name, type, format, config FROM repositories WHERE format IN ('apt', 'hf', 'pypi', 'snap', 'github', 'npm', 'cargo', 'nuget', 'docker', 'go', 'maven', 'conda', 'iso')"
            " ORDER BY format, type, name")
            if r["id"] in readable]
        for a in apt_repos:
            rc = json.loads(a.pop("config") or "{}")
            a["upstream"] = ", ".join(upstream_hosts(rc)) if a["format"] == "iso" else rc.get("upstream")
        return templates.TemplateResponse(request, "index.html", {"packages": [dict(r) for r in rows],
                                                                  "apt_repos": apt_repos})

    @app.get("/packages/{package}", response_class=HTMLResponse)
    @app.get("/packages/{package}/{version}", response_class=HTMLResponse)
    def package_page(request: Request, package: str, version: str | None = None):
        conn = repo.db.connect()
        p = conn.execute(
            "SELECT p.*, r.name repo FROM packages p JOIN repositories r ON r.id=p.repository_id WHERE p.name=?",
            (package,),
        ).fetchone()
        if p is None or not can_read(conn, viewer(request), conn.execute(
                "SELECT * FROM repositories WHERE id=?", (p["repository_id"],)).fetchone()):
            return templates.TemplateResponse(request, "404.html", {"what": package}, status_code=404)
        channels = [dict(r) for r in conn.execute(
            "SELECT c.name, v.version, c.updated FROM channels c JOIN versions v ON v.id=c.version_id"
            " WHERE c.package_id=? ORDER BY c.name", (p["id"],))]
        versions = [dict(r) for r in conn.execute(
            "SELECT v.*, (SELECT coalesce(sum(count),0) FROM downloads d WHERE d.version_id=v.id) downloads"
            " FROM versions v WHERE package_id=? ORDER BY v.id DESC", (p["id"],))]
        if not versions:
            return templates.TemplateResponse(request, "404.html", {"what": package}, status_code=404)
        chosen = None
        if version:
            chosen = next((v for v in versions if v["version"] == version), None)
            if chosen is None:
                return templates.TemplateResponse(request, "404.html", {"what": f"{package} {version}"}, status_code=404)
        else:
            stable = next((c["version"] for c in channels if c["name"] == "stable"), None)
            chosen = next((v for v in versions if v["version"] == stable), versions[0])
        assets = [dict(a) for a in conn.execute(
            "SELECT * FROM assets WHERE version_id=? ORDER BY name", (chosen["id"],))]
        readme = chosen["readme"] or next((v["readme"] for v in versions if v["readme"]), "")
        return templates.TemplateResponse(request, "package.html", {
            "p": dict(p), "channels": channels, "versions": versions, "v": chosen,
            "assets": assets, "readme": readme,
            "on_channels": [c["name"] for c in channels if c["version"] == chosen["version"]],
        })

    browse.register(app, templates, repo, viewer)
    admin.register(app, templates, repo, viewer, client_ip)
    hooks_web.register(app, templates, repo, viewer, client_ip, principal, dispatcher)
    stats.register(app, templates, repo, cfg, viewer, app.state.traffic)

    # --- sign-in (TG11-Accounts, OpenID Connect) -------------------------------------------------
    def set_cookie(resp: Response, name: str, value: str, max_age: int) -> None:
        resp.set_cookie(name, value, max_age=max_age, httponly=True, samesite="lax",
                        secure=accounts.secure_cookies, path="/")

    def login_error(request: Request, message: str, status: int = 400):
        return templates.TemplateResponse(request, "login_error.html", {"message": message}, status_code=status)

    @app.get("/auth/login", include_in_schema=False)
    async def login(request: Request, next: str = "/"):
        if not accounts.enabled:
            return login_error(request, "Sign-in is not set up on this server yet.", 404)
        try:
            url, state = await accounts.login_url(safe_next(next))
        except (LoginFailed, httpx.HTTPError) as e:
            log.warning("sign-in start failed: %s", e)
            return login_error(request, f"Could not reach {cfg.accounts.provider_name}: {e}", 502)
        resp = RedirectResponse(url, status_code=303)
        set_cookie(resp, STATE_COOKIE, state, 600)
        return resp

    @app.get("/auth/callback", include_in_schema=False)
    async def login_callback(request: Request, code: str | None = None, state: str | None = None,
                             error: str | None = None, error_description: str | None = None):
        if not accounts.enabled:
            return login_error(request, "Sign-in is not set up on this server yet.", 404)
        if error:
            return login_error(request, f"{cfg.accounts.provider_name} said: {error_description or error}")
        if not code or not state:
            return login_error(request, "The sign-in response was missing its code.")
        try:
            uid, dest = await accounts.finish_login(code, state, request.cookies.get(STATE_COOKIE), client_ip(request))
        except (LoginFailed, httpx.HTTPError) as e:
            log.warning("sign-in failed: %s", e)
            return login_error(request, str(e))
        resp = RedirectResponse(dest, status_code=303)
        resp.delete_cookie(STATE_COOKIE, path="/")
        set_cookie(resp, SESSION_COOKIE, accounts.start_session(uid, client_ip(request)),
                   cfg.accounts.session_days * 86400)
        return resp

    @app.post("/auth/logout", include_in_schema=False)
    def logout(request: Request, csrf: str = Form("")):
        if request.cookies.get(SESSION_COOKIE):
            personal.check_csrf(request.cookies.get(SESSION_COOKIE), csrf)
        accounts.end_session(request.cookies.get(SESSION_COOKIE))
        resp = RedirectResponse("/", status_code=303)
        resp.delete_cookie(SESSION_COOKIE, path="/")
        return resp

    @app.get("/auth/me")
    def me(request: Request):
        u = viewer(request)
        if u is None:
            return JSONResponse({"signed_in": False, "accounts_enabled": accounts.enabled})
        return {"signed_in": True, "username": u.username, "name": u.display_name, "admin": u.is_admin}

    def account_context(request: Request, u) -> dict:
        conn = repo.db.connect()
        owned = [dict(r) for r in conn.execute(
            "SELECT name, type, format, visibility FROM repositories WHERE owner_id=? ORDER BY name", (u.id,))]
        member = [dict(r) for r in conn.execute(
            "SELECT r.name, r.type, r.format, r.visibility, m.role FROM repository_members m"
            " JOIN repositories r ON r.id=m.repository_id WHERE m.user_id=? ORDER BY r.name", (u.id,))]
        return {"u": u, "owned": owned, "member": member, "orgs": orgs.user_orgs(conn, u.id), "tokens": personal.list_for(conn, u.id),
                "writable": personal.writable_repos(conn, u), "read_only": personal.read_only_repos(conn, u), "csrf": personal.csrf_token(request.cookies.get(SESSION_COOKIE)),
                "expiry_choices": personal.EXPIRY_CHOICES, "default_expiry": personal.DEFAULT_EXPIRY,
                "actions": personal.ACTIONS,
                "ssh_keys": sshkeys.list_for(conn, u.id), "ssh_service": repo.ssh_host_info(),
                "ssh_expiry_choices": sshkeys.EXPIRY_CHOICES, "ssh_default_expiry": sshkeys.DEFAULT_EXPIRY}

    @app.get("/account", response_class=HTMLResponse)
    def account_page(request: Request):
        u = viewer(request)
        if u is None:
            return RedirectResponse("/auth/login?next=/account", status_code=303)
        return templates.TemplateResponse(request, "account.html", account_context(request, u))

    # --- personal tokens (like GitHub's personal access tokens) ----------------------------------
    @app.post("/account/tokens", response_class=HTMLResponse, include_in_schema=False)
    def account_token_create(request: Request, csrf: str = Form(""), name: str = Form(""),
                             actions: list[str] = Form([]), pattern: str = Form("*"),
                             repos: list[int] = Form([]), days: str = Form(personal.DEFAULT_EXPIRY)):
        u = viewer(request)
        if u is None:
            return RedirectResponse("/auth/login?next=/account", status_code=303)
        ctx_extra: dict = {"form": {"name": name, "actions": actions, "pattern": pattern, "repos": repos, "days": days}}
        status = 200
        try:
            personal.check_csrf(request.cookies.get(SESSION_COOKIE), csrf)
            with repo.db.connect() as conn:
                token, info = personal.create(conn, u, name, actions, pattern, repos, days, client_ip(request))
            ctx_extra = {"new_token": token, "new_info": info}
        except AlloyError as e:
            ctx_extra["error"] = str(e)
            status = e.status
        ctx = account_context(request, u)
        ctx.update(ctx_extra)
        resp = templates.TemplateResponse(request, "account.html", ctx, status_code=status)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.post("/account/tokens/{token_id}/revoke", include_in_schema=False)
    def account_token_revoke(request: Request, token_id: int, csrf: str = Form("")):
        u = viewer(request)
        if u is None:
            return RedirectResponse("/auth/login?next=/account", status_code=303)
        personal.check_csrf(request.cookies.get(SESSION_COOKIE), csrf)
        with repo.db.connect() as conn:
            personal.revoke(conn, u, token_id, client_ip(request))
        return RedirectResponse("/account#tokens", status_code=303)

    # --- SSH keys for the read-only rsync service -------------------------------------------------
    def user_of(p: auth.Principal):
        if not p.user:
            raise Forbidden("SSH keys belong to people: use a personal token (alloyctl login)")
        if p.read_only:
            raise Forbidden("a read-only token can't manage SSH keys")
        r = repo.db.connect().execute("SELECT * FROM users WHERE id=? AND disabled=0", (p.user_id,)).fetchone()
        if r is None:
            raise Forbidden("account not found or disabled")
        return User.from_row(r)

    @app.post("/account/ssh-keys", response_class=HTMLResponse, include_in_schema=False)
    def account_ssh_key_add(request: Request, csrf: str = Form(""), name: str = Form(""), public_key: str = Form(""),
                            days: int = Form(sshkeys.DEFAULT_EXPIRY)):
        u = viewer(request)
        if u is None:
            return RedirectResponse("/auth/login?next=/account", status_code=303)
        ctx_extra: dict = {}
        status = 200
        try:
            personal.check_csrf(request.cookies.get(SESSION_COOKIE), csrf)
            with repo.db.connect() as conn:
                ctx_extra["new_ssh_key"] = sshkeys.add(conn, u, public_key, name, days, ip=client_ip(request),
                                                       audit=repo.audit)
            repo.write_ssh_keys()
        except AlloyError as e:
            ctx_extra["ssh_error"] = str(e)
            ctx_extra["ssh_form"] = {"name": name, "public_key": public_key, "days": days}
            status = e.status
        ctx = account_context(request, u)
        ctx.update(ctx_extra)
        return templates.TemplateResponse(request, "account.html", ctx, status_code=status)

    @app.post("/account/ssh-keys/{key_id}/revoke", include_in_schema=False)
    def account_ssh_key_revoke(request: Request, key_id: int, csrf: str = Form("")):
        u = viewer(request)
        if u is None:
            return RedirectResponse("/auth/login?next=/account", status_code=303)
        personal.check_csrf(request.cookies.get(SESSION_COOKIE), csrf)
        with repo.db.connect() as conn:
            sshkeys.revoke(conn, u, key_id, ip=client_ip(request), audit=repo.audit)
        repo.write_ssh_keys()
        return RedirectResponse("/account#ssh-keys", status_code=303)

    @app.get("/v1/ssh-keys")
    def ssh_keys_list(authorization: str | None = Header(None)):
        u = user_of(principal(authorization))
        return {"keys": sshkeys.list_for(repo.db.connect(), u.id), "service": repo.ssh_host_info()}

    @app.post("/v1/ssh-keys", status_code=201)
    async def ssh_keys_add(request: Request, authorization: str | None = Header(None)):
        p = principal(authorization)
        u = user_of(p)
        try:
            body = await request.json()
        except ValueError:
            body = {}
        body = body if isinstance(body, dict) else {}
        days = body.get("days", sshkeys.DEFAULT_EXPIRY)
        with repo.db.connect() as conn:
            r = sshkeys.add(conn, u, str(body.get("public_key", "")), str(body.get("name", "")),
                            int(days) if isinstance(days, int) else -1, actor=p.actor, ip=client_ip(request),
                            audit=repo.audit)
        repo.write_ssh_keys()
        return r

    @app.delete("/v1/ssh-keys/{key_id}")
    def ssh_keys_revoke(request: Request, key_id: int, authorization: str | None = Header(None)):
        p = principal(authorization)
        u = user_of(p)
        with repo.db.connect() as conn:
            r = sshkeys.revoke(conn, u, key_id, actor=p.actor, ip=client_ip(request), audit=repo.audit)
        repo.write_ssh_keys()
        return r

    @app.get("/v1/tokens/current")
    def token_current(authorization: str | None = Header(None)):
        """Who this bearer token is: name, user, scopes, repositories, expiry. Never the secret."""
        p = principal(authorization)
        return personal.describe_principal(repo.db.connect(), p)

    @app.delete("/v1/tokens/current")
    def token_revoke_current(request: Request, authorization: str | None = Header(None)):
        """`alloyctl logout`: a token can always revoke itself."""
        p = principal(authorization)
        with repo.db.connect() as conn:
            conn.execute("UPDATE tokens SET revoked=1 WHERE id=?", (p.token_id,))
            repo.audit(conn, p.actor, "token.revoke", p.name, {"self": True}, client_ip(request))
        return {"revoked": p.name}

    # --- alloyctl login (device authorization against this Alloy, signed in with TG11-Accounts) ---
    def require_accounts():
        if not accounts.enabled:
            raise NotFound("sign-in is not set up on this server")

    @app.post("/v1/cli/login")
    async def cli_login_start(request: Request):
        require_accounts()
        try:
            body = await request.json()
        except ValueError:
            body = {}
        with repo.db.connect() as conn:
            r = personal.start_login(conn, str((body or {}).get("client_name", "")), client_ip(request))
        r["verification_uri"] = f"{cfg.public_url}/cli/activate"
        r["verification_uri_complete"] = f"{cfg.public_url}/cli/activate?code={r['user_code']}"
        return JSONResponse(r, headers={"Cache-Control": "no-store"})

    @app.post("/v1/cli/login/token")
    async def cli_login_poll(request: Request):
        require_accounts()
        try:
            body = await request.json()
        except ValueError:
            body = {}
        try:
            with repo.db.connect() as conn:
                r = personal.poll(conn, str((body or {}).get("device_code", "")), client_ip(request))
        except personal.LoginPending as e:
            return JSONResponse({"error": e.code, "error_description": str(e)}, status_code=400,
                                headers={"Cache-Control": "no-store"})
        r["server"] = cfg.public_url
        return JSONResponse(r, headers={"Cache-Control": "no-store"})

    @app.get("/cli/activate", response_class=HTMLResponse, include_in_schema=False)
    def cli_activate_page(request: Request, code: str = ""):
        if not accounts.enabled:
            return login_error(request, "Sign-in is not set up on this server yet.", 404)
        u = viewer(request)
        if u is None:
            c = personal.normalize_user_code(code)
            nxt = "/cli/activate" + (f"?code={c}" if c else "")
            return RedirectResponse("/auth/login?" + urllib.parse.urlencode({"next": nxt}), status_code=303)
        conn = repo.db.connect()
        login = personal.pending(conn, code) if code else None
        ctx = account_context(request, u)
        ctx.update({"code": personal.normalize_user_code(code) or code, "login": login,
                    "unknown": bool(code) and login is None})
        resp = templates.TemplateResponse(request, "cli_activate.html", ctx)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.post("/cli/activate", response_class=HTMLResponse, include_in_schema=False)
    def cli_activate(request: Request, csrf: str = Form(""), code: str = Form(""), decision: str = Form(""),
                     name: str = Form(""), actions: list[str] = Form([]), pattern: str = Form("*"),
                     repos: list[int] = Form([]), days: str = Form(personal.DEFAULT_EXPIRY)):
        u = viewer(request)
        if u is None:
            return RedirectResponse("/auth/login?next=/cli/activate", status_code=303)
        personal.check_csrf(request.cookies.get(SESSION_COOKIE), csrf)
        try:
            with repo.db.connect() as conn:
                row = personal.decide(conn, u, code, decision == "approve", name, actions, pattern, repos, days,
                                      client_ip(request))
        except AlloyError as e:
            ctx = account_context(request, u)
            conn = repo.db.connect()
            ctx.update({"code": personal.normalize_user_code(code) or code, "login": personal.pending(conn, code),
                        "unknown": personal.pending(conn, code) is None, "error": str(e),
                        "form": {"name": name, "actions": actions, "pattern": pattern, "repos": repos, "days": days}})
            return templates.TemplateResponse(request, "cli_activate.html", ctx, status_code=e.status)
        return templates.TemplateResponse(request, "cli_done.html",
                                          {"approved": decision == "approve", "client_name": row["client_name"]})

    # Every GET route answers HEAD too (link checkers, `curl -I`, download managers asking for the size).
    # FastAPI routes only take the methods they list; uvicorn leaves the body out of a HEAD answer.
    from fastapi.routing import APIRoute

    for route in app.router.routes:
        if isinstance(route, APIRoute) and "GET" in route.methods:
            route.methods.add("HEAD")
    return app


def _filesize(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def _code_filter(body, lang: str = ""):
    """`{% filter code("sh") %}...{% endfilter %}`: the block is already HTML-escaped by Jinja,
    so unescape it back to text before highlighting (which escapes again)."""
    from markupsafe import Markup

    return Markup(highlight.code_block(Markup(str(body)).unescape(), lang))
