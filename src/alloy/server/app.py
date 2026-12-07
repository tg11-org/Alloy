"""HTTP API and download pages."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
from pathlib import Path

from fastapi import FastAPI, File, Form, Header, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markdown_it import MarkdownIt

from .. import __version__
from ..config import Config
from . import auth
from .service import AlloyError, Forbidden, NotFound, Repository, Upload

log = logging.getLogger("alloy")
HERE = Path(__file__).parent
_md = MarkdownIt("commonmark", {"html": False, "linkify": False})


def create_app(cfg: Config, repo: Repository | None = None, resign_interval: float = 3600) -> FastAPI:
    repo = repo or Repository(cfg)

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
                    except Exception:  # keep serving; the next pass retries
                        log.exception("re-sign failed")
                    await asyncio.sleep(resign_interval)
            task = asyncio.create_task(loop())
        yield
        if task:
            task.cancel()

    app = FastAPI(title="Alloy", version=__version__, lifespan=lifespan, docs_url="/api/docs", redoc_url=None)
    app.state.repo = repo
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.filters["markdown"] = lambda text: _md.render(text or "")
    templates.env.filters["filesize"] = _filesize
    templates.env.globals["site_name"] = cfg.site_name
    templates.env.globals["public_url"] = cfg.public_url
    templates.env.globals["alloy_version"] = __version__

    trusted = [ipaddress.ip_network(p, strict=False) for p in cfg.trusted_proxies]

    def client_ip(request: Request) -> str | None:
        ip = request.client.host if request.client else None
        try:
            if ip and any(ipaddress.ip_address(ip) in n for n in trusted):
                for h in ("cf-connecting-ip", "x-forwarded-for"):
                    if request.headers.get(h):
                        return request.headers[h].split(",")[0].strip()
        except ValueError:
            pass
        return ip

    def principal(authorization: str | None) -> auth.Principal:
        if not authorization or not authorization.lower().startswith("bearer "):
            raise Forbidden("missing bearer token")
        with repo.db.connect() as conn:
            p = auth.lookup(conn, authorization[7:].strip())
        if p is None:
            raise Forbidden("invalid or revoked token")
        return p

    @app.exception_handler(AlloyError)
    async def alloy_error(request: Request, exc: AlloyError):
        return JSONResponse({"error": str(exc)}, status_code=exc.status)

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
    def timestamp():
        return meta_response(repo.latest_meta("timestamp"), 30)

    @app.get("/v1/metadata/packages/{package}.json")
    def package_meta(package: str):
        return meta_response(repo.latest_meta("package", package), 30)

    @app.get("/v1/metadata/packages/{package}/{version}.json")
    def package_meta_version(package: str, version: int):
        return meta_response(repo.meta_version("package", version, package), 86400)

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
    def latest(package: str, channel: str):
        return JSONResponse(describe(package, channel), headers={"Cache-Control": "public, max-age=30"})

    @app.get("/files/{package}/{version}/{name}")
    def download(package: str, version: str, name: str):
        a, path = repo.asset(package, version, name)
        if not path.is_file():
            raise NotFound("file missing from storage")
        repo.count_download(a["pid"], a["vid"])
        return FileResponse(
            path, filename=name, media_type="application/octet-stream",
            headers={"Cache-Control": "public, max-age=31536000, immutable", "X-Alloy-SHA256": a["sha256"]},
        )

    @app.get("/healthz")
    def healthz():
        repo.db.connect().execute("SELECT 1")
        return {"ok": True, "version": __version__, "root": repo.current_root() is not None}

    # --- pages -------------------------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    def index(request: Request):
        conn = repo.db.connect()
        rows = conn.execute(
            "SELECT p.name, p.description, r.name repo,"
            " (SELECT v.version FROM channels c JOIN versions v ON v.id=c.version_id WHERE c.package_id=p.id AND c.name='stable') stable,"
            " (SELECT max(created) FROM versions WHERE package_id=p.id) updated,"
            " (SELECT coalesce(sum(count),0) FROM downloads WHERE package_id=p.id) downloads"
            " FROM packages p JOIN repositories r ON r.id=p.repository_id ORDER BY p.name"
        ).fetchall()
        return templates.TemplateResponse(request, "index.html", {"packages": [dict(r) for r in rows]})

    @app.get("/packages/{package}", response_class=HTMLResponse)
    @app.get("/packages/{package}/{version}", response_class=HTMLResponse)
    def package_page(request: Request, package: str, version: str | None = None):
        conn = repo.db.connect()
        p = conn.execute(
            "SELECT p.*, r.name repo FROM packages p JOIN repositories r ON r.id=p.repository_id WHERE p.name=?",
            (package,),
        ).fetchone()
        if p is None:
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

    return app


def _filesize(n: int) -> str:
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)
