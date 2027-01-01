"""HTTP routes for ISO proxies: /iso/<repo>/ and its page."""

from __future__ import annotations

from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response

from .iso import IsoProxy
from .iso_sources import SOURCES
from .traffic import downloading


def register(app: FastAPI, templates, cfg, proxy: IsoProxy, find_repo, access) -> None:
    def iso_repo(request: Request, repository: str, distro: str = ""):
        """For one distribution, or without one for the page that lists them."""
        r = find_repo(request, repository, "iso", "ISO", page=not distro)
        if distro:
            access(request).check(r, distro)
        return r

    # "Newest" changes: no-store, so that neither Cloudflare nor a browser keeps an old answer.
    FRESH = {"Cache-Control": "no-store"}

    def checksum(r, img) -> Response:
        return PlainTextResponse(f"{img.sha256}  {img.file}\n",
                                 headers={**FRESH, "X-Alloy-Signature": proxy.signature(r, img)["status"]})

    @app.get("/iso/{repository}/", response_class=HTMLResponse)
    @app.get("/iso/{repository}", response_class=HTMLResponse)
    def iso_page(request: Request, repository: str):
        r = iso_repo(request, repository)
        s = proxy.settings(r)
        return templates.TemplateResponse(request, "iso.html", {
            "r": dict(r), "sources": [SOURCES[d] for d in s["distros"]], "max_file_bytes": s["max_file"],
            "max_cache_bytes": cfg.iso.max_cache_bytes, "images": proxy.cached_images(r), "running": proxy.in_progress(r),
            "require_signatures": cfg.iso.require_signatures})

    @app.get("/iso/{repository}/{distro}/{edition}/latest.json")
    async def iso_latest_json(request: Request, repository: str, distro: str, edition: str,
                              arch: str | None = None, release: str | None = None):
        r = iso_repo(request, repository, distro)
        return JSONResponse(proxy.describe(r, await proxy.latest(r, distro, edition, arch, release)), headers=FRESH)

    @app.get("/iso/{repository}/{distro}/{edition}/latest.iso")
    async def iso_latest(request: Request, repository: str, distro: str, edition: str,
                         arch: str | None = None, release: str | None = None):
        r = iso_repo(request, repository, distro)
        img = await proxy.latest(r, distro, edition, arch, release)
        return Response(status_code=302, headers={
            **FRESH, "Location": f"/iso/{quote(r['name'])}/{distro}/{quote(img.file)}", "X-Alloy-SHA256": img.sha256,
            "X-Alloy-Signature": proxy.signature(r, img)["status"]})

    @app.get("/iso/{repository}/{distro}/{edition}/latest.iso.sha256")
    async def iso_latest_sum(request: Request, repository: str, distro: str, edition: str,
                             arch: str | None = None, release: str | None = None):
        r = iso_repo(request, repository, distro)
        img = await proxy.latest(r, distro, edition, arch, release)
        return checksum(r, img)

    @app.get("/iso/{repository}/{distro}/{file}")
    async def iso_file(request: Request, repository: str, distro: str, file: str):
        r = iso_repo(request, repository, distro)
        img = await proxy.find(r, distro, file.removesuffix(".sha256"))
        if file.endswith(".sha256"):
            return checksum(r, img)
        downloading()
        return await proxy.serve(request, r, img)
