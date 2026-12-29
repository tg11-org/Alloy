"""HTTP routes for Docker image proxies: the registry API at /v2/ and a page at /docker/<repo>/.

The registry API has to be at the root of the host, so the first part of the image name picks the Alloy repository:
`alloy.tg11.org/ghcr/owner/app` is /v2/ghcr/owner/app/... here. Only pulling is implemented.

Signing in follows the registry token protocol. /v2/ always answers a request without credentials with a 401 that names
/v2/token; clients then ask that for a token, with what `docker login` stored if there is anything. Alloy has no
second kind of token: whoever logs in with an Alloy token gets that same token back, everybody else the word "guest".
It has to be a Bearer challenge because clients without a login give up on a Basic one, even for public images, and
it has to come from /v2/ because the older Docker engine looks for it only there.
"""

from __future__ import annotations

import re
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse

from .docker import DockerProxy
from .ratelimit import token_in
from .service import AlloyError, NotFound

GUEST = "guest"
API = {"Docker-Distribution-Api-Version": "registry/2.0"}
CODES = {401: "UNAUTHORIZED", 403: "DENIED", 404: "NAME_UNKNOWN", 429: "TOOMANYREQUESTS", 502: "UNAVAILABLE"}
PATH_RE = re.compile(r"([^/]+)/(.+)/(manifests|blobs)/([^/]+)")
TAGS_RE = re.compile(r"([^/]+)/(.+)/tags/list")


class LoginNeeded(AlloyError):
    status = 401


def errors(exc: AlloyError) -> list[dict]:
    """The registry API's error format, which docker shows to the user."""
    return [{"code": getattr(exc, "code", None) or CODES.get(exc.status, "UNKNOWN"), "message": str(exc)}]


def register(app: FastAPI, templates, repo, cfg, proxy: DockerProxy, access, find_repo, token_from) -> None:
    """access, find_repo and token_from are create_app's helpers."""

    @app.exception_handler(LoginNeeded)
    async def login_needed(request: Request, exc: LoginNeeded):
        host = cfg.public_url.partition("://")[2]
        return JSONResponse({"error": str(exc), "errors": errors(exc)}, status_code=401, headers={
            **API, "WWW-Authenticate": f'Bearer realm="{cfg.public_url}/v2/token",service="{host}"'})

    def find(request: Request, name: str, image: str):
        """(repository, full image name) if this request may read it."""
        try:
            r = find_repo(request, name, "docker", "Docker")
        except NotFound:
            if token_from(request.headers.get("authorization")) is None:
                # The same for a private repository and one that doesn't exist.
                raise LoginNeeded(f"no public Docker repository {name}; a private one needs docker login with an Alloy"
                                  " token as the password") from None
            raise
        image = proxy.image(r, image)
        access(request).check(r, image)
        return r, image

    @app.get("/v2/")
    @app.get("/v2")
    def docker_ping(request: Request):
        given = request.headers.get("authorization")
        if token_from(given) is None and given != f"Bearer {GUEST}":
            raise LoginNeeded("authentication required")
        return JSONResponse({}, headers=API)

    @app.get("/v2/token")
    def docker_token(request: Request):
        given = request.headers.get("authorization")
        token = GUEST
        if given:
            if token_from(given) is None:
                raise LoginNeeded("the password must be a valid Alloy token (alloy_...); make one on the Account page")
            token = token_in({"authorization": given})
        return JSONResponse({"token": token, "access_token": token, "expires_in": 300},
                            headers={"Cache-Control": "no-store"})

    @app.api_route("/v2/{path:path}", methods=["GET", "HEAD"])
    async def docker_api(request: Request, path: str):
        head = request.method == "HEAD"
        m = PATH_RE.fullmatch(path)
        if m:
            r, image = find(request, m[1], m[2])
            if m[3] == "manifests":
                resp = await proxy.manifest(r, image, m[4], head)
            else:
                resp = await proxy.blob(r, image, m[4], head, request.headers.get("range"))
            resp.headers.update(API)
            return resp
        m = TAGS_RE.fullmatch(path)
        if m:
            r, image = find(request, m[1], m[2])
            q = request.query_params
            tags, more = await proxy.tags(r, image, q.get("n"), q.get("last"))
            h = dict(API)
            if more:
                h["Link"] = f'</v2/{quote(path)}?{more}>; rel="next"'
            return JSONResponse({"name": f"{m[1]}/{m[2]}", "tags": tags}, headers=h)
        raise NotFound("Alloy's Docker repositories only serve pulls: manifests, blobs and tag lists")

    @app.get("/docker/{repository}/", response_class=HTMLResponse)
    @app.get("/docker/{repository}", response_class=HTMLResponse)
    def docker_page(request: Request, repository: str):
        r = find_repo(request, repository, "docker", "Docker", page=True)
        s = proxy.settings(r)
        return templates.TemplateResponse(request, "docker.html", {
            "r": dict(r), "upstream": s["upstream"], "source": s["host"], "allow": s["allow"],
            "max_file_bytes": s["max_file"], "login": bool(s["username"] and s["token_file"]),
            "host": cfg.public_url.partition("://")[2], "images": proxy.cached_images(r)})
