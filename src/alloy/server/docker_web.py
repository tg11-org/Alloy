"""HTTP routes for Docker repositories: the registry API at /v2/ and a page at /docker/<repo>/.

The registry API has to be at the root of the host, so the first part of the image name picks the Alloy repository:
`alloy.tg11.org/ghcr/owner/app` is /v2/ghcr/owner/app/... here. Pulling works from proxies (docker) and hosted repositories (docker_hosted); pushing,
deleting and the referrers list only for hosted ones.

Signing in follows the registry token protocol. /v2/ always answers a request without credentials with a 401 that names
/v2/token; clients then ask that for a token, with what `docker login` stored if there is anything. Alloy has no
second kind of token: whoever logs in with an Alloy token gets that same token back, everybody else the word "guest".
It has to be a Bearer challenge because clients without a login give up on a Basic one, even for public images, and
it has to come from /v2/ because the older Docker engine looks for it only there.
"""

from __future__ import annotations

import asyncio
import re
from urllib.parse import quote

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from starlette.requests import ClientDisconnect

from . import traffic
from .docker import FOREVER, MAX_MANIFEST_BYTES, BlobUnknown, DockerProxy
from .docker_hosted import OCI_INDEX, TooBig, UploadInvalid, UploadUnknown, check_image
from .ratelimit import token_in
from .service import AlloyError, Forbidden, NotFound

GUEST = "guest"
API = {"Docker-Distribution-Api-Version": "registry/2.0"}
CODES = {401: "UNAUTHORIZED", 403: "DENIED", 404: "NAME_UNKNOWN", 405: "UNSUPPORTED", 429: "TOOMANYREQUESTS", 502: "UNAVAILABLE"}
NO_SUCH_PATH = "nothing here; image names under this address are <repository>/<image>, such as docker-hub/alpine"
PATH_RE = re.compile(r"([^/]+)/(.+)/(manifests|blobs|referrers)/([^/]+)")
UPLOAD_RE = re.compile(r"([^/]+)/(.+)/blobs/uploads(?:/([^/]*))?")
CHUNK_RE = re.compile(r"(?:bytes[ =])?(\d+)-(\d+)(?:/.*)?")
TAGS_RE = re.compile(r"([^/]+)/(.+)/tags/list")


class LoginNeeded(AlloyError):
    status = 401


class NotSupported(AlloyError):
    status = 405


def errors(exc: AlloyError) -> list[dict]:
    """The registry API's error format, which docker shows to the user."""
    return [{"code": getattr(exc, "code", None) or CODES.get(exc.status, "UNKNOWN"), "message": str(exc)}]


def register(app: FastAPI, templates, repo, cfg, proxy: DockerProxy, access, find_repo, token_from, serve_blob,
             client_ip) -> None:
    """access, find_repo, token_from, serve_blob and client_ip are create_app's helpers."""
    hosted = repo.docker

    @app.exception_handler(LoginNeeded)
    async def login_needed(request: Request, exc: LoginNeeded):
        host = cfg.public_url.partition("://")[2]
        return JSONResponse({"error": str(exc), "errors": errors(exc)}, status_code=401, headers={
            **API, "WWW-Authenticate": f'Bearer realm="{cfg.public_url}/v2/token",service="{host}"'})

    def docker_repo(name: str):
        return repo.db.connect().execute("SELECT * FROM repositories WHERE name=? AND format='docker'", (name,)).fetchone()

    def writer(request: Request, name: str, image: str, action: str):
        """(token, repository) if this request may change the image."""
        who, r = token_from(request.headers.get("authorization")), docker_repo(name)
        if r is not None and r["type"] != "hosted" and access(request).sees(r["id"]):
            raise NotSupported(f"{name} is a {r['type']} for another registry; images can only be pushed to a hosted repository")
        if who is None:
            raise LoginNeeded("pushing needs docker login with an Alloy token as the password")
        allowed = r is not None and hosted.may(who, r, image, action)
        if r is None or r["type"] != "hosted" or not (allowed or access(request).sees(r["id"])):
            raise NotFound(f"no Docker repository {name}")
        if not allowed:
            raise Forbidden(f"this token may not {action} {image} in {name}")
        check_image(image)
        return who, r

    def find(request: Request, name: str, image: str):
        """(repository, full image name) if this request may read it."""
        if request.method == "HEAD":  # a push asks what is there already, also with a token that can't download
            who = token_from(request.headers.get("authorization"))
            row = who and docker_repo(name)
            if row and row["type"] == "hosted" and hosted.may(who, row, image, "publish"):
                return row, check_image(image)
        try:
            r = find_repo(request, name, "docker", "Docker")
        except NotFound:
            if token_from(request.headers.get("authorization")) is None:
                # The same for a private repository and one that doesn't exist.
                raise LoginNeeded(f"no public Docker repository {name}; a private one needs docker login with an Alloy"
                                  " token as the password") from None
            raise
        image = check_image(image) if r["type"] == "hosted" else proxy.image(r, image)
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
        m = UPLOAD_RE.fullmatch(path)
        if m and m[3]:  # how much of an upload has arrived
            who, r = writer(request, m[1], m[2], "publish")
            up = hosted.uploads.get(m[3], who, r, m[2])
            return Response(status_code=204, headers=progress(m[1], m[2], up))
        m = PATH_RE.fullmatch(path)
        if m:
            r, image = find(request, m[1], m[2])
            if m[3] == "blobs":
                traffic.downloading()
            if r["type"] == "hosted":
                return await asyncio.to_thread(hosted_get, request, r, image, m[3], m[4], head)
            if m[3] == "referrers":
                raise NotFound("a proxy has no list of referrers")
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
            if r["type"] == "hosted":
                tags, more = await asyncio.to_thread(hosted.tags, r, image, q.get("n"), q.get("last"))
            else:
                tags, more = await proxy.tags(r, image, q.get("n"), q.get("last"))
            h = dict(API)
            if more:
                h["Link"] = f'</v2/{quote(path)}?{more}>; rel="next"'
            return JSONResponse({"name": f"{m[1]}/{m[2]}", "tags": tags}, headers=h)
        raise NotFound(NO_SUCH_PATH)

    # --- hosted repositories -------------------------------------------------------------------

    def hosted_get(request: Request, r, image: str, kind: str, ref: str, head: bool):
        if kind == "referrers":
            wanted = request.query_params.get("artifactType")
            h = {**API, "Cache-Control": "public, no-cache", **({"OCI-Filters-Applied": "artifactType"} if wanted else {})}
            return JSONResponse(hosted.referrers(r, image, ref, wanted), headers=h, media_type=OCI_INDEX)
        if kind == "manifests":
            m = hosted.manifest(r, image, ref)
            return Response(b"" if head else m["body"], media_type=m["media_type"], headers={
                **API, "Docker-Content-Digest": m["digest"], "ETag": f'"{m["digest"]}"', "Content-Length": str(m["size"]),
                "Cache-Control": FOREVER if ":" in ref else "public, no-cache"})
        b = hosted.blob(r, image, ref)
        h = {**API, "Docker-Content-Digest": ref, "ETag": f'"{ref}"', "Cache-Control": FOREVER}
        if head:  # answered here, since a bucket's signed download address doesn't take HEAD
            hosted.keep(b)
            return Response(headers={**h, "Content-Length": str(b["size"]), "Accept-Ranges": "bytes"},
                            media_type="application/octet-stream")
        return serve_blob(b["sha256"], "application/octet-stream", h)

    def progress(name: str, image: str, up) -> dict:
        """Headers that tell the client where to send the next piece. An empty upload is 0-0, as in other registries."""
        return {**API, "Location": f"/v2/{quote(name)}/{image}/blobs/uploads/{up.id}", "Docker-Upload-UUID": up.id,
                "Range": f"0-{max(up.size - 1, 0)}", "Content-Length": "0"}

    def stored(name: str, image: str, kind: str, digest: str, **more) -> Response:
        return Response(status_code=201, headers={
            **API, "Location": f"/v2/{quote(name)}/{image}/{kind}/{digest}", "Docker-Content-Digest": digest,
            "Content-Length": "0", **more})

    @app.api_route("/v2/{path:path}", methods=["POST", "PUT", "PATCH", "DELETE"])
    async def docker_write(request: Request, path: str):
        method, q = request.method, request.query_params
        m = UPLOAD_RE.fullmatch(path)
        if m:
            name, image, uid = m[1], m[2], m[3]
            who, r = writer(request, name, image, "publish")
            if method == "POST" and not uid:
                if q.get("mount") and mount(request, r, image, q["mount"], q.get("from", "")):
                    return stored(name, image, "blobs", q["mount"])
                up = await asyncio.to_thread(hosted.uploads.start, who, r, image)
                if not q.get("digest"):
                    return Response(status_code=202, headers=progress(name, image, up))
                uid = up.id  # the whole layer in this one request
            elif not uid or method == "POST":
                raise NotSupported("not something to do with an upload")
            return await upload(request, who, r, name, image, uid)
        m = PATH_RE.fullmatch(path)
        if m and m[3] == "manifests" and method in ("PUT", "DELETE"):
            name, image, ref = m[1], m[2], m[4]
            who, r = writer(request, name, image, "publish" if method == "PUT" else "delete")
            if method == "DELETE":
                await asyncio.to_thread(hosted.remove, who, name, image, ref, client_ip(request))
                return Response(status_code=202, headers=API)
            body = bytearray()
            async for piece in request.stream():
                body += piece
                if len(body) > MAX_MANIFEST_BYTES:
                    raise TooBig(f"the manifest is too large (at most {MAX_MANIFEST_BYTES} bytes)")
            digest, subject = await asyncio.to_thread(hosted.put_manifest, who, name, image, ref, bytes(body),
                                                      request.headers.get("content-type", ""), client_ip(request))
            return stored(name, image, "manifests", digest, **({"OCI-Subject": subject} if subject else {}))
        if m and m[3] == "blobs" and method == "DELETE":
            writer(request, m[1], m[2], "delete")
            raise NotSupported("layers aren't deleted one by one; they go when no manifest needs them any more")
        if path == "token":
            raise NotSupported("ask for tokens with GET")
        raise NotFound(NO_SUCH_PATH)

    def mount(request: Request, r, image: str, digest: str, source: str) -> bool:
        """Reuse a layer of another image here instead of uploading it, if this request may download that image. That it
        may push there isn't enough: the layer could then be read through this one."""
        name, _, src_image = source.partition("/")
        src = docker_repo(name)
        if src is None or src["type"] != "hosted" or not src_image:
            return False
        return access(request).may_read(src, src_image) and hosted.mount(r, image, src, src_image, digest)

    async def upload(request: Request, who, r, name: str, image: str, uid: str):
        """PATCH adds to an upload, PUT (or POST with a digest) may add the last piece and finishes it."""
        method, digest = request.method, request.query_params.get("digest", "")
        try:
            up = hosted.uploads.get(uid, who, r, image)
            async with up.lock:
                hosted.uploads.get(uid, who, r, image)  # another request may have finished it meanwhile
                if method == "DELETE":
                    hosted.uploads.drop(uid)
                    return Response(status_code=204, headers=API)
                given = request.headers.get("content-range")
                chunk = CHUNK_RE.fullmatch(given.strip()) if given else None
                if given and not chunk:
                    raise UploadInvalid(f"not a valid Content-Range: {given[:100]}")
                if chunk and int(chunk[1]) != up.size:
                    return JSONResponse({"errors": [{"code": "BLOB_UPLOAD_INVALID", "message":
                                         f"this piece starts at {chunk[1]}, but {up.size} bytes have arrived"}]},
                                        status_code=416, headers={k: v for k, v in progress(name, image, up).items()
                                                                  if k != "Content-Length"})
                want = int(chunk[2]) - int(chunk[1]) + 1 if chunk else None

                async def body():
                    n = 0
                    async for piece in request.stream():
                        n += len(piece)
                        yield piece
                    if want is not None and n != want:
                        raise UploadInvalid(f"Content-Range announced {want} bytes, {n} arrived")

                try:
                    await hosted.uploads.receive(up, body(), resumable=chunk is not None)
                except ClientDisconnect:
                    raise UploadInvalid("the connection broke off") from None
                if method == "PATCH":
                    return Response(status_code=202, headers=progress(name, image, up))
                await hosted.finish(up, r, image, digest)
        except UploadUnknown:
            if method != "PUT":
                raise
            try:  # sent again because the answer to the first PUT got lost
                await asyncio.to_thread(hosted.blob, r, image, digest)
            except BlobUnknown:
                raise UploadUnknown("no such upload; start again") from None
        return stored(name, image, "blobs", digest)

    @app.get("/docker/{repository}/", response_class=HTMLResponse)
    @app.get("/docker/{repository}", response_class=HTMLResponse)
    def docker_page(request: Request, repository: str):
        r = find_repo(request, repository, "docker", "Docker", page=True)
        host = cfg.public_url.partition("://")[2]
        if r["type"] == "hosted":
            return templates.TemplateResponse(request, "docker_hosted.html", {
                "r": dict(r), "host": host, "images": hosted.images(r["id"]), "max_bytes": cfg.max_upload_bytes})
        s = proxy.settings(r)
        return templates.TemplateResponse(request, "docker.html", {
            "r": dict(r), "upstream": s["upstream"], "source": s["host"], "allow": s["allow"],
            "max_file_bytes": s["max_file"], "login": bool(s["username"] and s["token_file"]),
            "host": host, "images": proxy.cached_images(r)})
