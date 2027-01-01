"""GitHub Releases proxy: a pull-through cache for release downloads (UE4SS and friends).

Swap `https://github.com` for `https://alloy.tg11.org/github/<repo>` in a release download URL:

    https://github.com/UE4SS-RE/RE-UE4SS/releases/download/v3.0.1/UE4SS_v3.0.1.zip
    https://alloy.tg11.org/github/github/UE4SS-RE/RE-UE4SS/releases/download/v3.0.1/UE4SS_v3.0.1.zip

Paths served under /github/<repo>/:

* `<owner>/<name>/releases/download/<tag>/<asset>`: the asset, cached up to `max_file_bytes`. Alloy first
  asks the GitHub API for the release (cached), so it knows the asset's size and SHA-256 digest: a file
  that does not match the digest GitHub publishes is never cached. Bigger files are a redirect to GitHub.
* `<owner>/<name>/releases/latest/download/<asset>`: a redirect to the tagged URL of the newest release.
* `<owner>/<name>/archive/refs/tags/<tag>.zip|.tar.gz`: source archives of a tag.
* `api/repos/<owner>/<name>/releases[/latest|/tags/<tag>]`: the GitHub API's release JSON, cached, with
  `browser_download_url` pointing at Alloy, for update checkers.

Nothing else on GitHub is reachable, so this is not an open proxy. A repository can be limited further to
certain projects with `allow` (globs like `UE4SS-RE/*`). A GitHub token on the server (`token_file`) lifts
the API's 60 requests per hour limit; it is only sent to the API, never to download hosts.
"""

from __future__ import annotations

import fnmatch
import json
import logging
import re
from pathlib import Path
from urllib.parse import quote, unquote

from .apt import UpstreamError
from .contentguard import attachment
from .proxycache import SAFE_SEG, CachedProxy
from .service import NotFound

log = logging.getLogger("alloy.github")

DEFAULT_UPSTREAM = "https://github.com"
DEFAULT_API = "https://api.github.com"
DEFAULT_MAX_FILE_BYTES = 512 * 1024**2
MAX_API_BYTES = 8 * 1024**2
TAG_TTL = 24 * 3600  # a tagged release rarely changes; new assets show up within a day

OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
ARCHIVE_EXT = (".tar.gz", ".zip")


def check_project(owner: str, name: str) -> tuple[str, str]:
    if not OWNER_RE.match(owner or "") or not NAME_RE.match(name or "") or name in (".", ".."):
        raise NotFound(f"not a GitHub project: {owner}/{name}")
    return owner, name


def check_seg(kind: str, value: str) -> str:
    if not value or len(value) > 255 or not SAFE_SEG.match(value) or value in (".", ".."):
        raise NotFound(f"not a valid {kind}: {value!r}")
    return value


def check_tag(tag: str) -> str:
    """Tags of repositories with several projects have slashes, such as `cli/v2.0.0`."""
    for seg in (tag or "").split("/"):
        check_seg("tag", seg)
    if len(tag_key(tag)) > 240:
        raise NotFound(f"not a valid tag: {tag!r}")
    return tag


def tag_key(tag: str) -> str:
    """The tag as one part of a cache key; unquote() turns it back."""
    return tag.replace("%", "%25").replace("/", "%2F")


class GithubProxy(CachedProxy):
    fmt = "github"
    agent = "github releases proxy"

    def settings(self, r) -> dict:
        rc = self.rc(r)
        return {
            "upstream": rc.get("upstream", DEFAULT_UPSTREAM).rstrip("/"),
            "api": rc.get("api_upstream", DEFAULT_API).rstrip("/"),
            "ttl": int(rc.get("metadata_ttl", 0)) or self.cfg.proxy_metadata_ttl,
            "max_file": int(rc.get("max_file_bytes", 0)) or self.cfg.github_max_file_bytes,
            "allow": [str(a).lower() for a in rc.get("allow", [])],
            "token_file": rc.get("token_file") or "",
        }

    def allowed(self, r, owner: str, name: str) -> None:
        allow = self.settings(r)["allow"]
        if allow and not any(fnmatch.fnmatchcase(f"{owner}/{name}".lower(), a) for a in allow):
            raise NotFound(f"{owner}/{name} is not mirrored by this repository")

    def _api_headers(self, r) -> dict:
        h = {"Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
        tf = self.settings(r)["token_file"]
        if tf:
            try:
                h["Authorization"] = "Bearer " + Path(tf).read_text().strip()
            except OSError as e:
                log.warning("cannot read GitHub token_file %s: %s", tf, e)
        return h

    # --- API (release JSON) ------------------------------------------------------------------

    async def api(self, r, owner: str, name: str, what: str, page: int = 1, per_page: int = 30):
        """Release JSON from the GitHub API, cached. what: 'list', 'latest' or 'tags/<tag>'.
        Returns (data, cache note). NotFound when GitHub has no such release."""
        import httpx

        s = self.settings(r)
        o, n = owner.lower(), name.lower()
        if what == "list":
            key = f"api/repos/{o}/{n}/releases/page-{page}-{per_page}.json"
            path, params, ttl = f"/repos/{owner}/{name}/releases", {"page": page, "per_page": per_page}, s["ttl"]
        elif what == "latest":
            key = f"api/repos/{o}/{n}/releases/latest.json"
            path, params, ttl = f"/repos/{owner}/{name}/releases/latest", None, s["ttl"]
        else:
            tag = what[len("tags/"):]
            key = f"api/repos/{o}/{n}/releases/tags/{tag_key(tag)}.json"
            path, params, ttl = f"/repos/{owner}/{name}/releases/tags/{quote(tag, safe='')}", None, TAG_TTL
        row = self.cached(r, key)

        def load(note: str):
            self.touch(r, key, row, fetched=(note == "revalidated"))
            return json.loads(self.local(r, key).read_bytes()), note

        if row is not None and self.age(row) < ttl:
            return load("hit")
        headers = self._api_headers(r)
        if row is not None and row["etag"]:
            headers["If-None-Match"] = row["etag"]
        try:
            resp = await self.client().get(s["api"] + path, params=params, headers=headers)
        except httpx.HTTPError as e:
            if row is not None:
                return load("stale")
            raise UpstreamError(f"GitHub API unreachable: {e.__class__.__name__}") from None
        if resp.status_code == 304 and row is not None:  # conditional requests don't count against the limit
            return load("revalidated")
        if resp.status_code == 404:
            raise NotFound(f"GitHub has no release {what} for {owner}/{name}")
        if resp.status_code != 200 or len(resp.content) > MAX_API_BYTES:
            if row is not None:
                log.warning("GitHub API %s answered %s; serving stale copy", path, resp.status_code)
                return load("stale")
            limited = resp.status_code in (403, 429) and resp.headers.get("x-ratelimit-remaining") == "0"
            raise UpstreamError("GitHub API rate limit reached; set token_file on this repository" if limited
                                else f"GitHub API answered HTTP {resp.status_code}")
        try:
            data = resp.json()
        except ValueError:
            raise UpstreamError("GitHub API sent something that isn't JSON") from None
        self.store_bytes(r, key, resp.content, resp.headers.get("etag"))
        return data, "miss"

    def rewrite_release(self, r, owner: str, name: str, rel: dict) -> dict:
        rel = dict(rel)
        tag = rel.get("tag_name") or ""
        try:
            check_tag(tag)
        except NotFound:
            tag = ""
        base = f"{self.cfg.public_url}/github/{quote(r['name'])}/{owner}/{name}/releases/download/{quote(tag)}/"
        assets = []
        for a in rel.get("assets") or []:
            a = dict(a)
            if a.get("name") and tag:
                a["browser_download_url"] = base + quote(a["name"], safe="")
            assets.append(a)
        rel["assets"] = assets
        return rel

    # --- downloads -------------------------------------------------------------------------

    async def asset(self, r, owner: str, name: str, tag: str, asset: str):
        from fastapi.responses import FileResponse, Response, StreamingResponse
        import httpx

        check_project(owner, name)
        check_tag(tag)
        check_seg("asset name", asset)
        self.allowed(r, owner, name)
        s = self.settings(r)
        key = f"releases/{owner.lower()}/{name.lower()}/{tag_key(tag)}/{asset}"
        row = self.cached(r, key)
        if row is not None:
            self.touch(r, key, row)
            h = {"X-Alloy-Cache": "hit", "Cache-Control": "public, max-age=86400"}
            if (row["etag"] or "").startswith("sha256:"):
                h["X-Alloy-SHA256"] = row["etag"][7:]
            return FileResponse(self.local(r, key), media_type=row["content_type"] or "application/octet-stream",
                                headers=h, filename=asset)

        url = f"{s['upstream']}/{owner}/{name}/releases/download/{quote(tag, safe='')}/{quote(asset, safe='')}"
        size, digest = None, None
        try:
            rel, _ = await self.api(r, owner, name, "tags/" + tag)
            meta = next((a for a in rel.get("assets") or [] if a.get("name") == asset), None)
            if meta is None:
                raise NotFound(f"{owner}/{name} release {tag} has no asset {asset}")
            size = meta.get("size")
            d = meta.get("digest") or ""
            digest = d[7:].lower() if d.startswith("sha256:") else None
        except UpstreamError as e:  # rate limited or API down: download without the extra checks
            log.warning("no release metadata for %s/%s %s (%s); downloading unchecked", owner, name, tag, e)
        if isinstance(size, int) and size > s["max_file"]:
            return Response(status_code=302, headers={"Location": url, "X-Alloy-Cache": "redirect"})
        client = self.client()
        try:
            resp = await client.send(client.build_request("GET", url), stream=True)
        except httpx.HTTPError as e:
            raise UpstreamError(f"GitHub unreachable: {e.__class__.__name__}") from None
        if resp.status_code in (403, 404, 410):
            await resp.aclose()
            raise NotFound(f"GitHub has no {owner}/{name} release asset {tag}/{asset}")
        if resp.status_code != 200:
            await resp.aclose()
            raise UpstreamError(f"GitHub answered HTTP {resp.status_code}")
        length = resp.headers.get("content-length")
        if length and length.isdigit() and int(length) > s["max_file"]:
            await resp.aclose()
            return Response(status_code=302, headers={"Location": url, "X-Alloy-Cache": "redirect"})
        ctype = resp.headers.get("content-type", "application/octet-stream")
        h = {"X-Alloy-Cache": "miss", "Content-Disposition": attachment(asset)}
        if length and length.isdigit():
            h["Content-Length"] = length
        if digest:
            h["X-Alloy-SHA256"] = digest
        return StreamingResponse(self.tee(r, key, resp, ctype, s["max_file"], digest), media_type=ctype, headers=h)

    async def latest_asset(self, r, owner: str, name: str, asset: str):
        from fastapi.responses import Response

        check_project(owner, name)
        check_seg("asset name", asset)
        self.allowed(r, owner, name)
        try:
            rel, _ = await self.api(r, owner, name, "latest")
            tag = rel.get("tag_name") or ""
            check_tag(tag)
        except UpstreamError:  # can't tell which release is newest: let GitHub answer
            url = f"{self.settings(r)['upstream']}/{owner}/{name}/releases/latest/download/{quote(asset, safe='')}"
            return Response(status_code=302, headers={"Location": url, "X-Alloy-Cache": "redirect"})
        loc = f"/github/{quote(r['name'])}/{owner}/{name}/releases/download/{quote(tag)}/{quote(asset, safe='')}"
        return Response(status_code=302, headers={"Location": loc, "Cache-Control": "public, max-age=60"})

    async def archive(self, r, owner: str, name: str, tag_file: str):
        from fastapi.responses import FileResponse, StreamingResponse
        import httpx

        check_project(owner, name)
        ext = next((e for e in ARCHIVE_EXT if tag_file.endswith(e)), None)
        if ext is None:
            raise NotFound("source archives are <tag>.zip or <tag>.tar.gz")
        tag = check_tag(tag_file[: -len(ext)])
        self.allowed(r, owner, name)
        s = self.settings(r)
        key = f"archive/{owner.lower()}/{name.lower()}/{tag_key(tag)}{ext}"
        ctype = "application/zip" if ext == ".zip" else "application/gzip"
        fname = f"{name}-{tag.lstrip('v') if tag[:1] == 'v' and tag[1:2].isdigit() else tag.replace('/', '-')}{ext}"
        row = self.cached(r, key)
        if row is not None:
            self.touch(r, key, row)
            return FileResponse(self.local(r, key), media_type=ctype, filename=fname,
                                headers={"X-Alloy-Cache": "hit", "Cache-Control": "public, max-age=86400"})
        url = f"{s['upstream']}/{owner}/{name}/archive/refs/tags/{quote(tag)}{ext}"
        client = self.client()
        try:
            resp = await client.send(client.build_request("GET", url), stream=True)
        except httpx.HTTPError as e:
            raise UpstreamError(f"GitHub unreachable: {e.__class__.__name__}") from None
        if resp.status_code in (403, 404, 410):
            await resp.aclose()
            raise NotFound(f"GitHub has no tag {tag} in {owner}/{name}")
        if resp.status_code != 200:
            await resp.aclose()
            raise UpstreamError(f"GitHub answered HTTP {resp.status_code}")
        h = {"X-Alloy-Cache": "miss", "Content-Disposition": attachment(fname)}
        if resp.headers.get("content-length", "").isdigit():
            h["Content-Length"] = resp.headers["content-length"]
        return StreamingResponse(self.tee(r, key, resp, ctype, s["max_file"]), media_type=ctype, headers=h)

    # --- what's cached (repository page) -------------------------------------------------------

    def cached_releases(self, r) -> list[dict]:
        """Cached release assets and archives, grouped by project and tag, newest fetch first."""
        groups: dict[tuple[str, str], dict] = {}
        for c in self.repo.db.connect().execute(
                "SELECT path, size, fetched FROM proxy_cache WHERE repository_id=? AND"
                " (path LIKE 'releases/%' OR path LIKE 'archive/%') ORDER BY fetched DESC", (r["id"],)):
            parts = c["path"].split("/")
            if parts[0] == "releases" and len(parts) == 5:
                project, tag, fname = f"{parts[1]}/{parts[2]}", unquote(parts[3]), parts[4]
                href = f"/github/{quote(r['name'])}/{parts[1]}/{parts[2]}/releases/download/{quote(tag)}/{quote(fname)}"
            elif parts[0] == "archive" and len(parts) == 4:
                project, fname = f"{parts[1]}/{parts[2]}", unquote(parts[3])
                tag = next((fname[: -len(e)] for e in ARCHIVE_EXT if fname.endswith(e)), fname)
                href = f"/github/{quote(r['name'])}/{parts[1]}/{parts[2]}/archive/refs/tags/{quote(fname)}"
            else:
                continue
            g = groups.setdefault((project, tag), {"project": project, "tag": tag, "files": [], "fetched": c["fetched"]})
            g["files"].append({"name": fname, "size": c["size"], "href": href})
        return list(groups.values())


def browse_href(r, path: str) -> str:
    """Where a cached path is downloaded from (for /browse/)."""
    base = f"/github/{quote(r['name'])}/"
    parts = path.split("/")
    if parts[0] == "releases" and len(parts) == 5:
        return base + f"{parts[1]}/{parts[2]}/releases/download/{quote(unquote(parts[3]))}/{quote(parts[4])}"
    if parts[0] == "archive" and len(parts) == 4:
        return base + f"{parts[1]}/{parts[2]}/archive/refs/tags/{quote(unquote(parts[3]))}"
    if parts[0] == "api" and len(parts) >= 6 and path.endswith(".json"):
        rest = "/".join(parts[1:])[: -len(".json")]
        if rest.endswith("/latest") or "/releases/tags/" in rest:
            return base + "api/" + quote(unquote(rest))
        return base + "api/" + "/".join(parts[1:5]) + "/releases"
    return base
