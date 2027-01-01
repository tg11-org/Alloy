"""npm repositories: a registry that npm, pnpm, Yarn and Bun install from and `npm publish` publishes to.

Three kinds, like the Python ones:

* hosted: `npm publish` stores the tarball here (in the blob store, so it can live in S3/R2 too). Versions are
  immutable; `npm dist-tag` moves tags; `npm deprecate` works. Removing a version is `alloy npm remove` (or
  DELETE /v1/npm/<repo>/packages/<name>/versions/<version>), not `npm unpublish`.
* proxy: a pull-through cache in front of registry.npmjs.org (or another registry). Package documents are kept for
  `metadata_ttl` and served stale if the upstream is down; tarballs up to `max_file_bytes` are cached, bigger ones
  redirect upstream. npm checks every tarball against the `integrity` hash in the document either way.
* group: one registry URL over several members. A package is answered whole by the FIRST member that has it,
  never merged, so a private package name can't be taken over by a public one of the same name (dependency
  confusion). Put hosted members first.

Registry URL: https://alloy.tg11.org/npm/<repo>/ . Paths under it: `<name>` (package document; scoped names
arrive as `@scope%2fname` or `@scope/name`), `<name>/<version or tag>`, `<name>/-/<file>.tgz`, `-/ping`,
`-/whoami`, `-/package/<name>/dist-tags[/<tag>]`, `-/v1/search`, `-/npm/v1/security/...` (audit, forwarded to a
proxy's upstream), and `PUT -/user/org.couchdb.user:<name>` so `npm login` takes an Alloy token as the password.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import logging
import re
from urllib.parse import quote

from .. import metadata as md
from .apt import UpstreamError
from .auth import Principal
from .proxycache import CachedProxy, safe_key
from .service import AlloyError, Conflict, Forbidden, NotFound

log = logging.getLogger("alloy.npm")

DEFAULT_UPSTREAM = "https://registry.npmjs.org"
MAX_DOC_BYTES = 64 * 1024**2
ABBREVIATED = "application/vnd.npm.install-v1+json"

NAME_RE = re.compile(r"^(?:@[a-z0-9][a-z0-9._~-]*/)?[a-z0-9_~][a-z0-9._~-]*$")
READ_NAME_RE = re.compile(r"^(?:@[A-Za-z0-9][A-Za-z0-9._~-]*/)?[A-Za-z0-9_~][A-Za-z0-9._~-]*$")  # old mixed-case names
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,255}$")
TAG_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,63}$")


class PublishError(AlloyError):
    status = 400


def check_name(name: str, publishing: bool = False) -> str:
    rx = NAME_RE if publishing else READ_NAME_RE
    if not isinstance(name, str) or len(name) > 214 or not rx.match(name):
        raise (PublishError if publishing else NotFound)(f"not a valid npm package name: {name!r}")
    return name


def split_path(path: str) -> tuple[str, list[str]]:
    """'@scope/name/-/name-1.0.0.tgz' -> ('@scope/name', ['-', 'name-1.0.0.tgz'])."""
    parts = [p for p in path.split("/") if p != ""]
    if not parts:
        raise NotFound("no package")
    if parts[0].startswith("@"):
        if "%2f" in parts[0].lower():  # @scope%2fname that arrived still encoded
            name, rest = re.sub("%2f", "/", parts[0], flags=re.I), parts[1:]
        elif len(parts) >= 2:
            name, rest = f"{parts[0]}/{parts[1]}", parts[2:]
        else:
            raise NotFound(f"not a package: {path}")
    else:
        name, rest = parts[0], parts[1:]
    return check_name(name), rest


def tarball_name(name: str, version: str) -> str:
    return f"{name.rsplit('/', 1)[-1]}-{version}.tgz"


def encoded(name: str) -> str:
    """How a registry URL spells the package: @scope%2fname."""
    return name.replace("/", "%2f")  # names are already checked: only [@a-z0-9._~-] and one /


def ssri(data: bytes) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()


class NpmService:
    """Hosted npm repositories."""

    def __init__(self, repo):
        self.repo = repo
        self.cfg = repo.cfg

    def _hosted(self, conn, name: str):
        r = conn.execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
        if r is None or r["format"] != "npm":
            raise NotFound(f"no npm repository {name}")
        if r["type"] != "hosted":
            raise AlloyError(f"{name} is a {r['type']} repository; publish to a hosted one")
        return r

    def _check_rights(self, who: Principal, r, package: str, action: str) -> None:
        if not who.may_use_repo(r["id"], action):
            raise Forbidden(f"token may not {action} in {r['name']}")
        if not who.allows(action, package):
            raise Forbidden(f"token may not {action} {package}")

    # --- writing ------------------------------------------------------------------------------

    def publish(self, who: Principal, repo_name: str, package: str, body: dict, ip: str | None = None) -> dict:
        """`npm publish` (with attachments) or `npm deprecate` (a document without attachments)."""
        check_name(package, publishing=True)
        if body.get("name", package) != package:
            raise PublishError(f"document is for {body.get('name')!r}, not {package!r}")
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
        self._check_rights(who, r, package, "publish")
        attachments = body.get("_attachments") or {}
        versions = body.get("versions") or {}
        if not isinstance(versions, dict):
            raise PublishError("versions must be an object")
        if not attachments:
            return self._update_deprecations(who, r, package, versions, ip)
        if len(attachments) != 1 or len(versions) != 1:
            raise PublishError("publish one version (with its one tarball) at a time")
        (version, manifest), = versions.items()
        if not isinstance(manifest, dict) or not VERSION_RE.match(str(version)) or manifest.get("version", version) != version:
            raise PublishError(f"invalid version {version!r}")
        (att_name, att), = attachments.items()
        try:
            data = base64.b64decode(att.get("data", ""), validate=True)
        except (binascii.Error, AttributeError, TypeError):
            raise PublishError("tarball attachment is not valid base64") from None
        if att.get("length") is not None and int(att["length"]) != len(data):
            raise PublishError("tarball length does not match the attachment")
        if len(data) > self.cfg.max_upload_bytes:
            raise PublishError("tarball is too large")
        if not data.startswith(b"\x1f\x8b"):
            raise PublishError("tarball is not gzip data")
        integrity, shasum = ssri(data), hashlib.sha1(data, usedforsecurity=False).hexdigest()
        dist = manifest.get("dist") or {}
        if dist.get("shasum") and dist["shasum"] != shasum:
            raise PublishError("dist.shasum does not match the tarball")
        if dist.get("integrity") and dist["integrity"].startswith("sha512-") and dist["integrity"] != integrity:
            raise PublishError("dist.integrity does not match the tarball")
        filename = tarball_name(package, version)
        tags = {t: v for t, v in (body.get("dist-tags") or {}).items() if isinstance(v, str)}
        for t, v in tags.items():
            if not TAG_RE.match(t) or v != version:
                raise PublishError(f"dist-tag {t!r} must name the version being published")
        manifest = dict(manifest)
        manifest["dist"] = {"integrity": integrity, "shasum": shasum}
        for k in ("_id", "_from", "_resolved", "_integrity", "_where", "_args", "_shasum"):
            manifest.pop(k, None)
        manifest["_id"] = f"{package}@{version}"
        readme = str(body.get("readme") or manifest.get("readme") or "")[:1024 * 1024]
        manifest.pop("readme", None)

        import io

        digest, size = self.repo.storage.put(io.BytesIO(data), self.cfg.max_upload_bytes)
        try:
            with self.repo.db.connect() as conn:
                r = self._hosted(conn, repo_name)
                if conn.execute("SELECT 1 FROM npm_versions WHERE repository_id=? AND package=? AND version=?",
                                (r["id"], package, version)).fetchone():
                    raise Conflict(f"cannot publish over the existing version {package}@{version}")
                conn.execute(
                    "INSERT INTO npm_versions (repository_id, package, version, manifest, readme, filename, size,"
                    " sha256, integrity, shasum, published, published_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (r["id"], package, version, json.dumps(manifest, sort_keys=True), readme, filename, size, digest,
                     integrity, shasum, md.iso(md.utcnow()), who.actor))
                if not tags and not conn.execute("SELECT 1 FROM npm_tags WHERE repository_id=? AND package=? AND"
                                                 " tag='latest'", (r["id"], package)).fetchone():
                    tags = {"latest": version}
                for t in tags:
                    self._set_tag(conn, r, package, t, version)
                self.repo.audit(conn, who.actor, "npm.publish", f"{repo_name}/{package}@{version}",
                                {"sha256": digest, "size": size, "tags": sorted(tags)}, ip)
                self.repo.emit(conn, r, "publish", package, version, who.actor, tags=sorted(tags),
                               files=[{"name": filename, "sha256": digest, "size": size}])
        finally:
            self.repo._gc_blobs([digest])
        return {"ok": True, "id": package, "version": version}

    def _update_deprecations(self, who, r, package, versions: dict, ip) -> dict:
        changed = []
        with self.repo.db.connect() as conn:
            rows = {x["version"]: x for x in conn.execute(
                "SELECT version, deprecated FROM npm_versions WHERE repository_id=? AND package=?", (r["id"], package))}
            if not rows:
                raise NotFound(f"no package {package} in {r['name']}")
            for v, m in versions.items():
                if v not in rows or not isinstance(m, dict):
                    continue
                dep = m.get("deprecated") or None
                if dep is not None:
                    dep = str(dep)[:1024]
                if dep != rows[v]["deprecated"]:
                    conn.execute("UPDATE npm_versions SET deprecated=? WHERE repository_id=? AND package=? AND version=?",
                                 (dep, r["id"], package, v))
                    changed.append(v)
            if changed:
                self.repo.audit(conn, who.actor, "npm.deprecate", f"{r['name']}/{package}", {"versions": changed}, ip)
                for v in changed:
                    dep = conn.execute("SELECT deprecated FROM npm_versions WHERE repository_id=? AND package=?"
                                       " AND version=?", (r["id"], package, v)).fetchone()["deprecated"]
                    if dep:
                        self.repo.emit(conn, r, "yank", package, v, who.actor, reason=dep)
        return {"ok": True, "id": package, "changed": changed}

    def _set_tag(self, conn, r, package: str, tag: str, version: str) -> None:
        conn.execute("INSERT INTO npm_tags (repository_id, package, tag, version) VALUES (?,?,?,?)"
                     " ON CONFLICT(repository_id, package, tag) DO UPDATE SET version=excluded.version",
                     (r["id"], package, tag, version))

    def set_tag(self, who: Principal, repo_name: str, package: str, tag: str, version: str | None,
                ip: str | None = None) -> dict:
        """version None removes the tag. Moving a tag needs the promote right, like a channel."""
        if not TAG_RE.match(tag or ""):
            raise PublishError(f"invalid dist-tag {tag!r}")
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
            self._check_rights(who, r, package, "promote")
            if version is None:
                if tag == "latest":
                    raise PublishError("the latest tag can be moved but not removed")
                conn.execute("DELETE FROM npm_tags WHERE repository_id=? AND package=? AND tag=?", (r["id"], package, tag))
            else:
                if not conn.execute("SELECT 1 FROM npm_versions WHERE repository_id=? AND package=? AND version=?",
                                    (r["id"], package, version)).fetchone():
                    raise NotFound(f"no {package}@{version} in {repo_name}")
                self._set_tag(conn, r, package, tag, version)
            self.repo.audit(conn, who.actor, "npm.dist-tag", f"{repo_name}/{package}", {"tag": tag, "version": version}, ip)
            if version is not None:
                self.repo.emit(conn, r, "promote", package, version, who.actor, channel=tag, tag=tag)
        return {"ok": True}

    def remove(self, who: Principal, repo_name: str, package: str, version: str, ip: str | None = None) -> None:
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
            self._check_rights(who, r, package, "delete")
            row = conn.execute("SELECT sha256 FROM npm_versions WHERE repository_id=? AND package=? AND version=?",
                               (r["id"], package, version)).fetchone()
            if row is None:
                raise NotFound(f"no {package}@{version} in {repo_name}")
            conn.execute("DELETE FROM npm_versions WHERE repository_id=? AND package=? AND version=?",
                         (r["id"], package, version))
            conn.execute("DELETE FROM npm_tags WHERE repository_id=? AND package=? AND version=?",
                         (r["id"], package, version))
            left = conn.execute("SELECT version FROM npm_versions WHERE repository_id=? AND package=? ORDER BY id DESC"
                                " LIMIT 1", (r["id"], package)).fetchone()
            if left and not conn.execute("SELECT 1 FROM npm_tags WHERE repository_id=? AND package=? AND tag='latest'",
                                         (r["id"], package)).fetchone():
                self._set_tag(conn, r, package, "latest", left["version"])
            self.repo.audit(conn, who.actor, "npm.remove", f"{repo_name}/{package}@{version}", {}, ip)
            self.repo.emit(conn, r, "delete", package, version, who.actor)
        self.repo._gc_blobs([row["sha256"]])

    # --- reading ------------------------------------------------------------------------------

    def packument(self, r, package: str) -> dict | None:
        conn = self.repo.db.connect()
        rows = conn.execute("SELECT * FROM npm_versions WHERE repository_id=? AND package=? ORDER BY id",
                            (r["id"], package)).fetchall()
        if not rows:
            return None
        base = f"{self.cfg.public_url}/npm/{quote(r['name'])}/{package}/-/"
        versions, times = {}, {}
        for x in rows:
            m = json.loads(x["manifest"])
            m["dist"] = {"integrity": x["integrity"], "shasum": x["shasum"], "tarball": base + quote(x["filename"])}
            if x["deprecated"]:
                m["deprecated"] = x["deprecated"]
            versions[x["version"]] = m
            times[x["version"]] = x["published"]
        tags = {t["tag"]: t["version"] for t in conn.execute(
            "SELECT tag, version FROM npm_tags WHERE repository_id=? AND package=?", (r["id"], package))}
        last = rows[-1]
        latest = versions.get(tags.get("latest", ""), versions[last["version"]])
        return {"_id": package, "name": package, "dist-tags": tags, "versions": versions,
                "time": {"created": rows[0]["published"], "modified": last["published"], **times},
                "description": latest.get("description", ""), "readme": last["readme"],
                "license": latest.get("license"), "homepage": latest.get("homepage"),
                "repository": latest.get("repository"), "keywords": latest.get("keywords")}

    def has(self, r, package: str) -> bool:
        return self.repo.db.connect().execute("SELECT 1 FROM npm_versions WHERE repository_id=? AND package=? LIMIT 1",
                                              (r["id"], package)).fetchone() is not None

    def tarball(self, r, package: str, filename: str):
        return self.repo.db.connect().execute(
            "SELECT * FROM npm_versions WHERE repository_id=? AND package=? AND filename=?",
            (r["id"], package, filename)).fetchone()

    def summary(self, repo_id: int) -> list[dict]:
        out = []
        conn = self.repo.db.connect()
        for p in conn.execute("SELECT package, count(*) n, max(published) updated FROM npm_versions"
                              " WHERE repository_id=? GROUP BY package ORDER BY package", (repo_id,)):
            latest = conn.execute("SELECT version FROM npm_tags WHERE repository_id=? AND package=? AND tag='latest'",
                                  (repo_id, p["package"])).fetchone()
            m = conn.execute("SELECT manifest FROM npm_versions WHERE repository_id=? AND package=? AND version=?",
                             (repo_id, p["package"], latest["version"] if latest else "")).fetchone()
            desc = json.loads(m["manifest"]).get("description", "") if m else ""
            out.append({"package": p["package"], "latest": latest["version"] if latest else "",
                        "versions": p["n"], "updated": p["updated"], "description": str(desc)[:300]})
        return out

    def search(self, repo_id: int, text: str, size: int) -> list[dict]:
        text = text.lower()
        return [s for s in self.summary(repo_id)
                if not text or text in s["package"].lower() or text in s["description"].lower()][:size]


class NpmProxy(CachedProxy):
    """Pull-through cache in front of registry.npmjs.org (or another registry)."""

    fmt = "npm"
    agent = "npm proxy"

    def settings(self, r) -> dict:
        rc = self.rc(r)
        return {"upstream": rc.get("upstream", DEFAULT_UPSTREAM).rstrip("/"),
                "ttl": int(rc.get("metadata_ttl", 0)) or self.cfg.proxy_metadata_ttl,
                "max_file": int(rc.get("max_file_bytes", 0)) or self.cfg.npm_max_file_bytes}

    def cached_packages(self, r) -> list[str]:
        out = set()
        for x in self.repo.db.connect().execute(
                "SELECT path FROM proxy_cache WHERE repository_id=? AND path LIKE 'packuments/%'", (r["id"],)):
            p = x["path"][len("packuments/"):]
            out.add(p[: -len(".min.json")] if p.endswith(".min.json") else p[: -len(".json")])
        return sorted(out)

    def rewrite(self, r, doc: dict) -> dict:
        """Point tarball URLs on the upstream at this repository."""
        up = self.settings(r)["upstream"] + "/"
        base = f"{self.cfg.public_url}/npm/{quote(r['name'])}/"
        for m in (doc.get("versions") or {}).values():
            dist = m.get("dist") if isinstance(m, dict) else None
            if isinstance(dist, dict) and isinstance(dist.get("tarball"), str) and dist["tarball"].startswith(up):
                rest = dist["tarball"][len(up):]
                if safe_key(rest.replace("%2f", "/").replace("%2F", "/")):
                    dist["tarball"] = base + rest
        return doc

    def for_group(self, body: bytes, member, group) -> bytes:
        """A member's package document with its tarballs at the group's address: Yarn 1 sends a token only to addresses
        under the one it was given for. (Inside a JSON string the quotes would be escaped, so only keys match.)"""
        old, new = (f'"tarball":"{self.cfg.public_url}/npm/{quote(x["name"])}/'.encode() for x in (member, group))
        return body.replace(old, new)

    async def packument(self, r, package: str, abbreviated: bool) -> tuple[bytes, str, str]:
        """(document body with tarball URLs rewritten, content type, cache note). NotFound if upstream has none."""
        import httpx

        s = self.settings(r)
        key = f"packuments/{package}{'.min' if abbreviated else ''}.json"
        ctype = ABBREVIATED if abbreviated else "application/json"
        row = self.cached(r, key)

        def load(note: str):
            self.touch(r, key, row, fetched=(note == "revalidated"))
            return self.local(r, key).read_bytes(), ctype, note

        if row is not None and self.age(row) < s["ttl"]:
            return load("hit")
        headers = {"Accept": f"{ABBREVIATED}; q=1.0, application/json; q=0.8" if abbreviated else "application/json"}
        if row is not None and row["etag"]:
            headers["If-None-Match"] = row["etag"]
        try:
            resp = await self.client().get(f"{s['upstream']}/{encoded(package)}", headers=headers)
        except httpx.HTTPError as e:
            if row is not None:
                return load("stale")
            raise UpstreamError(f"upstream unreachable: {e.__class__.__name__}") from None
        if resp.status_code == 304 and row is not None:
            return load("revalidated")
        if resp.status_code in (404, 410):
            raise NotFound(f"upstream has no package {package}")
        if resp.status_code != 200 or len(resp.content) > MAX_DOC_BYTES:
            if row is not None:
                log.warning("upstream answered %s for %s; serving stale copy", resp.status_code, package)
                return load("stale")
            raise UpstreamError(f"upstream answered HTTP {resp.status_code}")
        try:
            doc = json.loads(resp.content)
        except ValueError:
            raise UpstreamError("upstream sent a package document that isn't JSON") from None
        if not isinstance(doc, dict):
            raise UpstreamError("upstream sent an unexpected package document")
        body = json.dumps(self.rewrite(r, doc), separators=(",", ":")).encode()
        self.store_bytes(r, key, body, resp.headers.get("etag"), ctype)
        return body, ctype, "miss"

    async def tarball(self, r, package: str, filename: str):
        from fastapi.responses import FileResponse, Response, StreamingResponse
        import httpx

        if not safe_key(filename) or not filename.endswith(".tgz"):
            raise NotFound("not a tarball name")
        s = self.settings(r)
        key = f"tarballs/{package}/{filename}"
        row = self.cached(r, key)
        if row is not None:
            self.touch(r, key, row)
            return FileResponse(self.local(r, key), media_type="application/octet-stream",
                                headers={"X-Alloy-Cache": "hit", "Cache-Control": "public, max-age=31536000, immutable"})
        url = f"{s['upstream']}/{package}/-/{quote(filename)}"
        client = self.client()
        try:
            resp = await client.send(client.build_request("GET", url), stream=True)
        except httpx.HTTPError as e:
            raise UpstreamError(f"upstream unreachable: {e.__class__.__name__}") from None
        if resp.status_code in (403, 404, 410):
            await resp.aclose()
            raise NotFound(f"upstream has no {package}/-/{filename}")
        if resp.status_code != 200:
            await resp.aclose()
            raise UpstreamError(f"upstream answered HTTP {resp.status_code}")
        length = resp.headers.get("content-length")
        if length and length.isdigit() and int(length) > s["max_file"]:
            await resp.aclose()
            return Response(status_code=302, headers={"Location": url, "X-Alloy-Cache": "redirect"})
        h = {"X-Alloy-Cache": "miss"}
        if length and length.isdigit():
            h["Content-Length"] = length
        return StreamingResponse(self.tee(r, key, resp, "application/octet-stream", s["max_file"]),
                                 media_type="application/octet-stream", headers=h)

    async def forward(self, r, method: str, path: str, body: bytes | None, params=None, headers=None):
        """Pass a request (audit, search) to the upstream registry as is; nothing is cached."""
        from fastapi.responses import Response
        import httpx

        try:
            resp = await self.client().request(method, f"{self.settings(r)['upstream']}/{path}", content=body,
                                               params=params, headers=headers or {})
        except httpx.HTTPError as e:
            raise UpstreamError(f"upstream unreachable: {e.__class__.__name__}") from None
        return Response(resp.content, status_code=resp.status_code,
                        media_type=resp.headers.get("content-type", "application/json"))


def browse_href(r, path: str) -> str:
    base = f"/npm/{quote(r['name'])}/"
    if path.startswith("tarballs/"):
        rest = path[len("tarballs/"):]
        pkg, _, fname = rest.rpartition("/")
        return base + pkg + "/-/" + quote(fname)
    if path.startswith("packuments/"):
        p = path[len("packuments/"):]
        return base + (p[: -len(".min.json")] if p.endswith(".min.json") else p[: -len(".json")])
    return base
