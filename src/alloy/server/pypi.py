"""Python package repositories: a PEP 503 / PEP 691 "simple" index that pip, uv and Poetry install from.

Three kinds, like the apt and Hugging Face repositories:

* hosted: `twine upload` / `uv publish` (the legacy upload API PyPI uses) stores wheels and sdists here.
  Wheels' METADATA is pulled out at upload time and served as PEP 658 core metadata, so pip resolves
  without downloading whole wheels.
* proxy: a pull-through cache in front of PyPI (or any simple index). Index pages are kept for
  `metadata_ttl` and served stale if the upstream is down; files up to `max_file_bytes` are cached,
  bigger ones (CUDA wheels...) are a redirect to the upstream file, which pip checks against the
  sha256 in the index as usual.
* group: one index URL over several members. A project is answered whole by the FIRST member that has
  it, never merged across members, so a hosted project can't be shadowed by a same-named upload to
  PyPI (dependency confusion). Put hosted members before proxies.

URLs, under /pypi/<repo>/: `simple/` (index), `simple/<project>/`, `packages/<project>/<file>` (hosted
files), `files/<path on the files upstream>` (proxied files), and POST to `/pypi/<repo>/` to upload.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import json
import logging
import os
import re
import tempfile
import zipfile
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import quote, unquote, urljoin, urlsplit

from .. import metadata as md
from .apt import UpstreamError, keep_within_limit  # one 502 error class for every proxy
from .auth import Principal
from .contentguard import passive_type
from .service import AlloyError, Conflict, Forbidden, NotFound, Upload

log = logging.getLogger("alloy.pypi")

DEFAULT_UPSTREAM = "https://pypi.org/simple"
DEFAULT_FILES_UPSTREAM = "https://files.pythonhosted.org"
DEFAULT_MAX_FILE_BYTES = 512 * 1024**2
MAX_INDEX_BYTES = 64 * 1024**2
MAX_METADATA_BYTES = 4 * 1024**2

JSON_TYPE = "application/vnd.pypi.simple.v1+json"
HTML_TYPE = "application/vnd.pypi.simple.v1+html"
API_VERSION = "1.1"

PROJECT_RE = re.compile(r"^([A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])$")
FILENAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+!-]*\.(whl|tar\.gz|zip)$")
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.+!_-]{0,99}$")
_PATH_SEG = re.compile(r"^[A-Za-z0-9._+!~=%-]+$")


class UploadError(AlloyError):
    status = 400


def normalize(name: str) -> str:
    """PEP 503 normalized project name."""
    return re.sub(r"[-_.]+", "-", name).lower()


def check_project(name: str) -> str:
    if not isinstance(name, str) or len(name) > 200 or not PROJECT_RE.match(name):
        raise NotFound(f"not a valid project name: {name!r}")
    return normalize(name)


def version_from_filename(project: str, filename: str) -> str | None:
    """Best effort: the version a wheel or sdist file name carries."""
    if filename.endswith(".whl"):
        parts = filename[:-4].split("-")
        return parts[1] if len(parts) in (5, 6) else None
    for ext in (".tar.gz", ".zip", ".tar.bz2", ".tgz", ".tar"):
        if filename.endswith(ext):
            stem = filename[: -len(ext)]
            # the name part normalizes to the project; the rest is the version
            for i, c in enumerate(stem):
                if c == "-" and normalize(stem[:i]) == project:
                    return stem[i + 1:] or None
            return None
    return None


# --- content negotiation and rendering --------------------------------------------------------

def choose_format(accept: str | None, query_format: str | None = None) -> str:
    """'json' or 'html', per PEP 691: `?format=` wins, then the Accept header's q-values."""
    if query_format in (JSON_TYPE, HTML_TYPE, "text/html"):
        return "json" if query_format == JSON_TYPE else "html"
    best, best_q = "html", 0.0
    for i, part in enumerate((accept or "").split(",")):
        bits = [b.strip() for b in part.split(";")]
        mt = bits[0].lower()
        q = 1.0
        for b in bits[1:]:
            if b.startswith("q="):
                try:
                    q = float(b[2:])
                except ValueError:
                    q = 0.0
        if mt == JSON_TYPE:
            kind = "json"
        elif mt in (HTML_TYPE, "text/html", "*/*", "application/*", "text/*"):
            kind = "html"
        else:
            continue
        # strictly greater: on a tie the earlier entry wins
        if q > best_q:
            best, best_q = kind, q
    return best


def _content_type(fmt: str, accept: str | None) -> str:
    if fmt == "json":
        return JSON_TYPE
    return HTML_TYPE if HTML_TYPE in (accept or "") else "text/html; charset=utf-8"


def render_index(names: list[str], fmt: str) -> bytes:
    names = sorted(set(names))
    if fmt == "json":
        return json.dumps({"meta": {"api-version": API_VERSION},
                           "projects": [{"name": n} for n in names]}).encode()
    links = "\n".join(f'<a href="{quote(n)}/">{html.escape(n)}</a><br>' for n in names)
    return (f'<!DOCTYPE html>\n<html><head><meta name="pypi:repository-version" content="{API_VERSION}">'
            f"<title>Simple index</title></head><body>\n{links}\n</body></html>\n").encode()


def render_project(name: str, files: list[dict], versions: list[str], fmt: str) -> bytes:
    """files: dicts with filename, url, hashes, requires-python, yanked, core-metadata, size, upload-time."""
    if fmt == "json":
        out = []
        for f in files:
            d = {"filename": f["filename"], "url": f["url"], "hashes": f.get("hashes") or {}}
            for k in ("requires-python", "size", "upload-time"):
                if f.get(k) is not None:
                    d[k] = f[k]
            cm = f.get("core-metadata") or False
            d["core-metadata"] = cm
            d["dist-info-metadata"] = cm  # PEP 714: older pip reads this name
            d["yanked"] = f.get("yanked") or False
            out.append(d)
        return json.dumps({"meta": {"api-version": API_VERSION}, "name": name, "files": out,
                           "versions": versions}).encode()
    rows = []
    for f in files:
        url = f["url"]
        h = f.get("hashes") or {}
        if "sha256" in h:
            url += "#sha256=" + h["sha256"]
        attrs = [f'href="{html.escape(url)}"']
        if f.get("requires-python"):
            attrs.append(f'data-requires-python="{html.escape(f["requires-python"])}"')
        cm = f.get("core-metadata")
        if cm:
            v = f"sha256={cm['sha256']}" if isinstance(cm, dict) and cm.get("sha256") else "true"
            attrs.append(f'data-dist-info-metadata="{v}" data-core-metadata="{v}"')
        y = f.get("yanked")
        if y:
            attrs.append(f'data-yanked="{html.escape(y) if isinstance(y, str) else ""}"')
        rows.append(f"<a {' '.join(attrs)}>{html.escape(f['filename'])}</a><br>")
    body = "\n".join(rows)
    return (f'<!DOCTYPE html>\n<html><head><meta name="pypi:repository-version" content="{API_VERSION}">'
            f"<title>Links for {html.escape(name)}</title></head><body>\n<h1>Links for {html.escape(name)}</h1>\n"
            f"{body}\n</body></html>\n").encode()


def simple_response(body: bytes, fmt: str, accept: str | None, cache: str | None = None, max_age: int = 60):
    from fastapi.responses import Response

    h = {"Vary": "Accept", "Cache-Control": f"public, max-age={max_age}"}
    if cache:
        h["X-Alloy-Cache"] = cache
    return Response(body, media_type=_content_type(fmt, accept), headers=h)


# --- hosted -----------------------------------------------------------------------------------

def wheel_metadata(path: Path) -> bytes | None:
    """The METADATA file of a wheel's top-level .dist-info directory, or None."""
    try:
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                parts = info.filename.split("/")
                if len(parts) == 2 and parts[0].endswith(".dist-info") and parts[1] == "METADATA":
                    if info.file_size > MAX_METADATA_BYTES:
                        return None
                    return z.read(info)
    except (zipfile.BadZipFile, OSError, KeyError):
        raise UploadError("not a valid wheel (zip archive)") from None
    return None


def _form_one(form, key: str) -> str:
    v = form.get(key)
    return v.strip() if isinstance(v, str) else ""


class PypiService:
    def __init__(self, repo):
        self.repo = repo
        self.cfg = repo.cfg

    def _hosted(self, conn, name: str):
        r = conn.execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
        if r is None or r["format"] != "pypi":
            raise NotFound(f"no Python repository {name}")
        if r["type"] != "hosted":
            raise AlloyError(f"{name} is a {r['type']} repository; upload to a hosted one")
        return r

    def upload(self, who: Principal, repo_name: str, form, upload: Upload, ip: str | None = None) -> dict:
        """One file, as `twine upload` / `uv publish` send it (the legacy PyPI upload API)."""
        action = _form_one(form, ":action")
        if action and action != "file_upload":
            raise UploadError(f"unsupported :action {action!r}")
        name, version = _form_one(form, "name"), _form_one(form, "version")
        if not name or not PROJECT_RE.match(name):
            raise UploadError(f"invalid project name {name!r}")
        if not VERSION_RE.match(version):
            raise UploadError(f"invalid version {version!r}")
        project = normalize(name)
        filename = upload.name.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
        if len(filename) > 255 or not FILENAME_RE.match(filename):
            raise UploadError(f"{filename!r} is not a wheel (.whl) or sdist (.tar.gz, .zip) file name")
        packagetype = "bdist_wheel" if filename.endswith(".whl") else "sdist"
        if packagetype == "bdist_wheel":
            parts = filename[:-4].split("-")
            if len(parts) not in (5, 6) or normalize(parts[0]) != project:
                raise UploadError(f"{filename} is not a wheel of {name}")
        else:
            stem = filename[: -len(".tar.gz")] if filename.endswith(".tar.gz") else filename[: -len(".zip")]
            if not stem.endswith("-" + version) or normalize(stem[: -len(version) - 1]) != project:
                raise UploadError(f"{filename} is not an sdist of {name} {version}")

        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
        if not who.may_use_repo(r["id"], "publish"):
            raise Forbidden(f"token may not upload to {repo_name}")
        if not who.allows("publish", project):
            raise Forbidden(f"token may not publish {project}")

        digest, size = self.repo.storage.put(upload.stream, self.cfg.max_upload_bytes)
        try:
            want = _form_one(form, "sha256_digest").lower()
            if want and want != digest:
                raise UploadError("sha256_digest does not match the uploaded file")
            meta = wheel_metadata(self.repo.storage.path(digest)) if packagetype == "bdist_wheel" else None
            meta_sha = None
            if meta is not None:
                meta_sha = hashlib.sha256(meta).hexdigest()
            now = md.iso(md.utcnow())
            with self.repo.db.connect() as conn:
                r = self._hosted(conn, repo_name)
                same = conn.execute("SELECT sha256 FROM pypi_files WHERE repository_id=? AND filename=?",
                                    (r["id"], filename)).fetchone()
                if same is not None:
                    if same["sha256"] != digest:
                        raise Conflict(f"{filename} already exists in {repo_name} with different contents; "
                                       "bump the version")
                    return {"repository": repo_name, "project": project, "version": version,
                            "filename": filename, "sha256": digest, "status": "unchanged"}
                conn.execute(
                    "INSERT INTO pypi_files (repository_id, project, name, version, filename, packagetype, size, sha256,"
                    " requires_python, summary, core_metadata, metadata_sha256, uploaded, uploaded_by)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (r["id"], project, name, version, filename, packagetype, size, digest,
                     _form_one(form, "requires_python"), _form_one(form, "summary")[:512], meta, meta_sha,
                     now, who.actor))
                self.repo.audit(conn, who.actor, "pypi.upload", f"{repo_name}/{project}=={version}",
                                {"filename": filename, "sha256": digest, "size": size}, ip)
                self.repo.emit(conn, r, "publish", project, version, who.actor,
                               files=[{"name": filename, "sha256": digest, "size": size}])
            return {"repository": repo_name, "project": project, "version": version, "filename": filename,
                    "sha256": digest, "status": "added"}
        finally:
            self.repo._gc_blobs([digest])

    def remove(self, who: Principal, repo_name: str, project: str, version: str,
               filename: str | None = None, ip: str | None = None) -> int:
        project = normalize(project)
        if not who.allows("delete", project):
            raise Forbidden(f"token may not delete {project}")
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
            if not who.may_use_repo(r["id"], "delete"):
                raise Forbidden(f"token may not delete from {repo_name}")
            q, args = "repository_id=? AND project=? AND version=?", [r["id"], project, version]
            if filename:
                q += " AND filename=?"
                args.append(filename)
            rows = conn.execute(f"SELECT filename, sha256 FROM pypi_files WHERE {q}", args).fetchall()
            if not rows:
                raise NotFound(f"no {project} {version} in {repo_name}")
            conn.execute(f"DELETE FROM pypi_files WHERE {q}", args)
            self.repo.audit(conn, who.actor, "pypi.remove", f"{repo_name}/{project}=={version}",
                            {"files": [x["filename"] for x in rows]}, ip)
            self.repo.emit(conn, r, "delete", project, version, who.actor,
                           files=[{"name": x["filename"], "sha256": x["sha256"]} for x in rows] if filename else None)
        self.repo._gc_blobs([x["sha256"] for x in rows])
        return len(rows)

    def yank(self, repo_name: str, project: str, version: str, reason: str | None, actor: str = "cli") -> int:
        """reason None un-yanks; '' yanks without a reason (PEP 592)."""
        project = normalize(project)
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
            n = conn.execute("UPDATE pypi_files SET yanked=? WHERE repository_id=? AND project=? AND version=?",
                             (reason, r["id"], project, version)).rowcount
            if not n:
                raise NotFound(f"no {project} {version} in {repo_name}")
            self.repo.audit(conn, actor, "pypi.unyank" if reason is None else "pypi.yank",
                            f"{repo_name}/{project}=={version}", {"reason": reason})
            if reason is not None:
                self.repo.emit(conn, r, "yank", project, version, actor, reason=reason or None)
        return n

    # reading
    def projects(self, repo_id: int) -> list[str]:
        return [x["project"] for x in self.repo.db.connect().execute(
            "SELECT DISTINCT project FROM pypi_files WHERE repository_id=? ORDER BY project", (repo_id,))]

    def summary(self, repo_id: int) -> list[dict]:
        """Per project: display name, newest upload's version and summary, file count (for the repo page)."""
        out = []
        conn = self.repo.db.connect()
        for p in conn.execute(
                "SELECT project, count(*) files, max(uploaded) updated FROM pypi_files WHERE repository_id=?"
                " GROUP BY project ORDER BY project", (repo_id,)):
            last = conn.execute(
                "SELECT name, version, summary FROM pypi_files WHERE repository_id=? AND project=? AND yanked IS NULL"
                " ORDER BY id DESC LIMIT 1", (repo_id, p["project"])).fetchone()
            out.append({"project": p["project"], "name": last["name"] if last else p["project"],
                        "version": last["version"] if last else "", "summary": last["summary"] if last else "",
                        "files": p["files"], "updated": p["updated"]})
        return out

    def project_files(self, r, project: str) -> tuple[str, list[dict], list[str]] | None:
        rows = self.repo.db.connect().execute(
            "SELECT * FROM pypi_files WHERE repository_id=? AND project=? ORDER BY id", (r["id"], project)).fetchall()
        if not rows:
            return None
        base = f"/pypi/{quote(r['name'])}/packages/{quote(project)}/"
        files, versions = [], []
        for x in rows:
            if x["version"] not in versions:
                versions.append(x["version"])
            files.append({
                "filename": x["filename"], "url": base + quote(x["filename"]), "hashes": {"sha256": x["sha256"]},
                "requires-python": x["requires_python"] or None,
                "core-metadata": {"sha256": x["metadata_sha256"]} if x["metadata_sha256"] else None,
                "yanked": (x["yanked"] or True) if x["yanked"] is not None else False,
                "size": x["size"], "upload-time": x["uploaded"],
            })
        return rows[-1]["name"], files, versions

    def file(self, repo_id: int, project: str, filename: str):
        return self.repo.db.connect().execute(
            "SELECT * FROM pypi_files WHERE repository_id=? AND project=? AND filename=?",
            (repo_id, project, filename)).fetchone()


# --- proxy ------------------------------------------------------------------------------------

class _LinkParser(HTMLParser):
    """Anchors of a PEP 503 HTML project page."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links: list[tuple[dict, str]] = []
        self._cur: dict | None = None
        self._text: list[str] = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._cur = {k: (v if v is not None else "") for k, v in attrs}
            self._text = []

    def handle_data(self, data):
        if self._cur is not None:
            self._text.append(data)

    def handle_endtag(self, tag):
        if tag == "a" and self._cur is not None:
            self.links.append((self._cur, "".join(self._text).strip()))
            self._cur = None


def parse_html_project(body: bytes, page_url: str) -> list[dict]:
    p = _LinkParser()
    p.feed(body.decode("utf-8", "replace"))
    files = []
    for attrs, text in p.links:
        href = attrs.get("href")
        if not href:
            continue
        url, _, frag = urljoin(page_url, href).partition("#")
        hashes = {}
        if "=" in frag:
            algo, _, value = frag.partition("=")
            hashes[algo] = value
        filename = text or url.rsplit("/", 1)[-1]
        cm_raw = attrs.get("data-core-metadata", attrs.get("data-dist-info-metadata"))
        cm = None
        if cm_raw is not None and cm_raw != "false":
            algo, _, value = cm_raw.partition("=")
            cm = {algo: value} if value else True
        y = attrs.get("data-yanked")
        files.append({"filename": filename, "url": url, "hashes": hashes,
                      "requires-python": attrs.get("data-requires-python") or None,
                      "core-metadata": cm, "yanked": (y or True) if y is not None else False})
    return files


def parse_json_project(body: bytes, page_url: str) -> tuple[list[dict], list[str] | None]:
    data = json.loads(body)
    files = []
    for f in data.get("files", []):
        cm = f.get("core-metadata", f.get("dist-info-metadata"))
        files.append({"filename": f["filename"], "url": urljoin(page_url, f["url"]),
                      "hashes": f.get("hashes") or {}, "requires-python": f.get("requires-python"),
                      "core-metadata": cm or None, "yanked": f.get("yanked") or False,
                      "size": f.get("size"), "upload-time": f.get("upload-time")})
    return files, data.get("versions")


class PypiProxy:
    """Pull-through cache in front of PyPI (or another simple index)."""

    def __init__(self, repo, transport=None):
        self.repo = repo
        self.cfg = repo.cfg
        self.root = self.cfg.cache_dir / "pypi"
        self._transport = transport
        self._client = None

    def client(self):
        if self._client is None:
            import httpx

            from .. import __version__
            from .netguard import upstream_client

            self._client = upstream_client(
                self.cfg, self._transport, follow_redirects=True,
                timeout=httpx.Timeout(30.0, read=120.0),
                headers={"User-Agent": f"Alloy/{__version__} (python proxy)", "Accept-Encoding": "identity"},
            )
        return self._client

    async def close(self):
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    @staticmethod
    def settings(r) -> tuple[str, str, int, int]:
        rc = json.loads(r["config"] or "{}")
        return (rc.get("upstream", DEFAULT_UPSTREAM).rstrip("/"),
                rc.get("files_upstream", DEFAULT_FILES_UPSTREAM).rstrip("/"),
                int(rc.get("metadata_ttl", 0)) or None, int(rc.get("max_file_bytes", 0)) or None)

    def local(self, r, key: str) -> Path:
        return self.root / r["name"] / key

    def _row(self, r, key):
        return self.repo.db.connect().execute(
            "SELECT * FROM proxy_cache WHERE repository_id=? AND path=?", (r["id"], key)).fetchone()

    def _touch(self, r, key, row, fetched: bool = False) -> None:
        now = md.utcnow()
        if not fetched and row is not None and now - md.parse_iso(row["last_access"]) < dt.timedelta(hours=1):
            return
        cols = "last_access=?, fetched=?" if fetched else "last_access=?"
        args = (md.iso(now), md.iso(now)) if fetched else (md.iso(now),)
        with self.repo.db.connect() as conn:
            conn.execute(f"UPDATE proxy_cache SET {cols} WHERE repository_id=? AND path=?", (*args, r["id"], key))

    def _store(self, r, key: str, tmp: str, size: int, etag: str | None, ctype: str) -> None:
        local = self.local(r, key)
        local.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(tmp, 0o640)
        os.replace(tmp, local)
        now = md.iso(md.utcnow())
        with self.repo.db.connect() as conn:
            conn.execute(
                "INSERT INTO proxy_cache (repository_id, path, size, fetched, last_access, etag, last_modified,"
                " content_type) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(repository_id, path) DO UPDATE SET"
                " size=excluded.size, fetched=excluded.fetched, last_access=excluded.last_access,"
                " etag=excluded.etag, last_modified=excluded.last_modified, content_type=excluded.content_type",
                (r["id"], key, size, now, now, etag, None, ctype))
        keep_within_limit(self.repo)

    def _tmpdir(self) -> Path:
        d = self.root / ".tmp"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def cached_projects(self, r) -> list[str]:
        """The proxy's /simple/ lists what it has cached: PyPI's full list is 600k+ names nobody installs from."""
        return [x["path"][len("simple/"):-len(".json")] for x in self.repo.db.connect().execute(
            "SELECT path FROM proxy_cache WHERE repository_id=? AND path LIKE 'simple/%.json'", (r["id"],))]

    def rewrite(self, r, files: list[dict]) -> list[dict]:
        """Point file URLs that live on the files upstream at this repository's files/ path."""
        _, files_up, _, _ = self.settings(r)
        base = f"/pypi/{quote(r['name'])}/files/"
        out = []
        for f in files:
            f = dict(f)
            url = f["url"]
            if url.startswith(files_up + "/"):
                rest = url[len(files_up) + 1:]
                if all(_PATH_SEG.match(s) and s not in (".", "..") for s in rest.split("/")):
                    f["url"] = base + rest
            out.append(f)
        return out

    async def project(self, r, project: str) -> tuple[str, list[dict], list[str], str]:
        """(display name, files with rewritten URLs, versions, cache note). NotFound if upstream has no such project."""
        import httpx

        upstream, _, ttl, _ = self.settings(r)
        ttl = ttl or self.cfg.proxy_metadata_ttl
        key = f"simple/{project}.json"
        local = self.local(r, key)
        row = self._row(r, key)
        have = row is not None and local.is_file()

        def load(note: str):
            self._touch(r, key, row, fetched=(note == "revalidated"))
            d = json.loads(local.read_bytes())
            return d["name"], self.rewrite(r, d["files"]), d["versions"], note

        if have and (md.utcnow() - md.parse_iso(row["fetched"])).total_seconds() < ttl:
            return load("hit")
        url = f"{upstream}/{project}/"
        headers = {"Accept": f"{JSON_TYPE}, {HTML_TYPE};q=0.2, text/html;q=0.1"}
        if have and row["etag"]:
            headers["If-None-Match"] = row["etag"]
        client = self.client()
        try:
            resp = await client.get(url, headers=headers)
        except httpx.HTTPError as e:
            if have:
                log.warning("upstream %s failed (%s); serving stale copy", url, e)
                return load("stale")
            raise UpstreamError(f"upstream unreachable: {e.__class__.__name__}") from None
        if resp.status_code == 304 and have:
            return load("revalidated")
        if resp.status_code in (404, 410):
            raise NotFound(f"upstream has no project {project}")
        if resp.status_code != 200:
            if have:
                log.warning("upstream %s answered %s; serving stale copy", url, resp.status_code)
                return load("stale")
            raise UpstreamError(f"upstream answered HTTP {resp.status_code}")
        if len(resp.content) > MAX_INDEX_BYTES:
            raise UpstreamError("upstream index page is too large")
        page_url = str(resp.url)
        ctype = resp.headers.get("content-type", "").split(";")[0].strip().lower()
        try:
            if ctype == JSON_TYPE or ctype.endswith("+json") or ctype == "application/json":
                files, versions = parse_json_project(resp.content, page_url)
                name = json.loads(resp.content).get("name") or project
            else:
                files, versions = parse_html_project(resp.content, page_url), None
                name = project
        except (ValueError, KeyError, TypeError) as e:
            raise UpstreamError(f"upstream sent an index page Alloy can't read ({e.__class__.__name__})") from None
        if versions is None:
            versions = []
            for f in files:
                v = version_from_filename(project, f["filename"])
                if v and v not in versions:
                    versions.append(v)
        body = json.dumps({"name": name, "files": files, "versions": versions}).encode()
        fd, tmp = tempfile.mkstemp(dir=self._tmpdir())
        with os.fdopen(fd, "wb") as f:
            f.write(body)
        self._store(r, key, tmp, len(body), resp.headers.get("etag"), "application/json")
        return name, self.rewrite(r, files), versions, "miss"

    async def project_of(self, r, rest: str, wanted) -> str | None:
        """The project that files/<rest> belongs to, if wanted(project) and the project's index lists that file. A
        file name alone doesn't say: foo-bar-1.0.tar.gz could be of foo or foo-bar."""
        want = unquote(rest)
        want = want[:-len(".metadata")] if want.endswith(".metadata") else want
        filename = want.rsplit("/", 1)[-1]
        for project in list(dict.fromkeys(normalize(filename[:i]) for i, c in enumerate(filename) if c == "-" and i))[:20]:
            if not wanted(project):
                continue
            try:
                _, files, _, _ = await self.project(r, project)
            except NotFound:
                continue
            if any(unquote(f["url"].partition("/files/")[2]) == want for f in files):
                return project
        return None

    async def file(self, r, rest: str):
        """A cached file, a streamed one that fills the cache, or a redirect for files over max_file_bytes."""
        from fastapi.responses import FileResponse, Response, StreamingResponse
        import httpx

        if not rest or not all(_PATH_SEG.match(s) and s not in (".", "..") for s in rest.split("/")):
            raise NotFound("not a package file path")
        _, files_up, _, max_file = self.settings(r)
        max_file = max_file or self.cfg.pypi_max_file_bytes
        key = "files/" + rest
        local = self.local(r, key)
        row = self._row(r, key)
        if row is not None and local.is_file():  # files never change: a hit is always fresh
            self._touch(r, key, row)
            return FileResponse(local, media_type=passive_type(row["content_type"]),
                                headers={"X-Alloy-Cache": "hit", "Cache-Control": "public, max-age=31536000, immutable"})
        url = f"{files_up}/{rest}"
        client = self.client()
        try:
            resp = await client.send(client.build_request("GET", url), stream=True)
        except httpx.HTTPError as e:
            raise UpstreamError(f"upstream unreachable: {e.__class__.__name__}") from None
        if resp.status_code in (403, 404, 410):
            await resp.aclose()
            raise NotFound(f"upstream has no {rest}")
        if resp.status_code != 200:
            await resp.aclose()
            raise UpstreamError(f"upstream answered HTTP {resp.status_code}")
        length = resp.headers.get("content-length")
        if length is None or not length.isdigit() or int(length) > max_file:
            # Big (or unsized) file: pip fetches it from the upstream and checks it against the index's sha256.
            await resp.aclose()
            return Response(status_code=302, headers={"Location": str(resp.url), "X-Alloy-Cache": "redirect"})
        ctype = passive_type(resp.headers.get("content-type"))
        return StreamingResponse(self._tee(r, key, resp, ctype), media_type=ctype,
                                 headers={"X-Alloy-Cache": "miss", "Content-Length": length})

    async def _tee(self, r, key: str, resp, ctype: str):
        fd, tmp = tempfile.mkstemp(dir=self._tmpdir())
        size = 0
        ok = False
        try:
            with os.fdopen(fd, "wb") as out:
                async for chunk in resp.aiter_raw():
                    out.write(chunk)
                    size += len(chunk)
                    yield chunk
            ok = int(resp.headers["content-length"]) == size
            if ok:
                self._store(r, key, tmp, size, resp.headers.get("etag"), ctype)
        finally:
            await resp.aclose()
            if not ok and os.path.exists(tmp):
                os.unlink(tmp)

