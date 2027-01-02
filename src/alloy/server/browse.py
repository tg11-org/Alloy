"""Directory listings of what each repository holds, like a mirror's "Index of /ubuntu/".

/browse/                       repositories the viewer may see
/browse/<repo>/<dir>/          one directory level; files link to their real download URL

Hosted raw repositories list <package>/<version>/<file>. Hosted apt repositories list their
generated dists/ indexes and pool/. Proxy repositories list what is in the local cache right now,
so a guest can see what has been archived without asking upstream for anything. Group repositories
list their members' files merged (the first member that has a path wins), like the group URL serves them.
Add ?format=json for a machine-readable listing.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from urllib.parse import quote

from fastapi import Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .accounts import can_read, readable_repo_ids
from .orgs import repo_role
from .service import NotFound


@dataclass
class Entry:
    name: str
    is_dir: bool
    size: int = 0
    modified: str = ""
    href: str = ""
    count: int = 0               # directories: files somewhere below
    extra: dict = field(default_factory=dict)


def _like_prefix(prefix: str) -> str:
    return prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def group_members(conn, r, readable: set[int] | None = None) -> list:
    """A group's member rows in lookup order, leaving out any the viewer may not read."""
    out = []
    for name in json.loads(r["config"] or "{}").get("members", []):
        m = conn.execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
        if m is not None and m["type"] != "group" and (readable is None or m["id"] in readable):
            out.append(m)
    return out


def repo_files(conn, r, prefix: str, readable: set[int] | None = None) -> list[tuple[str, int, str, str]]:
    """(path, size, modified, download href) for every file under prefix in repository r."""
    like = _like_prefix(prefix)
    out: list[tuple[str, int, str, str]] = []
    if r["type"] == "group":
        seen: set[str] = set()
        for m in group_members(conn, r, readable):
            for f in repo_files(conn, m, prefix):
                if f[0] not in seen:
                    seen.add(f[0])
                    out.append(f)
        return out
    if r["format"] == "raw" and r["type"] == "hosted":
        for a in conn.execute(
            "SELECT p.name || '/' || v.version || '/' || a.name path, a.size, a.uploaded,"
            " p.name pkg, v.version ver, a.name file FROM assets a JOIN versions v ON v.id=a.version_id"
            " JOIN packages p ON p.id=v.package_id WHERE p.repository_id=?"
            " AND (p.name || '/' || v.version || '/' || a.name) LIKE ? ESCAPE '\\'", (r["id"], like)):
            href = f"/files/{quote(a['pkg'])}/{quote(a['ver'])}/{quote(a['file'])}"
            out.append((a["path"], a["size"], a["uploaded"], href))
    elif r["format"] == "pypi" and r["type"] == "hosted":
        base = f"/pypi/{quote(r['name'])}/packages/"
        for a in conn.execute(
            "SELECT project || '/' || filename path, size, uploaded, project, filename FROM pypi_files"
            " WHERE repository_id=? AND (project || '/' || filename) LIKE ? ESCAPE '\\'", (r["id"], like)):
            out.append((a["path"], a["size"], a["uploaded"], base + quote(a["project"]) + "/" + quote(a["filename"])))
    elif r["format"] == "npm" and r["type"] == "hosted":
        base = f"/npm/{quote(r['name'])}/"
        for a in conn.execute(
            "SELECT package || '/' || filename path, size, published, package, filename FROM npm_versions"
            " WHERE repository_id=? AND (package || '/' || filename) LIKE ? ESCAPE '\\'", (r["id"], like)):
            out.append((a["path"], a["size"], a["published"], base + a["package"] + "/-/" + quote(a["filename"])))
    elif r["format"] == "cargo" and r["type"] == "hosted":
        base = f"/cargo/{quote(r['name'])}/crates/"
        for a in conn.execute(
            "SELECT name || '/' || name || '-' || version || '.crate' path, size, published, name, version"
            " FROM cargo_versions WHERE repository_id=?"
            " AND (name || '/' || name || '-' || version || '.crate') LIKE ? ESCAPE '\\'", (r["id"], like)):
            out.append((a["path"], a["size"], a["published"], f"{base}{quote(a['name'])}/{quote(a['version'])}/download"))
    elif r["format"] == "nuget" and r["type"] == "hosted":
        base = f"/nuget/{quote(r['name'])}/v3/flat/"
        for a in conn.execute(
            "SELECT name || '/' || norm_version || '/' || name || '.' || norm_version || '.nupkg' path, size, published,"
            " lower_id, norm_version v FROM nuget_versions WHERE repository_id=?"
            " AND (name || '/' || norm_version || '/' || name || '.' || norm_version || '.nupkg') LIKE ? ESCAPE '\\'",
                (r["id"], like)):
            out.append((a["path"], a["size"], a["published"], f"{base}{a['lower_id']}/{a['v']}/{a['lower_id']}.{a['v']}.nupkg"))
    elif r["format"] == "docker" and r["type"] == "hosted":
        for a in conn.execute(  # each tag's manifest; the repository's own page has the sizes of the images
            "SELECT t.image, t.tag, m.size, t.updated FROM docker_tags t JOIN docker_manifests m ON"
            " m.repository_id=t.repository_id AND m.image=t.image AND m.digest=t.digest WHERE t.repository_id=?"
            " AND (t.image || '/' || t.tag) LIKE ? ESCAPE '\\'", (r["id"], like)):
            out.append((f"{a['image']}/{a['tag']}", a["size"], a["updated"],
                        f"/v2/{quote(r['name'])}/{a['image']}/manifests/{quote(a['tag'])}"))
    elif r["format"] == "apt" and r["type"] == "hosted":
        base = f"/apt/{quote(r['name'])}/"
        for a in conn.execute(
            "SELECT filename, max(size) size, max(uploaded) uploaded FROM apt_packages WHERE repository_id=?"
            " AND filename LIKE ? ESCAPE '\\' GROUP BY filename", (r["id"], like)):
            out.append((a["filename"], a["size"], a["uploaded"], base + quote(a["filename"])))
        for f in conn.execute(
            "SELECT 'dists/' || f.dist || '/' || f.path path, length(f.body) size, d.generated FROM apt_files f"
            " LEFT JOIN apt_dists d ON d.repository_id=f.repository_id AND d.dist=f.dist WHERE f.repository_id=?"
            " AND ('dists/' || f.dist || '/' || f.path) LIKE ? ESCAPE '\\'", (r["id"], like)):
            out.append((f["path"], f["size"], f["generated"] or "", base + quote(f["path"])))
    elif r["type"] == "proxy":
        base = f"/apt/{quote(r['name'])}/" if r["format"] == "apt" else f"/{r['format']}/{quote(r['name'])}/"
        for c in conn.execute(
            "SELECT path, size, fetched FROM proxy_cache WHERE repository_id=? AND path LIKE ? ESCAPE '\\'",
            (r["id"], like)):
            href = base + quote(c["path"], safe="/?=&%")
            if r["format"] == "pypi" and c["path"].startswith("simple/") and c["path"].endswith(".json"):
                href = base + "simple/" + quote(c["path"][7:-5]) + "/"  # cached as JSON, served as the index page
            if r["format"] == "snap" and c["path"].startswith("info/") and c["path"].endswith(".json"):
                href = base + c["path"][:-5]
            if r["format"] == "conda" and c["path"].startswith("missing/"):
                continue  # notes of what the channel doesn't have
            if r["format"] == "github":
                from .github import browse_href

                href = browse_href(r, c["path"])
            if r["format"] == "npm":
                from .npm import browse_href as npm_href

                href = npm_href(r, c["path"])
            if r["format"] == "cargo":
                from .cargo import browse_href as cargo_href

                href = cargo_href(r, c["path"])
            if r["format"] == "nuget":
                from .nuget import browse_href as nuget_href

                href = nuget_href(r, c["path"])
            if r["format"] == "docker":
                from .docker import browse_href as docker_href

                href = docker_href(r, c["path"])
            if r["format"] == "iso":
                from .iso import browse_href as iso_href

                href = iso_href(r, c["path"])
            out.append((c["path"], c["size"], c["fetched"], href))
    return out


def summary(conn, r, readable: set[int] | None = None) -> dict:
    if r["type"] == "group":
        parts = [summary(conn, m) for m in group_members(conn, r, readable)]
        return {"files": sum(p["files"] for p in parts), "size": sum(p["size"] for p in parts),
                "modified": max((p["modified"] for p in parts), default="")}
    if r["type"] == "proxy":  # caches can hold many thousands of files: let SQLite add them up
        s = conn.execute("SELECT count(*) n, coalesce(sum(size),0) size, coalesce(max(fetched),'') m"
                         " FROM proxy_cache WHERE repository_id=?", (r["id"],)).fetchone()
        return {"files": s["n"], "size": s["size"], "modified": s["m"]}
    files = repo_files(conn, r, "")
    return {"files": len(files), "size": sum(f[1] for f in files),
            "modified": max((f[2] or "" for f in files), default="")}


def listing(conn, r, path: str, readable: set[int] | None = None) -> tuple[list[Entry], tuple | None]:
    """Entries directly inside `path` (no leading/trailing slash; '' is the top), or (_, file) if path is a file."""
    prefix = path + "/" if path else ""
    dirs: dict[str, Entry] = {}
    files: list[Entry] = []
    for p, size, modified, href in repo_files(conn, r, path, readable):
        if p == path:
            return [], (p, size, modified, href)
        if not p.startswith(prefix):  # e.g. "pack-2/..." when listing "pack"
            continue
        rest = p[len(prefix):]
        head, sep, _ = rest.partition("/")
        if sep:
            d = dirs.setdefault(head, Entry(head, True, href=quote(head) + "/"))
            d.size += size
            d.count += 1
            d.modified = max(d.modified, modified or "")
        else:
            files.append(Entry(head, False, size, modified or "", href))
    return sorted(dirs.values(), key=lambda e: e.name) + sorted(files, key=lambda e: e.name), None


def register(app, templates, repo, viewer):
    def visible_repo(request: Request, name: str):
        conn = repo.db.connect()
        r = conn.execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
        if r is None or not can_read(conn, viewer(request), r):
            raise NotFound(f"no repository {name}")
        return conn, r

    def wants_json(request: Request) -> bool:
        return request.query_params.get("format") == "json"

    def owner_names(conn) -> dict[int, str]:
        return {u["id"]: u["username"] for u in conn.execute("SELECT id, username FROM users")}

    @app.get("/browse", include_in_schema=False)
    def browse_redirect():
        return RedirectResponse("/browse/", status_code=308)

    @app.get("/browse/", response_class=HTMLResponse)
    def browse_top(request: Request):
        conn = repo.db.connect()
        user = viewer(request)
        owners = owner_names(conn)
        orgs = {o["id"]: o["name"] for o in conn.execute("SELECT id, name FROM organizations")}
        readable = readable_repo_ids(conn, user)
        rows = []
        for r in conn.execute("SELECT * FROM repositories ORDER BY name"):
            if r["id"] not in readable:
                continue
            rows.append({
                "name": r["name"], "type": r["type"], "format": r["format"],
                "visibility": r["visibility"] or "public",
                "owner": orgs.get(r["org_id"]) or owners.get(r["owner_id"]),
                **summary(conn, r, readable),
            })
        if wants_json(request):
            return JSONResponse({"repositories": rows})
        return templates.TemplateResponse(request, "browse.html", {"top": True, "repos": rows, "crumbs": []})

    @app.get("/browse/{name}", include_in_schema=False)
    def browse_repo_redirect(name: str):
        return RedirectResponse(f"/browse/{quote(name)}/", status_code=308)

    @app.get("/browse/{name}/{path:path}", response_class=HTMLResponse)
    def browse_dir(request: Request, name: str, path: str):
        conn, r = visible_repo(request, name)
        clean = path.strip("/")
        if ".." in clean.split("/"):
            raise NotFound("no such directory")
        entries, file = listing(conn, r, clean, readable_repo_ids(conn, viewer(request)))
        if file is not None:
            return RedirectResponse(file[3], status_code=302)
        if clean and not entries:
            raise NotFound(f"nothing under {name}/{clean}/")
        if clean and not path.endswith("/"):
            return RedirectResponse(f"/browse/{quote(name)}/{quote(clean)}/", status_code=308)
        if wants_json(request):
            return JSONResponse({
                "repository": r["name"], "path": clean,
                "entries": [{"name": e.name, "type": "dir" if e.is_dir else "file", "size": e.size,
                             "modified": e.modified, "files": e.count if e.is_dir else None,
                             "url": None if e.is_dir else e.href} for e in entries],
            })
        parts = [p for p in clean.split("/") if p]
        crumbs = [{"name": r["name"], "href": f"/browse/{quote(r['name'])}/"}]
        for i, part in enumerate(parts):
            crumbs.append({"name": part, "href": f"/browse/{quote(r['name'])}/" + "/".join(quote(p) for p in parts[: i + 1]) + "/"})
        return templates.TemplateResponse(request, "browse.html", {
            "top": False, "r": dict(r), "entries": entries, "crumbs": crumbs,
            "parent": crumbs[-2]["href"] if len(crumbs) > 1 else "/browse/",
            "total": sum(e.size for e in entries),
            "can_manage": r["type"] == "hosted" and repo_role(conn, viewer(request), r) in ("owner", "admin"),
        })
