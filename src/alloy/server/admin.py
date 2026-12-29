"""The admin panel (/admin, site admins only) and organization pages (/orgs, managed by their owners).

Everything here is also possible from the `alloy` CLI on the server; the panel is the same actions in a browser,
signed in with TG11-Accounts. Every form carries the per-session CSRF token and every change lands in the audit log.
"""

from __future__ import annotations

import functools
import inspect
import json
import urllib.parse
from typing import Callable

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import metadata as md
from . import auth, orgs, personal
from .accounts import SESSION_COOKIE, readable_repo_ids
from .service import DEFAULT_UPSTREAMS, REPO_KINDS, AlloyError, Repository

AUDIT_PAGE = 50
MEMBER_REPO_ROLES = ("read", "write", "admin")


def register(app: FastAPI, templates: Jinja2Templates, repo: Repository, viewer: Callable,
             client_ip: Callable) -> None:

    def csrf(request: Request) -> str:
        return personal.csrf_token(request.cookies.get(SESSION_COOKIE))

    def check(request: Request, sent: str) -> None:
        personal.check_csrf(request.cookies.get(SESSION_COOKIE), sent)

    def login_redirect(request: Request):
        return RedirectResponse("/auth/login?" + urllib.parse.urlencode({"next": request.url.path}), status_code=303)

    def not_found(request: Request, what: str):
        return templates.TemplateResponse(request, "404.html", {"what": what}, status_code=404)

    def back(path: str, msg: str = "", err: str = ""):
        q = {k: v for k, v in (("msg", msg), ("err", err)) if v}
        return RedirectResponse(path + ("?" + urllib.parse.urlencode(q) if q else ""), status_code=303)

    def actor(u) -> str:
        return f"user:{u.username}"

    def render(request: Request, template: str, ctx: dict, status: int = 200):
        ctx = {"csrf": csrf(request), "msg": request.query_params.get("msg", ""),
               "err": request.query_params.get("err", ""), "section": template.split("/")[-1].split(".")[0], **ctx}
        resp = templates.TemplateResponse(request, template, ctx, status_code=status)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def admin_only(fn):
        """Signed-out: off to sign-in. Signed in but not an admin: the page doesn't exist."""
        @functools.wraps(fn)
        def wrapper(request: Request, *a, **kw):
            u = viewer(request)
            if u is None:
                return login_redirect(request)
            if not u.is_admin:
                return not_found(request, "admin")
            return fn(request, u, *a, **kw)
        # FastAPI reads the signature for parameters: drop `u`, which the wrapper supplies.
        sig = inspect.signature(fn)
        wrapper.__signature__ = sig.replace(parameters=[p for n, p in sig.parameters.items() if n != "u"])
        return wrapper

    # --- dashboard -----------------------------------------------------------------------------
    @app.get("/admin", response_class=HTMLResponse, include_in_schema=False)
    @admin_only
    def admin_home(request: Request, u):
        conn = repo.db.connect()
        now = md.iso(md.utcnow())
        q = lambda sql, *a: conn.execute(sql, a).fetchone()[0]  # noqa: E731
        stats = {
            "users": q("SELECT count(*) FROM users"),
            "admins": q("SELECT count(*) FROM users WHERE is_admin=1"),
            "disabled": q("SELECT count(*) FROM users WHERE disabled=1"),
            "orgs": q("SELECT count(*) FROM organizations"),
            "repos": q("SELECT count(*) FROM repositories"),
            "packages": q("SELECT count(*) FROM packages"),
            "versions": q("SELECT count(*) FROM versions"),
            "tokens": q("SELECT count(*) FROM tokens WHERE revoked=0 AND (expires IS NULL OR expires>?)", now),
            "support": q("SELECT count(*) FROM support_messages WHERE status='open'"),
            "sessions": q("SELECT count(*) FROM sessions WHERE expires>?", now),
        }
        recent = [dict(r) for r in conn.execute("SELECT * FROM audit ORDER BY id DESC LIMIT 12")]
        return render(request, "admin/home.html", {"stats": stats, "recent": recent,
                                                 "root_warning": repo.root_expiry_warning()})

    # --- users ---------------------------------------------------------------------------------
    @app.get("/admin/users", response_class=HTMLResponse, include_in_schema=False)
    @admin_only
    def admin_users(request: Request, u):
        conn = repo.db.connect()
        rows = [dict(r) for r in conn.execute(
            "SELECT u.*, (SELECT count(*) FROM tokens t WHERE t.user_id=u.id AND t.revoked=0) tokens,"
            " (SELECT group_concat(o.name, ', ') FROM organization_members m JOIN organizations o ON o.id=m.org_id"
            "  WHERE m.user_id=u.id) orgs FROM users u ORDER BY u.username")]
        return render(request, "admin/users.html", {"users": rows})

    def user_by_name(conn, username: str):
        return conn.execute("SELECT * FROM users WHERE username=? ORDER BY id LIMIT 1", (username,)).fetchone()

    @app.get("/admin/users/{username}", response_class=HTMLResponse, include_in_schema=False)
    @admin_only
    def admin_user(request: Request, u, username: str):
        conn = repo.db.connect()
        t = user_by_name(conn, username)
        if t is None:
            return not_found(request, username)
        owned = [dict(r) for r in conn.execute(
            "SELECT name, type, format, visibility FROM repositories WHERE owner_id=? ORDER BY name", (t["id"],))]
        member = [dict(r) for r in conn.execute(
            "SELECT r.name, r.type, r.format, m.role FROM repository_members m JOIN repositories r"
            " ON r.id=m.repository_id WHERE m.user_id=? ORDER BY r.name", (t["id"],))]
        sessions = conn.execute("SELECT count(*) n, max(created) last FROM sessions WHERE user_id=? AND expires>?",
                                (t["id"], md.iso(md.utcnow()))).fetchone()
        activity = [dict(r) for r in conn.execute(
            "SELECT * FROM audit WHERE actor LIKE ? ESCAPE '\\' OR target=? ORDER BY id DESC LIMIT 15",
            (f"user:{_like(t['username'])}%", t["username"]))]
        return render(request, "admin/user.html", {
            "t": dict(t), "owned": owned, "member": member, "orgs": orgs.user_orgs(conn, t["id"]),
            "tokens": personal.list_for(conn, t["id"]), "sessions": dict(sessions), "activity": activity,
            "is_self": t["id"] == u.id})

    @app.post("/admin/users/{username}", include_in_schema=False)
    @admin_only
    def admin_user_change(request: Request, u, username: str, csrf: str = Form(""), action: str = Form("")):
        check(request, csrf)
        path = f"/admin/users/{urllib.parse.quote(username)}"
        try:
            with repo.db.connect() as conn:
                t = user_by_name(conn, username)
                if t is None:
                    return not_found(request, username)
                kw = {"admin_on": {"admin": True}, "admin_off": {"admin": False},
                      "disable": {"disabled": True}, "enable": {"disabled": False}}.get(action)
                if kw is not None:
                    orgs.set_user_flags(conn, t["id"], actor=actor(u), ip=client_ip(request),
                                        acting_user_id=u.id, **kw)
                    msg = {"admin_on": "now a site admin", "admin_off": "no longer a site admin",
                           "disable": "disabled and signed out everywhere", "enable": "enabled again"}[action]
                elif action == "sign_out":
                    n = orgs.end_sessions(conn, t["id"], actor(u), client_ip(request))
                    msg = f"signed out of {n} session{'s' if n != 1 else ''}"
                elif action == "revoke_tokens":
                    n = conn.execute("UPDATE tokens SET revoked=1 WHERE user_id=? AND revoked=0", (t["id"],)).rowcount
                    repo.audit(conn, actor(u), "token.revoke", f"user:{t['username']}", {"all": True, "count": n},
                               client_ip(request))
                    msg = f"revoked {n} token{'s' if n != 1 else ''}"
                else:
                    raise AlloyError("unknown action")
        except AlloyError as e:
            return back(path, err=str(e))
        return back(path, msg=f"{username}: {msg}")

    # --- organizations (list and create are admin-only; each org page is for its owners) ---------
    @app.get("/admin/orgs", response_class=HTMLResponse, include_in_schema=False)
    @admin_only
    def admin_orgs(request: Request, u):
        conn = repo.db.connect()
        rows = [dict(r) for r in conn.execute(
            "SELECT o.*, (SELECT count(*) FROM organization_members m WHERE m.org_id=o.id) members,"
            " (SELECT count(*) FROM repositories r WHERE r.org_id=o.id) repos,"
            " (SELECT group_concat(u.username, ', ') FROM organization_members m JOIN users u ON u.id=m.user_id"
            "  WHERE m.org_id=o.id AND m.role='owner') owners FROM organizations o ORDER BY o.name")]
        users = [r["username"] for r in conn.execute("SELECT username FROM users WHERE disabled=0 ORDER BY username")]
        return render(request, "admin/orgs.html", {"orgs": rows, "usernames": users})

    @app.post("/admin/orgs", include_in_schema=False)
    @admin_only
    def admin_org_create(request: Request, u, csrf: str = Form(""), name: str = Form(""),
                         display_name: str = Form(""), description: str = Form(""), owner: str = Form("")):
        check(request, csrf)
        try:
            with repo.db.connect() as conn:
                orgs.create_org(conn, name, display_name, description, owner.strip() or u.username, actor(u),
                                client_ip(request))
        except AlloyError as e:
            return back("/admin/orgs", err=str(e))
        return back(f"/orgs/{urllib.parse.quote(name.strip().lower())}", msg="organization created")

    @app.get("/orgs", response_class=HTMLResponse, include_in_schema=False)
    def org_list(request: Request):
        u = viewer(request)
        conn = repo.db.connect()
        mine = {o["id"]: o["role"] for o in orgs.user_orgs(conn, u.id)} if u else {}
        rows = []
        for o in conn.execute("SELECT * FROM organizations ORDER BY name"):
            rows.append({**dict(o), "role": mine.get(o["id"])})
        return render(request, "orgs.html", {"orgs": rows})

    @app.get("/orgs/{name}", response_class=HTMLResponse, include_in_schema=False)
    def org_page(request: Request, name: str):
        u = viewer(request)
        conn = repo.db.connect()
        o = conn.execute("SELECT * FROM organizations WHERE name=?", (name,)).fetchone()
        if o is None:
            return not_found(request, name)
        role = orgs.org_role(conn, o["id"], u.id) if u else None
        readable = readable_repo_ids(conn, u)
        repos = [dict(r) for r in conn.execute(
            "SELECT id, name, type, format, visibility FROM repositories WHERE org_id=? ORDER BY name", (o["id"],))
            if r["id"] in readable]
        can_see_members = u is not None and (u.is_admin or role is not None)
        return render(request, "org.html", {
            "o": dict(o), "role": role, "repos": repos, "manage": orgs.can_manage_org(conn, u, o),
            "members": orgs.members(conn, o["id"]) if can_see_members else [],
            "roles": orgs.ORG_ROLES, "is_site_admin": bool(u and u.is_admin)})

    def org_change(request: Request, name: str, csrf_sent: str, fn):
        """Run fn(conn, user, org) for the org's owners and site admins; redirect back with the result."""
        u = viewer(request)
        if u is None:
            return login_redirect(request)
        check(request, csrf_sent)
        path = f"/orgs/{urllib.parse.quote(name)}"
        try:
            with repo.db.connect() as conn:
                o = conn.execute("SELECT * FROM organizations WHERE name=?", (name,)).fetchone()
                if o is None or not orgs.can_manage_org(conn, u, o):
                    return not_found(request, name)
                result = fn(conn, u, o)
        except AlloyError as e:
            return back(path, err=str(e))
        if isinstance(result, RedirectResponse):
            return result
        return back(path, msg=result or "saved")

    @app.post("/orgs/{name}/members", include_in_schema=False)
    def org_member(request: Request, name: str, csrf: str = Form(""), username: str = Form(""),
                   role: str = Form("member")):
        def fn(conn, u, o):
            orgs.set_member(conn, o, username, role, actor(u), client_ip(request))
            return f"{username.strip()} removed" if role == "remove" else f"{username.strip()} is now {role}"
        return org_change(request, name, csrf, fn)

    @app.post("/orgs/{name}/settings", include_in_schema=False)
    def org_settings(request: Request, name: str, csrf: str = Form(""), display_name: str = Form(""),
                     description: str = Form("")):
        return org_change(request, name, csrf, lambda conn, u, o: orgs.update_org(
            conn, o, display_name, description, actor(u), client_ip(request)) or "details saved")

    @app.post("/orgs/{name}/repos/{repository}/visibility", include_in_schema=False)
    def org_repo_visibility(request: Request, name: str, repository: str, csrf: str = Form(""),
                            visibility: str = Form("")):
        def fn(conn, u, o):
            r = conn.execute("SELECT * FROM repositories WHERE name=? AND org_id=?", (repository, o["id"])).fetchone()
            if r is None:
                raise AlloyError(f"{o['name']} doesn't own a repository called {repository}")
            orgs.set_repo_visibility(conn, r, visibility, actor(u), client_ip(request))
            return f"{repository} is now {visibility}"
        out = org_change(request, name, csrf, fn)
        repo.refresh_export()
        return out

    @app.post("/orgs/{name}/delete", include_in_schema=False)
    def org_delete(request: Request, name: str, csrf: str = Form(""), confirm: str = Form("")):
        def fn(conn, u, o):
            if not u.is_admin:
                raise AlloyError("only a site admin can delete an organization")
            if confirm.strip() != o["name"]:
                raise AlloyError("type the organization's name to confirm")
            orgs.delete_org(conn, o, actor(u), client_ip(request))
            return back("/admin/orgs", msg=f"{o['name']} deleted")
        return org_change(request, name, csrf, fn)

    # --- repositories --------------------------------------------------------------------------
    def owner_choices(conn) -> list[str]:
        return ([f"org:{o['name']}" for o in conn.execute("SELECT name FROM organizations ORDER BY name")] +
                [f"user:{x['username']}" for x in conn.execute("SELECT username FROM users ORDER BY username")])

    @app.get("/admin/repos", response_class=HTMLResponse, include_in_schema=False)
    @admin_only
    def admin_repos(request: Request, u):
        conn = repo.db.connect()
        rows = []
        for r in conn.execute(
                "SELECT r.*, (SELECT count(*) FROM packages p WHERE p.repository_id=r.id) packages,"
                " (SELECT count(*) FROM repository_members m WHERE m.repository_id=r.id) members"
                " FROM repositories r ORDER BY r.name"):
            d = dict(r)
            d["owner"] = orgs.owner_label(conn, r)
            c = json.loads(r["config"] or "{}")
            d["detail"] = c.get("upstream") or (" → ".join(c.get("members", [])) if r["type"] == "group" else "")
            if r["format"] == "iso":
                from .iso import upstream_hosts

                d["detail"] = ", ".join(upstream_hosts(c))
            rows.append(d)
        return render(request, "admin/repos.html", {
            "repos": rows, "kinds": sorted(REPO_KINDS), "owners": owner_choices(conn),
            "candidates": [dict(r) for r in conn.execute(
                "SELECT name, type, format FROM repositories WHERE type!='group' ORDER BY format, name")]})

    @app.post("/admin/repos", include_in_schema=False)
    @admin_only
    def admin_repo_create(request: Request, u, csrf: str = Form(""), name: str = Form(""), kind: str = Form(""),
                          upstream: str = Form(""), members: list[str] = Form([]), owner: str = Form(""),
                          visibility: str = Form("public")):
        check(request, csrf)
        name = name.strip()
        type_, _, fmt = kind.partition(" ")
        config: dict = {}
        if type_ == "proxy":
            config["upstream"] = upstream.strip() or DEFAULT_UPSTREAMS.get(fmt, "")
        if type_ == "group":
            config["members"] = members
        try:
            repo.create_repository(name, type_, fmt, actor(u), config)
            with repo.db.connect() as conn:
                r = conn.execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
                if owner.strip():
                    orgs.set_repo_owner(conn, r, owner, actor(u), client_ip(request))
                if visibility == "private":
                    orgs.set_repo_visibility(conn, r, "private", actor(u), client_ip(request))
        except AlloyError as e:
            return back("/admin/repos", err=str(e))
        repo.refresh_export()
        return back(f"/admin/repos/{urllib.parse.quote(name)}", msg=f"created {type_} {fmt} repository {name}")

    @app.get("/admin/repos/{name}", response_class=HTMLResponse, include_in_schema=False)
    @admin_only
    def admin_repo(request: Request, u, name: str):
        conn = repo.db.connect()
        r = conn.execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
        if r is None:
            return not_found(request, name)
        d = dict(r)
        d["config"] = json.loads(r["config"] or "{}")
        d["owner"] = orgs.owner_label(conn, r)
        members = [dict(m) for m in conn.execute(
            "SELECT u.username, m.role FROM repository_members m JOIN users u ON u.id=m.user_id"
            " WHERE m.repository_id=? ORDER BY u.username", (r["id"],))]
        org_people = []
        if r["org_id"] is not None:
            org_people = [{**m, "repo_role": orgs.ORG_TO_REPO[m["role"]]} for m in orgs.members(conn, r["org_id"])]
        packages = [dict(p) for p in conn.execute(
            "SELECT p.name, (SELECT count(*) FROM versions v WHERE v.package_id=p.id) versions FROM packages p"
            " WHERE p.repository_id=? ORDER BY p.name", (r["id"],))]
        groups = [g["name"] for g in conn.execute("SELECT name, config FROM repositories WHERE type='group'")
                  if r["name"] in json.loads(g["config"] or "{}").get("members", [])]
        candidates = [dict(c) for c in conn.execute(
            "SELECT name, type FROM repositories WHERE type!='group' AND format=? ORDER BY name", (r["format"],))]
        return render(request, "admin/repo.html", {
            "r": d, "members": members, "org_people": org_people, "packages": packages, "groups": groups,
            "owners": owner_choices(conn), "roles": MEMBER_REPO_ROLES, "candidates": candidates})

    @app.post("/admin/repos/{name}", include_in_schema=False)
    @admin_only
    def admin_repo_change(request: Request, u, name: str, csrf: str = Form(""), action: str = Form(""),
                          owner: str = Form(""), visibility: str = Form(""), username: str = Form(""),
                          role: str = Form(""), members: list[str] = Form([])):
        check(request, csrf)
        path = f"/admin/repos/{urllib.parse.quote(name)}"
        try:
            if action == "group_members":
                out = repo.set_group_members(name, members, actor(u), client_ip(request))
                return back(path, msg="lookup order: " + " → ".join(out))
            with repo.db.connect() as conn:
                r = conn.execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
                if r is None:
                    return not_found(request, name)
                if action == "owner":
                    msg = "owner: " + orgs.set_repo_owner(conn, r, owner, actor(u), client_ip(request))
                elif action == "visibility":
                    orgs.set_repo_visibility(conn, r, visibility, actor(u), client_ip(request))
                    msg = f"now {visibility}"
                elif action == "member":
                    orgs.set_repo_member(conn, r, username, role, actor(u), client_ip(request))
                    msg = f"{username.strip()} removed" if role == "remove" else f"{username.strip()}: {role}"
                else:
                    raise AlloyError("unknown action")
        except AlloyError as e:
            return back(path, err=str(e))
        repo.refresh_export()
        return back(path, msg=msg)

    # --- tokens --------------------------------------------------------------------------------
    def token_rows(conn) -> list[dict]:
        now = md.iso(md.utcnow())
        users = {x["id"]: x["username"] for x in conn.execute("SELECT id, username FROM users")}
        repos = {x["id"]: x["name"] for x in conn.execute("SELECT id, name FROM repositories")}
        out = []
        for t in conn.execute("SELECT * FROM tokens ORDER BY revoked, id DESC"):
            out.append({
                "id": t["id"], "name": t["name"], "scopes": json.loads(t["scopes"]),
                "owner": users.get(t["user_id"], "?") if t["user_id"] is not None else None,
                "repositories": [repos.get(i, "?") for i in json.loads(t["repositories"] or "[]")],
                "created": t["created"], "last_used": t["last_used"], "expires": t["expires"],
                "state": "revoked" if t["revoked"] else ("expired" if t["expires"] and t["expires"] <= now else "active"),
            })
        return out

    @app.get("/admin/tokens", response_class=HTMLResponse, include_in_schema=False)
    @admin_only
    def admin_tokens(request: Request, u):
        show_all = request.query_params.get("all") == "1"
        rows = token_rows(repo.db.connect())
        if not show_all:
            rows = [t for t in rows if t["state"] == "active"]
        return render(request, "admin/tokens.html", {"tokens": rows, "show_all": show_all})

    @app.post("/admin/tokens", response_class=HTMLResponse, include_in_schema=False)
    @admin_only
    def admin_token_create(request: Request, u, csrf: str = Form(""), name: str = Form(""), scopes: str = Form("")):
        check(request, csrf)
        scope_list = [s for s in scopes.replace(",", " ").split() if s]
        try:
            if not personal.NAME_RE.match(name.strip()):
                raise AlloyError("give the token a name: letters, digits, spaces and . _ @ : + - (up to 64)")
            with repo.db.connect() as conn:
                token = auth.create_token(conn, name.strip(), scope_list)
                repo.audit(conn, actor(u), "token.create", name.strip(), {"scopes": scope_list}, client_ip(request))
        except (AlloyError, ValueError) as e:
            return back("/admin/tokens", err=str(e))
        return render(request, "admin/tokens.html", {
            "tokens": [t for t in token_rows(repo.db.connect()) if t["state"] == "active"], "show_all": False,
            "new_token": token, "new_name": name.strip()})

    @app.post("/admin/tokens/{token_id}/revoke", include_in_schema=False)
    @admin_only
    def admin_token_revoke(request: Request, u, token_id: int, csrf: str = Form(""), next: str = Form("")):
        check(request, csrf)
        dest = next if next.startswith("/admin/") else "/admin/tokens"
        with repo.db.connect() as conn:
            t = conn.execute("SELECT name FROM tokens WHERE id=? AND revoked=0", (token_id,)).fetchone()
            if t is None:
                return back(dest, err="no such active token")
            conn.execute("UPDATE tokens SET revoked=1 WHERE id=?", (token_id,))
            repo.audit(conn, actor(u), "token.revoke", t["name"], {"id": token_id}, client_ip(request))
        return back(dest, msg=f"revoked {t['name']}")

    # --- audit log -----------------------------------------------------------------------------
    @app.get("/admin/audit", response_class=HTMLResponse, include_in_schema=False)
    @admin_only
    def admin_audit(request: Request, u, q: str = "", page: int = 1):
        conn = repo.db.connect()
        page_no = max(1, page)
        where, args = "", []
        if q.strip():
            like = "%" + _like(q.strip()) + "%"
            where = " WHERE actor LIKE ? ESCAPE '\\' OR action LIKE ? ESCAPE '\\' OR target LIKE ? ESCAPE '\\'"
            args = [like, like, like]
        rows = [dict(r) for r in conn.execute(
            f"SELECT * FROM audit{where} ORDER BY id DESC LIMIT ? OFFSET ?",
            (*args, AUDIT_PAGE + 1, (page_no - 1) * AUDIT_PAGE))]
        more = len(rows) > AUDIT_PAGE
        return render(request, "admin/audit.html", {"rows": rows[:AUDIT_PAGE], "q": q, "page": page_no, "more": more})

    # --- support messages ----------------------------------------------------------------------
    @app.get("/admin/support", response_class=HTMLResponse, include_in_schema=False)
    @admin_only
    def admin_support(request: Request, u):
        show_all = request.query_params.get("all") == "1"
        where = "" if show_all else " WHERE s.status='open'"
        rows = [dict(r) for r in repo.db.connect().execute(
            f"SELECT s.*, u.username FROM support_messages s LEFT JOIN users u ON u.id=s.user_id{where}"
            " ORDER BY s.id DESC LIMIT 200")]
        return render(request, "admin/support.html", {"rows": rows, "show_all": show_all})

    @app.post("/admin/support/{msg_id}", include_in_schema=False)
    @admin_only
    def admin_support_change(request: Request, u, msg_id: int, csrf: str = Form(""), status: str = Form("closed")):
        check(request, csrf)
        if status not in ("open", "closed"):
            return back("/admin/support", err="status is open or closed")
        with repo.db.connect() as conn:
            n = conn.execute("UPDATE support_messages SET status=? WHERE id=?", (status, msg_id)).rowcount
            if n:
                repo.audit(conn, actor(u), "support." + status, str(msg_id), {}, client_ip(request))
        return back("/admin/support", msg=f"#{msg_id} {status}" if n else "", err="" if n else "no such message")


def _like(s: str) -> str:
    return s.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
