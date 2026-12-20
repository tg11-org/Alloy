"""Web page and JSON API for repository webhooks (the logic is in alloy.server.webhooks).

Repository owners and admins (an organization's owners included) and site admins manage them:

* page   /repos/<name>/webhooks
* API    GET/POST /v1/repositories/<name>/webhooks, PATCH/DELETE .../<id>, POST .../<id>/test,
         GET .../<id>/deliveries, POST .../<id>/deliveries/<delivery>/redeliver
         with a personal token chosen for that repository, or a server token with the admin scope.
"""

from __future__ import annotations

import urllib.parse
from typing import Callable

from fastapi import FastAPI, Form, Header, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from . import personal, webhooks
from .accounts import SESSION_COOKIE, User
from .orgs import repo_role
from .service import AlloyError, Forbidden, NotFound, Repository

MANAGE_ROLES = ("owner", "admin")


def can_manage(conn, user, repo_row) -> bool:
    return repo_role(conn, user, repo_row) in MANAGE_ROLES


def register(app: FastAPI, templates: Jinja2Templates, repo: Repository, viewer: Callable, client_ip: Callable,
             principal: Callable, dispatcher) -> None:
    cfg = repo.cfg

    def repo_row(conn, name: str):
        r = conn.execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
        if r is None:
            raise NotFound(f"no repository {name}")
        return r

    def wake():
        if dispatcher is not None:
            dispatcher.wake()

    # --- page ------------------------------------------------------------------------------------
    def page(request: Request, name: str, extra: dict | None = None, status: int = 200):
        u = viewer(request)
        if u is None:
            return RedirectResponse("/auth/login?" + urllib.parse.urlencode({"next": request.url.path}), status_code=303)
        conn = repo.db.connect()
        r = conn.execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
        if r is None or not can_manage(conn, u, r):
            return templates.TemplateResponse(request, "404.html", {"what": name}, status_code=404)
        hooks = webhooks.list_hooks(conn, r["id"])
        for h in hooks:
            h["deliveries"] = webhooks.deliveries(conn, h["id"], 10)
        ctx = {"r": dict(r), "hooks": hooks, "events": webhooks.EVENTS, "default_events": webhooks.DEFAULT_EVENTS,
               "kinds": webhooks.KINDS, "csrf": personal.csrf_token(request.cookies.get(SESSION_COOKIE)),
               "msg": request.query_params.get("msg", ""), "err": request.query_params.get("err", ""),
               "repo_url": webhooks.repo_url(cfg, r), "enabled": cfg.webhooks.enabled,
               "max_hooks": webhooks.MAX_PER_REPOSITORY, **(extra or {})}
        resp = templates.TemplateResponse(request, "webhooks.html", ctx, status_code=status)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    def back(name: str, msg: str = "", err: str = ""):
        q = {k: v for k, v in (("msg", msg), ("err", err)) if v}
        return RedirectResponse(f"/repos/{urllib.parse.quote(name)}/webhooks" + ("?" + urllib.parse.urlencode(q) if q else ""),
                                status_code=303)

    @app.get("/repos/{name}/webhooks", response_class=HTMLResponse, include_in_schema=False)
    def webhooks_page(request: Request, name: str):
        return page(request, name)

    @app.post("/repos/{name}/webhooks", response_class=HTMLResponse, include_in_schema=False)
    def webhooks_create(request: Request, name: str, csrf: str = Form(""), url: str = Form(""),
                        kind: str = Form(""), events: list[str] = Form([]), packages: str = Form(""),
                        secret: str = Form(""), label: str = Form("")):
        u = viewer(request)
        if u is None:
            return page(request, name)
        form = {"url": url, "kind": kind, "events": events, "packages": packages, "label": label}
        try:
            personal.check_csrf(request.cookies.get(SESSION_COOKIE), csrf)
            with repo.db.connect() as conn:
                r = repo_row(conn, name)
                if not can_manage(conn, u, r):
                    raise NotFound(f"no repository {name}")
                made = webhooks.create(conn, cfg, r, url, events, packages, kind or None,
                                       secret.strip() or None, label, f"user:{u.username}", client_ip(request))
        except AlloyError as e:
            return page(request, name, {"form": form, "form_error": str(e)}, e.status)
        return page(request, name, {"created": made, "msg": "Webhook added. Use Test to send a sample message."})

    @app.post("/repos/{name}/webhooks/{hook_id}", include_in_schema=False)
    def webhooks_change(request: Request, name: str, hook_id: int, csrf: str = Form(""), action: str = Form(""),
                        delivery: int = Form(0), events: list[str] = Form([]), packages: str = Form("")):
        u = viewer(request)
        if u is None:
            return page(request, name)
        who, ip = f"user:{u.username}", client_ip(request)
        try:
            personal.check_csrf(request.cookies.get(SESSION_COOKIE), csrf)
            with repo.db.connect() as conn:
                r = repo_row(conn, name)
                if not can_manage(conn, u, r):
                    raise NotFound(f"no repository {name}")
                if action == "test":
                    webhooks.ping(conn, cfg, r, hook_id, who, ip)
                    msg = "Test message queued; it should arrive in a few seconds."
                elif action in ("enable", "disable"):
                    webhooks.update(conn, r, hook_id, active=action == "enable", actor=who, ip=ip)
                    msg = f"Webhook {action}d."
                elif action == "save":
                    webhooks.update(conn, r, hook_id, events=events, packages=packages, actor=who, ip=ip)
                    msg = "Saved."
                elif action == "delete":
                    webhooks.delete(conn, r, hook_id, who, ip)
                    msg = "Webhook deleted."
                elif action == "redeliver":
                    webhooks.get_hook(conn, r["id"], hook_id)
                    webhooks.redeliver(conn, r, delivery, who, ip)
                    msg = "Delivery queued again."
                else:
                    raise AlloyError("unknown action")
        except AlloyError as e:
            return back(name, err=str(e))
        wake()
        return back(name, msg=msg)

    # --- JSON API --------------------------------------------------------------------------------
    def api_repo(name: str, authorization: str | None):
        p = principal(authorization)
        conn = repo.db.connect()
        r = conn.execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
        if r is None:
            raise NotFound(f"no repository {name}")
        if p.user is None:
            if "admin" not in p.scopes:
                raise Forbidden("managing webhooks needs a personal token of a repository admin, or an admin token")
        else:
            row = conn.execute("SELECT * FROM users WHERE username=? AND disabled=0", (p.user,)).fetchone()
            if row is None or not can_manage(conn, User.from_row(row), r) or not p.may_use_repo(r["id"], "delete"):
                raise Forbidden(f"only owners and admins of {name} manage its webhooks (with a token chosen for it)")
        return p, r

    async def body_of(request: Request) -> dict:
        try:
            b = await request.json()
        except ValueError:
            b = {}
        return b if isinstance(b, dict) else {}

    @app.get("/v1/repositories/{name}/webhooks")
    def api_list(name: str, authorization: str | None = Header(None)):
        _, r = api_repo(name, authorization)
        return {"repository": r["name"], "webhooks": webhooks.list_hooks(repo.db.connect(), r["id"])}

    @app.post("/v1/repositories/{name}/webhooks", status_code=201)
    async def api_create(request: Request, name: str, authorization: str | None = Header(None)):
        p, r = api_repo(name, authorization)
        b = await body_of(request)
        events = b.get("events")
        if events is not None and not isinstance(events, list):
            raise webhooks.WebhookError("events must be a list")
        with repo.db.connect() as conn:
            return webhooks.create(conn, cfg, r, str(b.get("url", "")), events, str(b.get("packages") or ""),
                                   b.get("kind") or None, b.get("secret"), str(b.get("name") or ""),
                                   p.actor, client_ip(request))

    @app.patch("/v1/repositories/{name}/webhooks/{hook_id}")
    async def api_update(request: Request, name: str, hook_id: int, authorization: str | None = Header(None)):
        p, r = api_repo(name, authorization)
        b = await body_of(request)
        with repo.db.connect() as conn:
            webhooks.update(conn, r, hook_id, active=b.get("active") if isinstance(b.get("active"), bool) else None,
                            events=b.get("events") if isinstance(b.get("events"), list) else None,
                            packages=b.get("packages") if isinstance(b.get("packages"), str) else None,
                            actor=p.actor, ip=client_ip(request))
            return next(h for h in webhooks.list_hooks(conn, r["id"]) if h["id"] == hook_id)

    @app.delete("/v1/repositories/{name}/webhooks/{hook_id}")
    def api_delete(request: Request, name: str, hook_id: int, authorization: str | None = Header(None)):
        p, r = api_repo(name, authorization)
        with repo.db.connect() as conn:
            webhooks.delete(conn, r, hook_id, p.actor, client_ip(request))
        return {"deleted": hook_id}

    @app.post("/v1/repositories/{name}/webhooks/{hook_id}/test", status_code=202)
    def api_test(request: Request, name: str, hook_id: int, authorization: str | None = Header(None)):
        p, r = api_repo(name, authorization)
        with repo.db.connect() as conn:
            did = webhooks.ping(conn, cfg, r, hook_id, p.actor, client_ip(request))
        wake()
        return {"delivery": did}

    @app.get("/v1/repositories/{name}/webhooks/{hook_id}/deliveries")
    def api_deliveries(name: str, hook_id: int, limit: int = 20, authorization: str | None = Header(None)):
        _, r = api_repo(name, authorization)
        conn = repo.db.connect()
        webhooks.get_hook(conn, r["id"], hook_id)
        return {"deliveries": webhooks.deliveries(conn, hook_id, max(1, min(limit, 100)))}

    @app.post("/v1/repositories/{name}/webhooks/{hook_id}/deliveries/{delivery_id}/redeliver", status_code=202)
    def api_redeliver(request: Request, name: str, hook_id: int, delivery_id: int,
                      authorization: str | None = Header(None)):
        p, r = api_repo(name, authorization)
        with repo.db.connect() as conn:
            webhooks.get_hook(conn, r["id"], hook_id)
            did = webhooks.redeliver(conn, r, delivery_id, p.actor, client_ip(request))
        wake()
        return {"delivery": did}
