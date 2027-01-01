"""The site's own pages: Install, About, Terms, Privacy, Guidelines, FAQ, Support, Status, Changelog, Third-Party Services."""

from __future__ import annotations

import datetime as dt
import json
import logging
import re
import urllib.parse
from pathlib import Path
from typing import Callable

from fastapi import FastAPI, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import __version__
from .. import metadata as md
from ..config import Config
from .ratelimit import visitor
from .service import DEFAULT_UPSTREAMS, Repository

log = logging.getLogger("alloy")
HERE = Path(__file__).parent

# The policy pages carry this version and date; bump both (and note it in the changelog) when the text changes.
POLICY_VERSION = "1.1"
POLICY_DATE = "2027-01-01"

SUPPORT_CATEGORIES = [
    ("bug", "Something is broken"),
    ("question", "I need help using it"),
    ("feature", "Idea or request"),
    ("account", "Account, sign-in or token problem"),
    ("publishing", "Publishing, a repository or a package"),
    ("security", "Security report"),
    ("takedown", "Copyright or takedown request"),
    ("other", "Something else"),
]
SUPPORT_MAX_CHARS = 5000
SUPPORT_PER_HOUR = 5          # per IP address, honest senders never get near it
_EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$")

PAGES = {  # path -> (template, title)
    "/install": ("install.html", "Install"),
    "/about": ("about.html", "About"),
    "/terms": ("terms.html", "Terms of Service"),
    "/privacy": ("privacy.html", "Privacy Policy"),
    "/guidelines": ("guidelines.html", "Guidelines"),
    "/faq": ("faq.html", "FAQ"),
}


def changelog_markdown() -> str:
    return (HERE / "changelog.md").read_text(encoding="utf-8")


def status_checks(repo: Repository) -> list[dict]:
    """What /status reports: each check has a name, ok (True/False/None for 'not set up'), and a sentence."""
    checks = []
    now = md.utcnow()
    try:
        conn = repo.db.connect()
        conn.execute("SELECT 1").fetchone()
        checks.append({"name": "Web and database", "ok": True,
                       "detail": "Alloy is answering requests and its database is responding."})
    except Exception:  # pragma: no cover - the page itself would usually fail first
        log.exception("status: database check failed")
        return [{"name": "Web and database", "ok": False, "detail": "The database did not answer."}]

    root = repo.current_root(conn)
    if root is None:
        checks.append({"name": "Signing root", "ok": None, "detail": "No root metadata has been imported yet."})
    else:
        expires = md.parse_iso(root["signed"]["expires"])
        left = expires - now
        ok = left > dt.timedelta(days=14)
        if left.total_seconds() <= 0:
            detail = f"Root v{root['signed']['version']} expired on {expires:%Y-%m-%d}; clients refuse updates until it is renewed."
        else:
            detail = f"Root v{root['signed']['version']} is valid until {expires:%Y-%m-%d} ({left.days} days)."
        checks.append({"name": "Signing root", "ok": ok, "detail": detail})

    row = conn.execute("SELECT body FROM metadata WHERE kind='timestamp' ORDER BY version DESC LIMIT 1").fetchone()
    if row is None:
        checks.append({"name": "Signed timestamp", "ok": None, "detail": "Nothing has been published and signed yet."})
    else:
        ts = json.loads(row["body"])["signed"]
        expires = md.parse_iso(ts["expires"])
        if expires > now:
            checks.append({"name": "Signed timestamp", "ok": True,
                           "detail": f"Fresh: v{ts['version']}, valid until {expires:%Y-%m-%d %H:%M} UTC. Clients can update."})
        else:
            checks.append({"name": "Signed timestamp", "ok": False,
                           "detail": f"Stale since {expires:%Y-%m-%d %H:%M} UTC: clients will refuse updates until it is re-signed."})

    counts = {(r["format"], r["type"]): r["n"] for r in conn.execute(
        "SELECT format, type, count(*) n FROM repositories GROUP BY format, type")}
    if counts:
        parts = [f"{n} {fmt} {typ}" for (fmt, typ), n in sorted(counts.items())]
        checks.append({"name": "Repositories", "ok": True, "detail": "Serving " + ", ".join(parts) + "."})
    return checks


def register(app: FastAPI, templates: Jinja2Templates, repo: Repository, cfg: Config,
             viewer: Callable[[Request], object], client_ip: Callable[[Request], str | None]) -> None:
    env = templates.env
    env.globals.update(operator=cfg.operator, support_email=cfg.support_email,
                       security_email=cfg.security_email, source_url=cfg.source_url, docs_url=cfg.docs_url,
                       policy_version=POLICY_VERSION, policy_date=POLICY_DATE)

    def root_v1_fingerprint() -> str | None:
        body = repo.meta_version("root", 1)
        return md.root_fingerprint(json.loads(body)) if body else None

    def proxy_upstreams() -> list[dict]:
        out = []
        for r in repo.db.connect().execute(
                "SELECT name, format, config FROM repositories WHERE type='proxy' AND visibility='public' ORDER BY format, name"):
            if r["format"] == "iso":
                from .iso import upstream_hosts

                hosts = ", ".join(upstream_hosts(json.loads(r["config"] or "{}")))
                out.append({"name": r["name"], "format": "iso", "upstream": hosts, "host": hosts})
                continue
            up = json.loads(r["config"] or "{}").get("upstream") or DEFAULT_UPSTREAMS.get(r["format"], "")
            out.append({"name": r["name"], "format": r["format"], "upstream": up,
                        "host": urllib.parse.urlsplit(up).hostname or up})
        return out

    def make_page(template: str, title: str):
        def page(request: Request):
            ctx = {"title": title, "root_fingerprint": None, "upstreams": []}
            if template in ("faq.html", "install.html"):
                ctx["root_fingerprint"] = root_v1_fingerprint()
                ctx["cfg"] = cfg
            return templates.TemplateResponse(request, "site/" + template, ctx)
        return page

    for path, (template, title) in PAGES.items():
        app.add_api_route(path, make_page(template, title), methods=["GET"], response_class=HTMLResponse,
                          include_in_schema=False)

    @app.get("/third-party-services", response_class=HTMLResponse, include_in_schema=False)
    def third_party(request: Request):
        return templates.TemplateResponse(request, "site/third_party.html",
                                          {"title": "Third-Party Services", "upstreams": proxy_upstreams()})

    @app.get("/changelog", response_class=HTMLResponse, include_in_schema=False)
    def changelog(request: Request):
        return templates.TemplateResponse(request, "site/changelog.html",
                                          {"title": "Changelog", "changelog": changelog_markdown()})

    @app.get("/status", response_class=HTMLResponse, include_in_schema=False)
    def status(request: Request):
        checks = status_checks(repo)
        if any(c["ok"] is False for c in checks):
            overall = "Degraded"
        else:
            overall = "OK"
        return templates.TemplateResponse(request, "site/status.html", {
            "title": "Status", "checks": checks, "overall": overall,
            "checked": md.utcnow().strftime("%Y-%m-%d %H:%M UTC")})

    def support_page(request: Request, status_code: int = 200, **extra):
        from_page = extra.pop("from_page", None) or request.query_params.get("from_page") or request.headers.get("referer") or ""
        u = viewer(request)
        ctx = {"title": "Contact support", "categories": SUPPORT_CATEGORIES, "max_chars": SUPPORT_MAX_CHARS,
               "from_page": _clean_from_page(from_page, cfg), "email": getattr(u, "email", "") or "",
               "category": request.query_params.get("category", "bug"), "message": "", "sent": False, "error": None}
        ctx.update(extra)
        return templates.TemplateResponse(request, "site/support.html", ctx, status_code=status_code)

    @app.get("/support", response_class=HTMLResponse, include_in_schema=False)
    def support(request: Request):
        if request.query_params.get("sent"):
            return support_page(request, sent=True)
        return support_page(request)

    @app.post("/support", response_class=HTMLResponse, include_in_schema=False)
    def support_send(request: Request, category: str = Form("other"), email: str = Form(""), message: str = Form(""),
                     from_page: str = Form(""), website: str = Form(""), company: str = Form("")):
        email, message = email.strip(), message.strip()
        keep = {"email": email, "message": message, "category": category, "from_page": from_page}
        origin = request.headers.get("origin")
        if origin and origin != "null" and _origin(origin) != _origin(cfg.public_url) and \
                _origin(origin) != _origin(str(request.base_url)):
            return support_page(request, 403, error="This form only accepts messages sent from this site.", **keep)
        if website or company:  # honeypot fields people never see: look like success, store nothing
            log.info("support: dropped a message that filled the hidden fields")
            return RedirectResponse("/support?sent=1", status_code=303)
        if category not in dict(SUPPORT_CATEGORIES):
            category = "other"
            keep["category"] = category
        if not _EMAIL.match(email):
            return support_page(request, 400, error="Please give an email address we can reply to.", **keep)
        if not message:
            return support_page(request, 400, error="Please say what happened.", **keep)
        if len(message) > SUPPORT_MAX_CHARS:
            return support_page(request, 400, error=f"Please keep it under {SUPPORT_MAX_CHARS} characters.", **keep)
        ip = client_ip(request)
        conn = repo.db.connect()
        since = md.iso(md.utcnow() - dt.timedelta(hours=1))
        recent = sum(visitor(x["ip"]) == visitor(ip) for x in
                     conn.execute("SELECT ip FROM support_messages WHERE created >= ?", (since,)))
        if recent >= SUPPORT_PER_HOUR:
            return support_page(request, 429, error=f"Too many messages from here in the last hour. "
                                                    f"Please email {cfg.support_email} instead.", **keep)
        u = viewer(request)
        with conn:
            conn.execute(
                "INSERT INTO support_messages (created, category, email, message, from_page, user_id, ip, user_agent, alloy_version)"
                " VALUES (?,?,?,?,?,?,?,?,?)",
                (md.iso(md.utcnow()), category, email[:320], message, _clean_from_page(from_page, cfg),
                 getattr(u, "id", None), ip, (request.headers.get("user-agent") or "")[:300], __version__))
        log.info("support: new %s message from %s", category, email)
        return RedirectResponse("/support?sent=1", status_code=303)


def _origin(url: str) -> str:
    p = urllib.parse.urlsplit(url)
    return f"{p.scheme}://{p.netloc}".lower()


def _clean_from_page(page: str, cfg: Config) -> str:
    """Only remember pages on this site, as a path (no query strings that might hold anything private)."""
    if not page:
        return ""
    p = urllib.parse.urlsplit(page)
    if p.netloc and _origin(page) != _origin(cfg.public_url):
        return ""
    path = p.path or "/"
    return path[:300] if path.startswith("/") and path != "/support" else ""
