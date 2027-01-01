"""Webhooks: tell another service when something is published, like GitHub's repository webhooks.

A webhook belongs to one repository. It fires on the events it subscribes to (publish, promote, delete,
yank), optionally only for packages matching a glob, and posts to a URL in one of three shapes:

* ``discord``  a Discord channel webhook (https://discord.com/api/webhooks/...): a message with an embed
* ``slack``    a Slack incoming webhook, or anything that takes Slack's ``{"text": ...}`` (Mattermost, ...)
* ``json``     Alloy's own JSON body for your own code, signed like GitHub's: the header
               ``X-Alloy-Signature-256: sha256=<HMAC-SHA256 of the body with the webhook's secret>``

The kind is picked from the URL when not given.

Delivery uses an outbox: the event is written to ``webhook_deliveries`` in the same transaction as the
publish, so a publish that rolls back sends nothing and a restart loses nothing. A background thread in
the server (:class:`Dispatcher`) posts due deliveries and retries failures with backoff. Publishes of the
same version that arrive within ``coalesce_seconds`` (a wheel and its sdist, one .deb per architecture)
are merged into one message.

Targets on private, loopback or link-local addresses are refused unless ``[webhooks] allow_private``
is set, so a repository admin cannot make the server call its own internal services.
"""

from __future__ import annotations

import datetime as dt
import fnmatch
import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
import socket
import threading
import urllib.parse

from .. import __version__
from .. import metadata as md
from .netguard import AllowList, guard_sync_client, is_internal
from .service import AlloyError, Conflict, NotFound

log = logging.getLogger("alloy.webhooks")

EVENTS = ("publish", "promote", "delete", "yank")
DEFAULT_EVENTS = ("publish", "promote")
KINDS = ("discord", "slack", "json")
MAX_PER_REPOSITORY = 20
PACKAGES_RE = re.compile(r"^[a-z0-9.*?_+@/\-\[\]]{0,100}$")
# Seconds to wait before attempt 2, 3, ...; after the last one the delivery is marked failed.
BACKOFF = (30, 120, 600, 3600, 6 * 3600)
KEEP_DAYS = 30            # delivered or failed rows older than this are dropped
TIMEOUT = 10
COLORS = {"publish": 0x00ABAD, "promote": 0x007F82, "delete": 0xD9534F, "yank": 0xE0A030, "ping": 0xB4BCC8}
VERBS = {"publish": "published", "promote": "promoted", "delete": "removed", "yank": "yanked"}


class WebhookError(AlloyError):
    status = 400


# --- targets ---------------------------------------------------------------------------------------
def guess_kind(url: str) -> str:
    u = urllib.parse.urlsplit(url)
    host = (u.hostname or "").lower()
    if host in ("discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com") \
            and u.path.startswith("/api/webhooks/"):
        return "discord"
    if host == "hooks.slack.com":
        return "slack"
    return "json"


def check_url(url: str, allow_private: bool = False, resolve: bool = True) -> str:
    """Raise WebhookError unless `url` is an http(s) URL we may post to. Returns it stripped."""
    url = (url or "").strip()
    if len(url) > 2000:
        raise WebhookError("URL is too long")
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("https", "http") or not u.hostname:
        raise WebhookError("the URL must start with https://")
    if u.scheme == "http" and not allow_private:
        raise WebhookError("use an https:// URL")
    if u.username or u.password:
        raise WebhookError("put credentials in the secret, not the URL")
    if allow_private:
        return url
    host = u.hostname
    try:
        addrs = [ipaddress.ip_address(host)]
    except ValueError:
        if host.lower() in ("localhost",) or host.lower().endswith((".localhost", ".local", ".internal")):
            raise WebhookError(f"{host} is not a public address") from None
        if not resolve:
            return url
        try:
            infos = socket.getaddrinfo(host, u.port or (443 if u.scheme == "https" else 80), type=socket.SOCK_STREAM)
        except OSError:
            raise WebhookError(f"cannot resolve {host}") from None
        addrs = [ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos]
    for a in addrs:
        if is_internal(a):
            raise WebhookError(f"{host} points at a private or local address ({a}); webhooks only go to public hosts")
    return url


def mask_url(url: str) -> str:
    """For lists: Discord and Slack URLs carry their secret in the path, so hide long segments."""
    u = urllib.parse.urlsplit(url)
    parts = [p if len(p) < 20 else f"{p[:4]}…{p[-4:]}" for p in u.path.split("/")]
    return urllib.parse.urlunsplit((u.scheme, u.netloc, "/".join(parts), "…" if u.query else "", ""))


# --- managing --------------------------------------------------------------------------------------
def _clean_events(events) -> list[str]:
    out = sorted({e.strip() for e in (events or []) if e and e.strip()})
    if not out:
        raise WebhookError("pick at least one event")
    bad = [e for e in out if e not in EVENTS]
    if bad:
        raise WebhookError(f"unknown event {bad[0]!r}; use {', '.join(EVENTS)}")
    return out


def _clean_packages(packages: str | None) -> str:
    p = (packages or "").strip()
    if p == "*":
        p = ""
    if not PACKAGES_RE.match(p):
        raise WebhookError("package filter: a glob such as misery-* (lower case), or empty for every package")
    return p


def _row(r) -> dict:
    d = dict(r)
    d["events"] = json.loads(d["events"])
    d["url_masked"] = mask_url(d["url"])
    d["has_secret"] = bool(d.pop("secret", ""))
    return d


def list_hooks(conn, repository_id: int, with_url: bool = False) -> list[dict]:
    out = []
    for r in conn.execute("SELECT * FROM webhooks WHERE repository_id=? ORDER BY id", (repository_id,)):
        d = _row(r)
        if not with_url:
            d.pop("url")
        out.append(d)
    return out


def get_hook(conn, repository_id: int, hook_id: int):
    r = conn.execute("SELECT * FROM webhooks WHERE id=? AND repository_id=?", (hook_id, repository_id)).fetchone()
    if r is None:
        raise NotFound(f"no webhook {hook_id} in this repository")
    return r


def _audit(conn, actor: str, action: str, target: str, detail: dict, ip: str | None) -> None:
    conn.execute("INSERT INTO audit (ts, actor, action, target, detail, ip) VALUES (?,?,?,?,?,?)",
                 (md.iso(md.utcnow()), actor, action, target, json.dumps(detail, sort_keys=True), ip))


def create(conn, cfg, repo_row, url: str, events=None, packages: str = "", kind: str | None = None,
           secret: str | None = None, name: str = "", actor: str = "cli", ip: str | None = None) -> dict:
    """Add a webhook. For kind json with no secret given, one is generated; it is returned here, once."""
    url = check_url(url, cfg.webhooks.allow_private)
    kind = (kind or "").strip() or guess_kind(url)
    if kind not in KINDS:
        raise WebhookError(f"unknown kind {kind!r}; use {', '.join(KINDS)}")
    events = _clean_events(DEFAULT_EVENTS if events is None else events)
    packages = _clean_packages(packages)
    name = (name or "").strip()[:64]
    if conn.execute("SELECT count(*) FROM webhooks WHERE repository_id=?", (repo_row["id"],)).fetchone()[0] \
            >= MAX_PER_REPOSITORY:
        raise Conflict(f"a repository can have at most {MAX_PER_REPOSITORY} webhooks")
    if conn.execute("SELECT 1 FROM webhooks WHERE repository_id=? AND url=?", (repo_row["id"], url)).fetchone():
        raise Conflict("this repository already has a webhook for that URL")
    if secret is None and kind == "json":
        secret = secrets.token_urlsafe(32)
    secret = (secret or "").strip()
    if len(secret) > 256:
        raise WebhookError("secret is too long")
    hid = conn.execute(
        "INSERT INTO webhooks (repository_id, name, url, kind, secret, events, packages, active, created, created_by)"
        " VALUES (?,?,?,?,?,?,?,1,?,?)",
        (repo_row["id"], name, url, kind, secret, json.dumps(events), packages, md.iso(md.utcnow()), actor)).lastrowid
    _audit(conn, actor, "webhook.create", repo_row["name"],
           {"id": hid, "kind": kind, "events": events, "packages": packages, "url": mask_url(url)}, ip)
    return {"id": hid, "kind": kind, "events": events, "packages": packages, "secret": secret or None,
            "url_masked": mask_url(url)}


def update(conn, repo_row, hook_id: int, *, active: bool | None = None, events=None, packages: str | None = None,
           actor: str = "cli", ip: str | None = None) -> None:
    get_hook(conn, repo_row["id"], hook_id)
    detail: dict = {"id": hook_id}
    if active is not None:
        conn.execute("UPDATE webhooks SET active=?, failures=CASE WHEN ? THEN 0 ELSE failures END,"
                     " disabled_reason=CASE WHEN ? THEN NULL ELSE disabled_reason END WHERE id=?",
                     (int(active), int(active), int(active), hook_id))
        detail["active"] = active
    if events is not None:
        ev = _clean_events(events)
        conn.execute("UPDATE webhooks SET events=? WHERE id=?", (json.dumps(ev), hook_id))
        detail["events"] = ev
    if packages is not None:
        p = _clean_packages(packages)
        conn.execute("UPDATE webhooks SET packages=? WHERE id=?", (p, hook_id))
        detail["packages"] = p
    _audit(conn, actor, "webhook.update", repo_row["name"], detail, ip)


def delete(conn, repo_row, hook_id: int, actor: str = "cli", ip: str | None = None) -> None:
    h = get_hook(conn, repo_row["id"], hook_id)
    conn.execute("DELETE FROM webhooks WHERE id=?", (hook_id,))
    _audit(conn, actor, "webhook.delete", repo_row["name"], {"id": hook_id, "url": mask_url(h["url"])}, ip)


def deliveries(conn, hook_id: int, limit: int = 20) -> list[dict]:
    out = []
    for r in conn.execute("SELECT id, event, status, attempts, next_attempt, created, delivered, response_status,"
                          " error, payload FROM webhook_deliveries WHERE webhook_id=? ORDER BY id DESC LIMIT ?",
                          (hook_id, limit)):
        d = dict(r)
        p = json.loads(d.pop("payload"))
        d["summary"] = summary(p)
        out.append(d)
    return out


def redeliver(conn, repo_row, delivery_id: int, actor: str = "cli", ip: str | None = None) -> int:
    r = conn.execute("SELECT d.* FROM webhook_deliveries d JOIN webhooks w ON w.id=d.webhook_id"
                     " WHERE d.id=? AND w.repository_id=?", (delivery_id, repo_row["id"])).fetchone()
    if r is None:
        raise NotFound(f"no delivery {delivery_id} in this repository")
    now = md.iso(md.utcnow())
    new = conn.execute("INSERT INTO webhook_deliveries (webhook_id, event, coalesce_key, payload, status, attempts,"
                       " next_attempt, created) VALUES (?,?,NULL,?,'pending',0,?,?)",
                       (r["webhook_id"], r["event"], r["payload"], now, now)).lastrowid
    _audit(conn, actor, "webhook.redeliver", repo_row["name"], {"delivery": delivery_id, "new": new}, ip)
    return new


# --- events ----------------------------------------------------------------------------------------
def actor_label(actor: str) -> str:
    """'user:gage/token:build' -> 'gage (token build)'; 'token:ci' -> 'token ci'."""
    if actor.startswith("user:"):
        user, _, tok = actor[5:].partition("/token:")
        return f"{user} (token {tok})" if tok else user
    if actor.startswith("token:"):
        return "token " + actor[6:]
    return actor


def repo_url(cfg, repo_row) -> str:
    fmt = repo_row["format"]
    name = urllib.parse.quote(repo_row["name"])
    if fmt in ("apt", "pypi", "npm", "hf", "snap", "github", "cargo", "nuget", "docker", "go", "maven", "conda", "iso"):
        return f"{cfg.public_url}/{fmt}/{name}/"
    return f"{cfg.public_url}/browse/{name}/"


def package_url(cfg, repo_row, package: str, version: str | None) -> str:
    if repo_row["format"] == "raw":
        u = f"{cfg.public_url}/packages/{urllib.parse.quote(package)}"
        return u + (f"/{urllib.parse.quote(version)}" if version else "")
    return repo_url(cfg, repo_row)


def summary(p: dict) -> str:
    ev = p.get("event")
    pkg = p.get("package") or {}
    ref = f"{pkg.get('name', '')} {pkg.get('version') or ''}".strip()
    if ev == "ping":
        return "test message"
    if ev == "promote":
        return f"{ref} → {p.get('channel')}"
    return f"{ref} {VERBS.get(ev, ev)}"


def _matches(hook, package: str) -> bool:
    pat = hook["packages"] or ""
    return not pat or fnmatch.fnmatchcase(package, pat)


def emit(conn, cfg, repo_row, event: str, package: str, version: str | None, actor: str, **extra) -> int:
    """Queue `event` for every active webhook of this repository that wants it. Call inside the
    transaction that made the change. Returns how many deliveries were queued or merged."""
    hooks = [h for h in conn.execute("SELECT * FROM webhooks WHERE repository_id=? AND active=1", (repo_row["id"],))
             if event in json.loads(h["events"]) and _matches(h, package)]
    if not hooks:
        return 0
    now = md.utcnow()
    payload = {
        "event": event,
        "timestamp": md.iso(now),
        "repository": {"name": repo_row["name"], "type": repo_row["type"], "format": repo_row["format"],
                       "visibility": repo_row["visibility"] or "public", "url": repo_url(cfg, repo_row)},
        "package": {"name": package, "version": version, "url": package_url(cfg, repo_row, package, version)},
        "actor": actor,
        "alloy": {"url": cfg.public_url, "version": __version__},
    }
    payload.update({k: v for k, v in extra.items() if v is not None})
    key = f"{event}:{package}@{version}" if event == "publish" else None
    delay = cfg.webhooks.coalesce_seconds if key else 0
    due = md.iso(now + dt.timedelta(seconds=delay))
    n = 0
    for h in hooks:
        if key:
            prev = conn.execute("SELECT id, payload FROM webhook_deliveries WHERE webhook_id=? AND coalesce_key=?"
                                " AND status='pending' AND attempts=0", (h["id"], key)).fetchone()
            if prev is not None:
                conn.execute("UPDATE webhook_deliveries SET payload=? WHERE id=?",
                             (json.dumps(_merge(json.loads(prev["payload"]), payload)), prev["id"]))
                n += 1
                continue
        conn.execute("INSERT INTO webhook_deliveries (webhook_id, event, coalesce_key, payload, status, attempts,"
                     " next_attempt, created) VALUES (?,?,?,?,'pending',0,?,?)",
                     (h["id"], event, key, json.dumps(payload), due, md.iso(now)))
        n += 1
    return n


def _merge(old: dict, new: dict) -> dict:
    out = dict(old)
    for k in ("files", "architectures", "tags"):
        if k in new:
            seen = list(out.get(k) or [])
            for item in new[k]:
                if item not in seen:
                    seen.append(item)
            out[k] = seen
    for k, v in new.items():
        out.setdefault(k, v)
    return out


def ping(conn, cfg, repo_row, hook_id: int, actor: str = "cli", ip: str | None = None) -> int:
    h = get_hook(conn, repo_row["id"], hook_id)
    now = md.iso(md.utcnow())
    payload = {"event": "ping", "timestamp": now,
               "repository": {"name": repo_row["name"], "type": repo_row["type"], "format": repo_row["format"],
                              "visibility": repo_row["visibility"] or "public", "url": repo_url(cfg, repo_row)},
               "actor": actor, "hook": {"id": h["id"], "events": json.loads(h["events"]), "packages": h["packages"]},
               "alloy": {"url": cfg.public_url, "version": __version__}}
    did = conn.execute("INSERT INTO webhook_deliveries (webhook_id, event, coalesce_key, payload, status, attempts,"
                       " next_attempt, created) VALUES (?,'ping',NULL,?,'pending',0,?,?)",
                       (h["id"], json.dumps(payload), now, now)).lastrowid
    _audit(conn, actor, "webhook.ping", repo_row["name"], {"id": hook_id}, ip)
    return did


# --- rendering -------------------------------------------------------------------------------------
def _size(n) -> str:
    n = float(n or 0)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return ""


def _cut(s: str, n: int) -> str:
    s = str(s)
    return s if len(s) <= n else s[: n - 1] + "…"


def title(p: dict) -> str:
    ev = p["event"]
    if ev == "ping":
        return f"Webhook test from {p['repository']['name']}"
    pkg = p["package"]
    ref = f"{pkg['name']} {pkg['version']}" if pkg.get("version") else pkg["name"]
    if ev == "promote":
        where = p.get("channel") or p.get("tag") or p.get("dist")
        return f"{ref} → {where}"
    return f"{ref} {VERBS.get(ev, ev)}"


def _lines(p: dict) -> list[tuple[str, str]]:
    """(label, value) pairs shown under the title, shared by the Discord and Slack renderings."""
    r = p["repository"]
    out = [("Repository", f"{r['name']} ({r['type']} {r['format']})")]
    if p.get("actor"):
        out.append(("By", actor_label(p["actor"])))
    if p.get("previous"):
        out.append(("Previously", str(p["previous"])))
    if p.get("dist"):
        out.append(("Distribution", str(p["dist"]) + (f" → {p['to']}" if p.get("to") else "")))
    if p.get("architectures"):
        out.append(("Architectures", ", ".join(p["architectures"])))
    if p.get("tags"):
        out.append(("Tags", ", ".join(p["tags"])))
    if p.get("channel") and p["event"] != "promote":
        out.append(("Channel", str(p["channel"])))
    if p.get("reason"):
        out.append(("Reason", _cut(p["reason"], 300)))
    files = p.get("files") or []
    if files:
        shown = [f"{f['name']} ({_size(f.get('size'))})" for f in files[:10]]
        if len(files) > 10:
            shown.append(f"… and {len(files) - 10} more")
        out.append(("Files", "\n".join(shown)))
    if p["event"] == "ping":
        h = p.get("hook") or {}
        out.append(("Events", ", ".join(h.get("events") or [])))
        out.append(("Packages", h.get("packages") or "all"))
    return out


def render(kind: str, p: dict, site_name: str = "Alloy", avatar_url: str = "") -> dict:
    url = (p.get("package") or {}).get("url") or p["repository"]["url"]
    if kind == "discord":
        embed = {
            "title": _cut(title(p), 256),
            "url": url,
            "color": COLORS.get(p["event"], COLORS["ping"]),
            "fields": [{"name": k, "value": _cut(v, 1024) or "-", "inline": k not in ("Files", "Reason")}
                       for k, v in _lines(p)][:25],
            "footer": {"text": _cut(f"{site_name} · {urllib.parse.urlsplit(p['alloy']['url']).netloc}", 2048)},
            "timestamp": p["timestamp"],
        }
        if p.get("changelog"):
            embed["description"] = _cut(p["changelog"], 1500)
        body = {"username": _cut(site_name, 80), "embeds": [embed],
                "allowed_mentions": {"parse": []}}   # a package name like @everyone must not ping anyone
        if avatar_url:
            body["avatar_url"] = avatar_url
        return body
    if kind == "slack":
        def esc(s: str) -> str:
            return str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        text = f"*<{url}|{esc(title(p))}>*\n" + "\n".join(
            f"*{k}:* {esc(v)}" if "\n" not in v else f"*{k}:*\n{esc(v)}" for k, v in _lines(p))
        return {"text": text}
    return p


def sign(secret: str, body: bytes) -> str:
    return "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()


# --- delivery --------------------------------------------------------------------------------------
class Dispatcher:
    """Posts due deliveries. `run_once` does one pass (tests call it directly); `start` runs passes in a
    daemon thread, woken by `wake()` and otherwise every few seconds."""

    def __init__(self, repo, transport=None, interval: float = 5.0):
        self.repo = repo
        self.cfg = repo.cfg
        self.transport = transport
        self.interval = interval
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._client = None
        self._last_prune = 0.0

    def client(self):
        if self._client is None:
            import httpx

            self._client = httpx.Client(transport=self.transport, timeout=TIMEOUT, follow_redirects=False,
                                        headers={"User-Agent": f"Alloy-Webhook/{__version__}"})
            if self.transport is None and not self.cfg.webhooks.allow_private:
                # check_url() looks a name up before the request; this checks the address that is connected to
                guard_sync_client(self._client, AllowList())
        return self._client

    def wake(self) -> None:
        self._wake.set()

    def start(self) -> None:
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._loop, name="alloy-webhooks", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(timeout=TIMEOUT + 5)
            self._thread = None
        if self._client is not None:
            self._client.close()
            self._client = None

    def _loop(self) -> None:
        while not self._stop.is_set():
            woke = self._wake.wait(self.interval)
            self._wake.clear()
            if self._stop.is_set():
                break
            if woke:
                self._stop.wait(0.3)   # let the transaction that queued it commit
            try:
                while self.run_once() and not self._stop.is_set():
                    pass
            except Exception:  # keep the thread alive; the next pass retries
                log.exception("webhook pass failed")

    def run_once(self, now: dt.datetime | None = None, limit: int = 20) -> int:
        """Deliver up to `limit` due deliveries. Returns how many were attempted."""
        now = now or md.utcnow()
        conn = self.repo.db.connect()
        self._prune(conn, now)
        rows = conn.execute(
            "SELECT d.*, w.url, w.kind, w.secret, w.active FROM webhook_deliveries d JOIN webhooks w ON w.id=d.webhook_id"
            " WHERE d.status='pending' AND d.next_attempt<=? ORDER BY d.next_attempt, d.id LIMIT ?",
            (md.iso(now), limit)).fetchall()
        done = 0
        for d in rows:
            lease = md.iso(now + dt.timedelta(seconds=TIMEOUT * 6))
            with conn:  # claim it, so a second server process does not send it too
                if conn.execute("UPDATE webhook_deliveries SET next_attempt=? WHERE id=? AND status='pending'"
                                " AND next_attempt=?", (lease, d["id"], d["next_attempt"])).rowcount != 1:
                    continue
            if not d["active"] and d["event"] != "ping":
                with conn:
                    conn.execute("UPDATE webhook_deliveries SET status='failed', error=? WHERE id=?",
                                 ("webhook is disabled", d["id"]))
                continue
            self._deliver(conn, d, now)
            done += 1
        return done

    def _deliver(self, conn, d, now: dt.datetime) -> None:
        p = json.loads(d["payload"])
        p["delivery"] = d["id"]
        body = json.dumps(render(d["kind"], p, self.cfg.site_name, self.cfg.webhooks.avatar_url)).encode()
        headers = {"Content-Type": "application/json", "X-Alloy-Event": d["event"], "X-Alloy-Delivery": str(d["id"])}
        if d["secret"]:
            headers["X-Alloy-Signature-256"] = sign(d["secret"], body)
        status, error, retry_after = None, None, None
        try:
            check_url(d["url"], self.cfg.webhooks.allow_private)   # DNS can change after the hook was made
            resp = self.client().post(d["url"], content=body, headers=headers)
            status = resp.status_code
            if status == 429:
                try:
                    retry_after = float(resp.headers.get("Retry-After") or resp.json().get("retry_after") or 0)
                except (ValueError, AttributeError):
                    retry_after = None
            if status >= 300:
                error = _cut(resp.text.strip() or resp.reason_phrase, 500)
        except WebhookError as e:
            error = str(e)
            status = 0
        except Exception as e:  # httpx.HTTPError and friends: retry later
            error = _cut(f"{type(e).__name__}: {e}", 500)
        attempts = d["attempts"] + 1
        ts = md.iso(now)
        with conn:
            if status is not None and 200 <= status < 300:
                conn.execute("UPDATE webhook_deliveries SET status='delivered', attempts=?, delivered=?,"
                             " response_status=?, error=NULL WHERE id=?", (attempts, ts, status, d["id"]))
                conn.execute("UPDATE webhooks SET last_delivery=?, last_status=?, failures=0 WHERE id=?",
                             (ts, status, d["webhook_id"]))
                return
            permanent = status == 0 or (status is not None and 400 <= status < 500 and status not in (408, 429))
            if permanent or attempts > len(BACKOFF):
                conn.execute("UPDATE webhook_deliveries SET status='failed', attempts=?, response_status=?, error=?"
                             " WHERE id=?", (attempts, status, error, d["id"]))
            else:
                wait = BACKOFF[attempts - 1]
                if retry_after:
                    wait = min(max(retry_after, 1), 3600)
                    attempts -= 1   # being told to slow down is not a failed attempt
                conn.execute("UPDATE webhook_deliveries SET attempts=?, next_attempt=?, response_status=?, error=?"
                             " WHERE id=?", (attempts, md.iso(now + dt.timedelta(seconds=wait)), status, error, d["id"]))
            conn.execute("UPDATE webhooks SET last_delivery=?, last_status=?, failures=failures+1 WHERE id=?",
                         (ts, status, d["webhook_id"]))
            if status in (404, 410) and d["kind"] in ("discord", "slack"):
                # The channel's webhook was deleted on their side; stop trying until someone re-enables it.
                conn.execute("UPDATE webhooks SET active=0, disabled_reason=? WHERE id=?",
                             (f"the URL answered {status}: the webhook was probably deleted there", d["webhook_id"]))
        log.info("webhook %s delivery %s: %s %s", d["webhook_id"], d["id"], status, error or "")

    def _prune(self, conn, now: dt.datetime) -> None:
        t = now.timestamp()
        if t - self._last_prune < 3600:
            return
        self._last_prune = t
        with conn:
            conn.execute("DELETE FROM webhook_deliveries WHERE status!='pending' AND created<?",
                         (md.iso(now - dt.timedelta(days=KEEP_DAYS)),))
