"""The /stats page: storage, downloads, cache use and the latest publishes, over the repositories the viewer may read.
Site admins also get the server's own figures: disk, cache limits, memory and the last errors.

The sizes need a pass over whole tables, so they are worked out at most once a minute, for all viewers together. What a
viewer may see is decided on every request, after that.
"""

from __future__ import annotations

import datetime as dt
import math
import os
import shutil
import threading
import time
from pathlib import Path
from typing import Callable

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from .. import metadata as md
from .accounts import readable_repo_ids
from .traffic import COUNTS, SERVER, Traffic

RANGES = (7, 30, 90)
SNAPSHOT_SECONDS = 60
FLUSH_AT_MOST_EVERY = 5   # seconds; so that reloading the page shows new downloads without a write each time
PUBLISHES = 12
ERRORS = 15
LOW_DISK = 0.10           # less than this part of the disk free gets a warning

# One row per stored file of the hosted formats: (repository_id, sha256, size).
HOSTED_FILES = """
  SELECT p.repository_id, a.sha256, a.size FROM assets a JOIN versions v ON v.id=a.version_id
    JOIN packages p ON p.id=v.package_id
  UNION SELECT repository_id, sha256, size FROM apt_packages
  UNION SELECT repository_id, sha256, size FROM pypi_files
  UNION SELECT repository_id, sha256, size FROM npm_versions
  UNION SELECT repository_id, sha256, size FROM cargo_versions
  UNION SELECT repository_id, sha256, size FROM nuget_versions
  UNION SELECT repository_id, sha256, size FROM docker_blobs
"""

# The newest publishes per format: repository id, name, version, when, link. {ids} is the repositories to look in.
PUBLISHED = (
    "SELECT p.repository_id rid, p.name, v.version, v.created at FROM versions v JOIN packages p ON p.id=v.package_id"
    " WHERE p.repository_id IN ({ids}) ORDER BY v.id DESC LIMIT ?",
    "SELECT repository_id rid, package name, version || ' (' || dist || ', ' || architecture || ')' version, uploaded at"
    " FROM apt_packages WHERE repository_id IN ({ids}) ORDER BY id DESC LIMIT ?",
    "SELECT repository_id rid, name, version, uploaded at FROM pypi_files WHERE repository_id IN ({ids})"
    " ORDER BY id DESC LIMIT ?",
    "SELECT repository_id rid, package name, version, published at FROM npm_versions WHERE repository_id IN ({ids})"
    " ORDER BY id DESC LIMIT ?",
    "SELECT repository_id rid, name, version, published at FROM cargo_versions WHERE repository_id IN ({ids})"
    " ORDER BY id DESC LIMIT ?",
    "SELECT repository_id rid, name, version, published at FROM nuget_versions WHERE repository_id IN ({ids})"
    " ORDER BY id DESC LIMIT ?",
    "SELECT repository_id rid, image name, tag version, updated at FROM docker_tags WHERE repository_id IN ({ids})"
    " ORDER BY updated DESC LIMIT ?",
)


def nice_max(n: float) -> int:
    """The top of an axis with four equal steps: 1, 2, 2.5 or 5 times a power of ten per step."""
    step = max(1.0, n / 4)
    power = 10 ** math.floor(math.log10(step))
    return int(4 * next(m * power for m in (1, 2, 2.5, 5, 10) if m * power >= step and m * power == int(m * power)))


def short(n: float) -> str:
    """1234 -> 1.2k"""
    for limit, unit in ((1e9, "B"), (1e6, "M"), (1e3, "k")):
        if n >= limit:
            return f"{n / limit:.1f}".removesuffix(".0") + unit
    return str(int(n))


def percent(part: float, whole: float) -> float | None:
    return 100 * part / whole if whole else None


def chart(days: list[str], series: list[tuple[str, str, list[int]]]) -> dict:
    """A bar per day, stacked from the series (key, label, values), for templates/_bars.html."""
    totals = [sum(v[i] for _, _, v in series) for i in range(len(days))]
    top = nice_max(max(totals, default=0))
    return {"top": top, "ticks": [short(top * i / 4) for i in (4, 3, 2, 1, 0)], "empty": not any(totals),
            "series": [(k, label) for k, label, _ in series],
            "bars": [{"day": d, "parts": [(k, label, v[i], 100 * v[i] / top) for k, label, v in series]}
                     for i, d in enumerate(days)]}


def process_memory() -> int | None:
    """Resident memory of this process, where the system says."""
    try:
        return int(Path("/proc/self/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError, IndexError, AttributeError):
        return None


class Stats:
    def __init__(self, repo, cfg, traffic: Traffic):
        self.repo = repo
        self.cfg = cfg
        self.traffic = traffic
        self.started = md.utcnow()
        self._lock = threading.Lock()
        self._sizes: dict | None = None
        self._taken = 0.0

    def sizes(self) -> dict:
        """{"repos": {id: (files, bytes)}, "hosted": bytes, "packages"/"docker"/"iso": bytes cached}"""
        with self._lock:  # one viewer works it out, the others wait for that
            if self._sizes is None or time.monotonic() - self._taken > SNAPSHOT_SECONDS:
                conn = self.repo.db.connect()
                repos = {x[0]: (x[1], x[2]) for x in conn.execute(
                    f"SELECT repository_id, count(*), sum(size) FROM ({HOSTED_FILES}) GROUP BY repository_id")}
                # The same file in two repositories is stored once.
                hosted = conn.execute(f"SELECT coalesce(sum(size), 0) FROM (SELECT DISTINCT sha256, size FROM"
                                      f" ({HOSTED_FILES}))").fetchone()[0]
                cached = {"packages": 0, "docker": 0, "iso": 0}
                for x in conn.execute("SELECT c.repository_id, count(*), sum(c.size), r.format FROM proxy_cache c"
                                      " JOIN repositories r ON r.id=c.repository_id GROUP BY c.repository_id"):
                    repos[x[0]] = (x[1], x[2])
                    cached["iso" if x[3] == "iso" else "packages"] += x[2]
                    if x[3] == "docker":
                        cached["docker"] += x[2]
                self._sizes = {"repos": repos, "hosted": hosted, **cached}
                self._taken = time.monotonic()
            return self._sizes

    def published(self, conn, repos: dict[int, dict]) -> list[dict]:
        ids = ",".join(str(int(i)) for i in repos)
        found = [dict(x) for sql in PUBLISHED for x in conn.execute(sql.format(ids=ids), (PUBLISHES * 3,))]
        out, seen = [], set()
        for x in sorted(found, key=lambda x: x["at"], reverse=True):
            key = (x["rid"], x["name"], x["version"])  # a Python version is a wheel and an sdist, or more
            if key in seen:
                continue
            seen.add(key)
            out.append({**x, "repo": repos[x["rid"]]})
        return out[:PUBLISHES]

    def view(self, user, days: int) -> dict:
        """What the page shows to this user (None: a guest)."""
        self.traffic.flush(FLUSH_AT_MOST_EVERY)
        conn = self.repo.db.connect()
        readable = readable_repo_ids(conn, user)
        repos = {}
        for r in conn.execute("SELECT id, name, type, format, visibility FROM repositories WHERE type!='group' ORDER BY name"):
            if r["id"] in readable:
                repos[r["id"]] = {**dict(r), **dict.fromkeys(COUNTS, 0),
                                  "href": f"/browse/{r['name']}/" if r["format"] == "raw" else f"/{r['format']}/{r['name']}/"}
        today = md.utcnow().date()
        span = [(today - dt.timedelta(days=i)).isoformat() for i in range(days - 1, -1, -1)]
        daily = {d: dict.fromkeys(COUNTS, 0) for d in span}
        for x in conn.execute("SELECT * FROM repository_traffic WHERE day>=?", (span[0],)):
            r, d = repos.get(x["repository_id"]), daily.get(x["day"])
            if r is not None and d is not None:
                for k in COUNTS:
                    r[k] += x[k]
                    d[k] += x[k]
        sizes = self.sizes()
        for i, r in repos.items():
            r["files"], r["size"] = sizes["repos"].get(i, (0, 0))
            r["cached"] = r["hits"] + r["stale"]
            r["fetched"] = r["misses"] + r["redirects"]
            r["hit_rate"] = percent(r["cached"], r["cached"] + r["fetched"])
        for d in daily.values():
            d["cached"], d["fetched"] = d["hits"] + d["stale"], d["misses"] + d["redirects"]
        total = {k: sum(r[k] for r in repos.values()) for k in (*COUNTS, "files", "size", "cached", "fetched")}
        total["hit_rate"] = percent(total["cached"], total["cached"] + total["fetched"])
        rows = sorted(repos.values(), key=lambda r: (-r["size"], r["name"]))
        most = max((r["size"] for r in rows), default=0)
        for r in rows:
            r["share"] = percent(r["size"], most) or 0
        return {
            "days": days, "ranges": RANGES, "repos": rows, "total": total, "private": any(
                (r["visibility"] or "public") != "public" for r in rows),
            "downloads": chart(span, [("a", "downloads", [daily[d]["downloads"] for d in span])]),
            "cache": chart(span, [("a", "from the cache", [daily[d]["cached"] for d in span]),
                                  ("b", "from upstream", [daily[d]["fetched"] for d in span])]),
            "daily": [{"day": d, **daily[d]} for d in reversed(span)],
            "published": self.published(conn, repos),
            "server": self.server(conn, repos, sizes) if user is not None and user.is_admin else None,
        }

    def server(self, conn, repos: dict[int, dict], sizes: dict) -> dict:
        """For site admins only."""
        cfg = self.cfg
        disk = shutil.disk_usage(cfg.data_dir)
        # What root may still use isn't free for Alloy, so used and free don't always add up to the total.
        low = disk.free < LOW_DISK * disk.total
        bucket = cfg.storage.backend != "local"
        caches = [("Packages", sizes["packages"], cfg.proxy_max_cache_bytes, "every proxy except Linux ISOs")]
        kinds = {r["format"] for r in repos.values() if r["type"] == "proxy"}
        if "docker" in kinds:
            caches.append(("Docker layers", sizes["docker"], cfg.docker_max_cache_bytes, "part of the packages' limit"))
        if "iso" in kinds:
            caches.append(("Linux ISOs", sizes["iso"], cfg.iso.max_cache_bytes, "a limit of their own"))
        names = {i: r for i, r in repos.items()}
        errors = [{**dict(x), "repo": names.get(x["repository_id"])} for x in conn.execute(
            "SELECT * FROM recent_errors ORDER BY last DESC, id DESC LIMIT ?", (ERRORS,))
            if x["repository_id"] == SERVER or x["repository_id"] in names]
        db = sum(p.stat().st_size for p in (cfg.db_path, Path(f"{cfg.db_path}-wal")) if p.exists())
        up = md.utcnow() - self.started
        return {
            "disk": {"total": disk.total, "free": disk.free, "used": disk.used, "low": low,
                     "percent": percent(disk.used, disk.used + disk.free) or 0},
            "caches": [{"name": n, "size": s, "limit": limit, "note": note, "percent": min(100, percent(s, limit) or 0)}
                       for n, s, limit, note in caches],
            "hosted": sizes["hosted"], "bucket": bucket, "db": db, "memory": process_memory(),
            "started": self.started.strftime("%Y-%m-%d %H:%M"),
            "up": f"{up.days} days" if up.days > 1 else f"{int(up.total_seconds() // 3600)} h {int(up.total_seconds() // 60 % 60)} min",
            "errors": errors, "root_warning": self.repo.root_expiry_warning()}


def register(app: FastAPI, templates: Jinja2Templates, repo, cfg, viewer: Callable, traffic: Traffic) -> None:
    stats = Stats(repo, cfg, traffic)
    templates.env.filters["short"] = short

    @app.get("/stats", response_class=HTMLResponse, include_in_schema=False)
    def stats_page(request: Request, days: str = "30"):
        n = int(days) if days in {str(x) for x in RANGES} else 30
        resp = templates.TemplateResponse(request, "stats.html", stats.view(viewer(request), n))
        resp.headers["Cache-Control"] = "no-store"  # what it shows depends on who is asking
        return resp
