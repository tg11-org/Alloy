"""Counts what the repositories serve, for the /stats page (alloy.server.stats).

Per repository and day: requests, downloads, bytes sent, how the proxy cache did, and errors. Nothing about who asked:
no IP address, token, user or file name. The last error messages are kept too, for site admins.

A request costs a few additions in memory. They go to the database about once a minute, in one transaction, so a crash
loses at most the last minute. What a cache in front of Alloy (Cloudflare) answers itself never gets here, so it isn't
counted.

How a request finds its repository: the routes call answering(r) when they hand it to a repository. A group calls it for
each member it asks, so the numbers are those of the member that answered. They are never the group's, because people
who may read a group don't always see all its members. downloading() marks the request as one for a package's file
rather than an index, a checksum or metadata.
"""

from __future__ import annotations

import contextvars
import datetime as dt
import logging
import math
import re
import threading
import time

from .. import metadata as md

log = logging.getLogger("alloy.traffic")

COUNTS = ("requests", "downloads", "bytes", "hits", "misses", "redirects", "stale", "errors")
# The cache note of a response (X-Alloy-Cache) -> what it counts as.
NOTES = {"hit": "hits", "revalidated": "hits", "updating": "hits", "miss": "misses", "redirect": "redirects", "pass": "redirects",
         "stale": "stale"}
FLUSH_SECONDS = 60
KEEP_DAYS = 400
KEEP_ERRORS = 100      # different messages, over all repositories
MAX_MESSAGE = 300
SERVER = 0             # the repository id of errors that belong to no repository


class Served:
    """What is known about the request being answered."""
    __slots__ = ("repository_id", "file", "problem", "blamed")

    def __init__(self):
        self.repository_id = SERVER
        self.file = False
        self.problem: str | None = None
        self.blamed: int | None = None  # the repository whose upstream failed, if that isn't the last one asked


_served: contextvars.ContextVar[Served | None] = contextvars.ContextVar("alloy_served", default=None)


def answering(r) -> None:
    """Repository r is asked now. Groups don't count themselves: their members do."""
    s = _served.get()
    if s is not None:
        s.repository_id = SERVER if r["type"] == "group" else r["id"]


def downloading() -> None:
    """The request is for a package's file."""
    s = _served.get()
    if s is not None:
        s.file = True


def problem(exc: Exception) -> None:
    """The request fails because of an upstream or the storage, whatever its status code."""
    s = _served.get()
    if s is not None:
        s.problem, s.blamed = str(exc), getattr(exc, "repository_id", None)


class FromUpstream:
    """Mixed into upstream errors: remembers whose upstream it was. A group may ask more members before it gives up."""

    def __init__(self, *args):
        super().__init__(*args)
        s = _served.get()
        self.repository_id = s.repository_id if s is not None else None


class Traffic:
    def __init__(self, db, clock=time.monotonic):
        self.db = db
        self.clock = clock
        self._lock = threading.Lock()
        self._counts: dict[tuple[str, int], list[int]] = {}
        self._errors: dict[tuple[int, str], list] = {}   # (repository, message) -> [count, first, last]
        self._flushing = threading.Lock()
        self._flushed = -math.inf
        self._pruned = ""

    def add(self, repository_id: int, **counts: int) -> None:
        if repository_id == SERVER:
            return
        key = (md.utcnow().strftime("%Y-%m-%d"), repository_id)
        with self._lock:
            row = self._counts.setdefault(key, [0] * len(COUNTS))
            for k, n in counts.items():
                row[COUNTS.index(k)] += n

    def error(self, repository_id: int, message: str) -> None:
        self.add(repository_id, errors=1)
        now, key = md.iso(md.utcnow()), (repository_id, " ".join(message.split())[:MAX_MESSAGE])
        with self._lock:
            e = self._errors.get(key)
            if e is not None:
                e[0] += 1
                e[2] = now
            elif len(self._errors) < KEEP_ERRORS:
                self._errors[key] = [1, now, now]

    def flush(self, older_than: float = 0) -> None:
        """Write what has been counted to the database, unless that was done less than older_than seconds ago."""
        with self._flushing:
            if older_than and self.clock() - self._flushed < older_than:
                return
            self._flushed = self.clock()
            with self._lock:
                counts, self._counts = self._counts, {}
                errors, self._errors = self._errors, {}
            try:
                self._write(counts, errors)
            except Exception:
                with self._lock:  # keep them for the next time
                    for key, row in counts.items():
                        now = self._counts.setdefault(key, [0] * len(COUNTS))
                        self._counts[key] = [a + b for a, b in zip(now, row)]
                    for key, (n, first, last) in errors.items():
                        e = self._errors.setdefault(key, [0, first, last])
                        e[0], e[1] = e[0] + n, first
                raise

    def _write(self, counts: dict, errors: dict) -> None:
        today = md.utcnow()
        prune = self._pruned != today.strftime("%Y-%m-%d")
        if not (counts or errors or prune):
            return
        with self.db.connect() as conn:
            if counts:
                conn.executemany(
                    f"INSERT INTO repository_traffic (day, repository_id, {', '.join(COUNTS)})"
                    f" VALUES (?,?{',?' * len(COUNTS)}) ON CONFLICT(day, repository_id) DO UPDATE SET "
                    + ", ".join(f"{k}={k}+excluded.{k}" for k in COUNTS),
                    [(*key, *row) for key, row in counts.items()])
            if errors:
                conn.executemany(
                    "INSERT INTO recent_errors (repository_id, message, count, first, last) VALUES (?,?,?,?,?)"
                    " ON CONFLICT(repository_id, message) DO UPDATE SET count=count+excluded.count, last=excluded.last",
                    [(*key, *e) for key, e in errors.items()])
                conn.execute("DELETE FROM recent_errors WHERE id NOT IN"
                             " (SELECT id FROM recent_errors ORDER BY last DESC, id DESC LIMIT ?)", (KEEP_ERRORS,))
            if prune:
                conn.execute("DELETE FROM repository_traffic WHERE day<?",
                             ((today - dt.timedelta(days=KEEP_DAYS)).strftime("%Y-%m-%d"),))
        self._pruned = today.strftime("%Y-%m-%d")


RANGE_START = re.compile(rb"bytes 0-")


class TrafficMiddleware:
    """Pure ASGI, so streamed responses pass through untouched. Added first, so that what the rate limits refuse
    isn't counted."""

    def __init__(self, app, traffic: Traffic):
        self.app = app
        self.traffic = traffic

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        s = Served()
        reset = _served.set(s)
        status, size, start, note, ended = 0, 0, True, "", False

        async def counted(message):
            nonlocal status, size, start, note, ended
            if message["type"] == "http.response.start":
                status = message["status"]
                for k, v in message.get("headers", ()):
                    k = k.lower()
                    if k == b"x-alloy-cache":
                        note = v.decode("latin-1")
                    elif k == b"content-range" and status == 206:
                        start = RANGE_START.match(v) is not None
                if status == 206 and not any(k.lower() == b"content-range" for k, _ in message["headers"]):
                    start = False  # several ranges at once: a download being patched together
            await send(message)
            if message["type"] == "http.response.body":
                size += len(message.get("body", b""))
                ended = not message.get("more_body", False)

        broke = None
        try:
            await self.app(scope, receive, counted)
        except Exception as e:
            if not isinstance(e, OSError) and type(e).__name__ != "ClientDisconnect":  # those are the client's end
                broke = e
            raise
        finally:
            _served.reset(reset)
            try:
                self.count(scope, s, status, size, start, note, ended, broke)
            except Exception:  # pragma: no cover - counting must never break an answer
                log.exception("could not count a request")

    def count(self, scope, s: Served, status: int, size: int, start: bool, note: str, ended: bool, broke) -> None:
        if broke is not None:
            self.traffic.error(s.repository_id, f"download broke off ({type(broke).__name__})" if status else
                               f"internal error ({type(broke).__name__})")
        elif s.problem is not None or status >= 500:
            self.traffic.error(s.repository_id if s.blamed is None else s.blamed, s.problem or f"HTTP {status}")
        elif note == "stale":
            self.traffic.error(s.repository_id, "the upstream didn't answer properly; an older copy was served instead")
        if scope["method"] != "GET" or scope.get("state", {}).get("alloy_page") or not 200 <= status < 400:
            return
        counts = {"requests": 1, "bytes": size}
        if NOTES.get(note):
            counts[NOTES[note]] = 1
        if s.file and ended and broke is None and start and status != 304:
            counts["downloads"] = 1
        self.traffic.add(s.repository_id, **counts)
