"""Keeps private content out of shared caches (Cloudflare, a company proxy).

A shared cache answers later requests itself, so Alloy's access check never runs for them. A response may therefore
only be cached by others if Alloy knows that everyone may read it and that everyone gets the same answer. That is
fail-closed: a route has to call allow_shared() with the repository it serves from, and whatever hasn't been cleared
that way is sent as `private`, including responses that set no Cache-Control (Cloudflare caches those too, going by
the file extension in the URL).
"""

from __future__ import annotations

import re

from starlette.datastructures import MutableHeaders

from .browse import group_members

# The same for everybody and tied to no repository: signed root and timestamp, apt signing keys, static files.
OPEN_PATHS = re.compile(r"/static/.+|/apt/keys/alloy\.(asc|gpg)|/v1/metadata/((\d+\.)?root|timestamp)\.json")


def is_shareable(conn, repo_row) -> bool:
    """Does everyone get the same answer from this repository? A group with a private member doesn't qualify: its
    answers depend on who asks."""
    rows = [repo_row]
    if repo_row["type"] == "group":
        rows += group_members(conn, repo_row)
    return all((r["visibility"] or "public") == "public" for r in rows)


def allow_shared(request, ok: bool) -> None:
    """Record whether shared caches may keep this request's response. One False is final."""
    request.state.shared_cache = ok and getattr(request.state, "shared_cache", True)


def make_private(value: str | None) -> str:
    """The Cache-Control value with `private` in place of whatever lets a shared cache keep the response."""
    if not value:
        return "private, no-cache"
    parts = [p.strip() for p in value.split(",")]
    names = {p.partition("=")[0].lower() for p in parts}
    if "no-store" in names:
        return value
    drop = {"public", "private", "s-maxage", "proxy-revalidate"}
    return ", ".join(["private"] + [p for p in parts if p and p.partition("=")[0].lower() not in drop])


class CacheControlMiddleware:
    """Pure ASGI, so streamed responses pass through untouched."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        state = scope.setdefault("state", {})  # what request.state reads and writes

        async def send_checked(message):
            if message["type"] == "http.response.start":
                h = MutableHeaders(scope=message)
                current = h.get("cache-control")
                if message["status"] >= 400:
                    # "not found" may only mean "not signed in", and it can change with the next publish
                    h["Cache-Control"] = "no-store"
                elif OPEN_PATHS.fullmatch(scope["path"]):
                    pass
                elif not state.get("shared_cache") or (
                        # Pages show who is signed in, and a URL can end in .zip or .css and still be a page.
                        current is None and h.get("content-type", "").startswith("text/html")):
                    h["Cache-Control"] = make_private(current)
            await send(message)

        await self.app(scope, receive, send_checked)
