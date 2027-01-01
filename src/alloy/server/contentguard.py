"""Files are files, pages are pages.

Alloy's own pages and the files it stores or proxies share one host name. A browser must therefore never treat a
file as one of Alloy's pages, whatever its name or the type its upstream gave it. Two things see to that:

* every response that is not one of Alloy's pages carries a Content-Security-Policy that makes a browser show it
  without scripts, styles, forms or its cookies ("sandbox"), and `X-Content-Type-Options: nosniff`. Package
  managers ignore both. That is fail-closed like the cache rules: a page has to say that it is one (the templates
  do), and whatever doesn't is treated as a file;
* file routes that take their type from a file name or an upstream answer pass it through passive_type() first.
"""

from __future__ import annotations

import re
from urllib.parse import quote

from starlette.datastructures import MutableHeaders

POLICY = "sandbox; default-src 'none'; frame-ancestors 'none'"
# Alloy's static files, and FastAPI's API browser (its page loads its scripts from a CDN).
EXEMPT = re.compile(r"/static/.+|/api/docs(/.*)?|/openapi\.json")
_ACTIVE = re.compile(r"text/html|application/xhtml\+xml|image/svg\+xml|(text|application)/(xml|xslt\+xml)|"
                     r"[a-z0-9.+-]+/[a-z0-9.+-]+\+xml|text/xsl|application/x-shockwave-flash|multipart/x-mixed-replace")


def attachment(filename: str) -> str:
    """Content-Disposition for a download. A plain name goes into filename=, the only form `curl -OJ` understands."""
    plain = quote(filename)
    return f'attachment; filename="{filename}"' if plain == filename else f"attachment; filename*=UTF-8''{plain}"


def passive_type(ctype: str | None, default: str = "application/octet-stream") -> str:
    """A content type a browser only displays or downloads. Text-like ones become text/plain."""
    base = (ctype or "").partition(";")[0].strip().lower()
    if not base:
        return default
    if _ACTIVE.fullmatch(base):
        return "text/plain; charset=utf-8" if "xml" in base or base.startswith("text/") else default
    return ctype


def mark_page(request) -> None:
    """This response is one of Alloy's own pages."""
    request.state.alloy_page = True


class ContentGuardMiddleware:
    """Pure ASGI, so streamed responses pass through untouched."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        state = scope.setdefault("state", {})

        async def send_checked(message):
            if message["type"] == "http.response.start":
                h = MutableHeaders(scope=message)
                h["X-Content-Type-Options"] = "nosniff"
                if not state.get("alloy_page") and not EXEMPT.fullmatch(scope["path"]):
                    h["Content-Security-Policy"] = POLICY
            await send(message)

        await self.app(scope, receive, send_checked)
