"""Only requests with a valid token may have a big body.

Everything that is uploaded needs a token, but a framework reads (and writes to a temporary file) the whole form before the
route gets to look at the token. So the size of what comes without one is limited here: FORM_BYTES for forms, which covers
every form on Alloy's pages, and OTHER_BYTES for the rest, such as the package list that `npm audit` sends.

The body is counted as the route reads it. A route that looks at the token first still gives its own answer.

The rest of a refused body is read and thrown away before the answer, up to DRAIN_BYTES: a proxy in front, such as Apache,
makes a 502 of an answer that comes while it is still sending.
"""

from __future__ import annotations

import json

from .ratelimit import WRITE_METHODS, token_in

FORM_BYTES = 1024**2
OTHER_BYTES = 16 * 1024**2
DRAIN_BYTES = 128 * 1024**2


class TooMuch(Exception):
    pass


class BodyLimitMiddleware:
    """Pure ASGI, so bodies and answers pass through untouched."""

    def __init__(self, app, lookup):
        """lookup(token) -> Principal | None."""
        self.app = app
        self.lookup = lookup

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] not in WRITE_METHODS:
            return await self.app(scope, receive, send)
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers", [])}
        form = headers.get("content-type", "").lower().startswith(("multipart/", "application/x-www-form-urlencoded"))
        limit = FORM_BYTES if form else OTHER_BYTES
        length = headers.get("content-length", "")
        size, allowed, refused, started, more = 0, None, False, False, True

        async def counted():
            nonlocal size, more
            if allowed is None and length.isdigit() and int(length) > limit:
                check()
            message = await receive()
            if message["type"] == "http.request":
                size += len(message.get("body", b""))
                more = message.get("more_body", False)
                if size > limit and allowed is None:
                    check()
            return message

        def check():
            nonlocal allowed, refused
            token = token_in(headers)
            allowed = bool(token and self.lookup(token))
            if not allowed:
                refused = True
                raise TooMuch

        async def answer(message):
            nonlocal started
            if refused and not started:  # what the app makes of the interrupted body
                return
            started = True
            await send(message)

        try:
            await self.app(scope, counted, answer)
        except Exception:
            if not refused or started:
                raise
        if refused and not started:
            while more and size <= DRAIN_BYTES:
                message = await receive()
                if message["type"] != "http.request":
                    return  # the client is gone
                size += len(message.get("body", b""))
                more = message.get("more_body", False)
            body = json.dumps({"error": f"without a valid Alloy token a request may send at most {limit} bytes"}).encode()
            await send({"type": "http.response.start", "status": 413, "headers": [
                (b"content-type", b"application/json"), (b"content-length", str(len(body)).encode()),
                *([(b"connection", b"close")] if more else [])]})
            await send({"type": "http.response.body", "body": body})
