"""Resumable chunked uploads, so big releases get through proxies that cap one request's size.

Cloudflare refuses request bodies over 100 MB (the connection just drops), so one multipart POST with a 300 MB
release can never arrive. Instead the client:

1. ``POST /v1/uploads``                      -> {"id", "chunk_bytes"}
2. ``PUT /v1/uploads/{id}?offset=N``         raw bytes, appended only if N is the current size (resumable;
   ``GET /v1/uploads/{id}`` says how much arrived)
3. ``POST /v1/packages/{p}/versions/{v}/from-uploads`` with each upload's id, file name, size and SHA-256;
   the server checks both before the files become an immutable version, exactly as a normal publish.

Uploads belong to the token that started them and are deleted after a day if never used.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import time
from pathlib import Path

from .service import AlloyError, Conflict, NotFound

ID_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
MAX_CHUNK = 64 * 1024 * 1024       # well under Cloudflare's 100 MB request limit
SUGGESTED_CHUNK = 32 * 1024 * 1024
MAX_OPEN_PER_TOKEN = 32
TTL_SECONDS = 24 * 3600


class Uploads:
    def __init__(self, root: Path, max_bytes: int):
        self.root = Path(root)
        self.max_bytes = max_bytes

    def _dir(self, upload_id: str) -> Path:
        if not ID_RE.match(upload_id or ""):
            raise NotFound("no such upload")
        return self.root / upload_id

    def _meta(self, upload_id: str, token_id: int) -> tuple[Path, dict]:
        d = self._dir(upload_id)
        try:
            meta = json.loads((d / "meta.json").read_text())
        except (OSError, ValueError):
            raise NotFound("no such upload") from None
        if meta.get("token_id") != token_id:
            raise NotFound("no such upload")  # not Forbidden: ids of other people's uploads don't leak
        return d, meta

    def start(self, token_id: int) -> dict:
        self.root.mkdir(parents=True, exist_ok=True)
        self.cleanup()
        mine = 0
        for d in self.root.iterdir():
            try:
                if json.loads((d / "meta.json").read_text()).get("token_id") == token_id:
                    mine += 1
            except (OSError, ValueError):
                continue
        if mine >= MAX_OPEN_PER_TOKEN:
            raise AlloyError(f"too many unfinished uploads for this token (max {MAX_OPEN_PER_TOKEN}); try again later")
        upload_id = secrets.token_urlsafe(24)
        d = self.root / upload_id
        d.mkdir(mode=0o700)
        (d / "data").touch(mode=0o600)
        (d / "meta.json").write_text(json.dumps({"token_id": token_id, "created": time.time()}))
        return {"id": upload_id, "chunk_bytes": SUGGESTED_CHUNK, "max_chunk_bytes": MAX_CHUNK,
                "max_bytes": self.max_bytes}

    def size(self, upload_id: str, token_id: int) -> int:
        d, _ = self._meta(upload_id, token_id)
        return (d / "data").stat().st_size

    def append(self, upload_id: str, token_id: int, offset: int, chunks) -> int:
        """Append the iterable of byte chunks at `offset`, which must be the current size."""
        d, _ = self._meta(upload_id, token_id)
        path = d / "data"
        current = path.stat().st_size
        if offset != current:
            raise Conflict409(f"offset {offset} does not match the {current} bytes received so far", current)
        n = 0
        with open(path, "ab") as f:
            try:
                for chunk in chunks:
                    n += len(chunk)
                    if n > MAX_CHUNK:
                        raise AlloyError(f"a chunk may be at most {MAX_CHUNK} bytes")
                    if current + n > self.max_bytes:
                        raise AlloyError(f"file is larger than {self.max_bytes} bytes")
                    f.write(chunk)
            except BaseException:
                f.flush()
                f.truncate(current)  # all of a chunk or none of it, so a retry at the same offset is safe
                raise
        return current + n

    def open_verified(self, upload_id: str, token_id: int, size: int, sha256: str):
        d, _ = self._meta(upload_id, token_id)
        path = d / "data"
        if path.stat().st_size != size:
            raise AlloyError(f"upload {upload_id[:8]}... has {path.stat().st_size} bytes, expected {size}")
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(1 << 20):
                h.update(chunk)
        if h.hexdigest() != (sha256 or "").lower():
            raise AlloyError(f"upload {upload_id[:8]}... does not match its SHA-256 (corrupted in transit?)")
        return open(path, "rb")

    def delete(self, upload_id: str, token_id: int | None = None) -> None:
        d = self._dir(upload_id)
        if token_id is not None:
            self._meta(upload_id, token_id)
        shutil.rmtree(d, ignore_errors=True)

    def cleanup(self, now: float | None = None) -> int:
        now = now or time.time()
        n = 0
        if not self.root.is_dir():
            return 0
        for d in self.root.iterdir():
            try:
                created = json.loads((d / "meta.json").read_text())["created"]
            except (OSError, ValueError, KeyError):
                created = d.stat().st_mtime
            if now - created > TTL_SECONDS:
                shutil.rmtree(d, ignore_errors=True)
                n += 1
        return n


class Conflict409(Conflict):
    def __init__(self, message: str, current: int):
        super().__init__(message)
        self.current = current
