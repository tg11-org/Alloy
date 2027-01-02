"""Room for the proxies' caches: how much of the disk they leave free, and the files that are still coming in.

The caches have limits of their own (`[proxy] max_cache_bytes`, `max_files`), but they share the disk with the database,
the published packages and whatever else runs on the machine. So they also leave `[proxy] min_free_bytes` of it free.
While there is less, a download goes to the client as always, but no copy is kept. Small documents, which the proxies need
to work, still go in, and the files unused for longest make way for them (apt.keep_within_limit).

A download counts from the moment it starts, with its full size if the upstream says it.
"""

from __future__ import annotations

import logging
import os
import shutil
import tempfile
import threading
import time
from pathlib import Path

log = logging.getLogger("alloy.room")

CHECK_BYTES = 8 * 1024**2    # a running download looks at the free space again after this much
LEFTOVER_SECONDS = 3600


class CacheRoom:
    def __init__(self, cfg):
        self.cfg = cfg
        self._coming: dict[Path, int] = {}   # unfinished file -> bytes still to come
        self._lock = threading.Lock()
        self._told = 0.0

    def short(self, more: int = 0, running: bool = True) -> bool:
        """Would the disk have less than [proxy] min_free_bytes left with `more` bytes and all running downloads on it?
        running=False: without those, so as it is now.
        On a small disk a tenth of it is enough."""
        disk = shutil.disk_usage(self.cfg.data_dir)
        with self._lock:
            coming = sum(self._coming.values()) if running else 0
        if disk.free - coming - more >= min(self.cfg.proxy_min_free_bytes, disk.total // 10):
            return False
        if time.monotonic() - self._told > 3600 or not self._told:
            self._told = time.monotonic()
            log.warning("the disk is short of space (%d bytes free): the proxies pass files on without keeping them "
                        "([proxy] min_free_bytes)", disk.free)
        return True

    def expect(self, path: Path, size: int) -> None:
        with self._lock:
            self._coming[path] = size

    def done(self, path: Path) -> None:
        with self._lock:
            self._coming.pop(path, None)

    def clean(self) -> int:
        """Delete what downloads left behind that were cut off with the server. Returns how many files."""
        n = 0
        with self._lock:
            busy = set(self._coming)
        for p in self.cfg.cache_dir.glob("*/.tmp/*"):
            try:
                if p not in busy and time.time() - p.stat().st_mtime > LEFTOVER_SECONDS:
                    p.unlink()
                    n += 1
            except FileNotFoundError:
                continue
        return n


class Incoming:
    """The copy of a file that is being downloaded. It gives up, and deletes itself, if the file turns out bigger than
    `limit` or the disk gets short of space; the download itself goes on."""

    def __init__(self, room: CacheRoom, tmpdir: Path, expected: int | None, limit: int | None = None,
                 needed: bool = False):
        """needed: the proxy can't work without this file, so it is kept even while the disk is short of space."""
        self.room = room
        self.expected = expected or 0
        self.limit = limit
        self.size = 0
        self.needed = needed
        self.file = None
        self.path: Path | None = None
        self._checked = 0
        if (limit is not None and self.expected > limit) or not needed and room.short(self.expected):
            return
        fd, name = tempfile.mkstemp(dir=tmpdir)
        self.path = Path(name)
        room.expect(self.path, self.expected)
        self.file = os.fdopen(fd, "wb")

    @property
    def keeping(self) -> bool:
        return self.path is not None

    def write(self, chunk: bytes) -> None:
        if self.file is None:
            return
        self.size += len(chunk)
        if self.limit is not None and self.size > self.limit:
            return self.discard()
        self.file.write(chunk)
        if self.size - self._checked >= CHECK_BYTES:
            self._checked = self.size
            self.file.flush()
            self.room.expect(self.path, max(0, self.expected - self.size))
            if not self.needed and self.room.short():
                self.discard()

    def finish(self) -> str | None:
        """Close the file. Its path, for the cache to move it into place, or None if no copy was kept."""
        if self.file is None:
            return None
        self.file.close()
        self.file = None
        self.room.expect(self.path, 0)
        return str(self.path)

    def discard(self) -> None:
        """Done with it: delete it, unless it was moved into the cache."""
        if self.file is not None:
            self.file.close()
            self.file = None
        if self.path is not None:
            self.room.done(self.path)
            self.path.unlink(missing_ok=True)
            self.path = None


def content_length(headers) -> int | None:
    value = headers.get("content-length") or ""
    return int(value) if value.isdigit() else None
