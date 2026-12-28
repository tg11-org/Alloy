"""Fetch a release file as a patch on an older copy that is already here (alloy.delta), when the server has one.

Purely an optimisation. The rebuilt file has to match the size and SHA-256 in the signed manifest exactly like a
whole download, and anything that goes wrong on the way (no zstandard package, a different zlib, an older server,
a damaged patch) means downloading the whole file instead.
"""

from __future__ import annotations

import hashlib
import os
import stat
import tempfile
import urllib.parse
from pathlib import Path
from typing import Callable, Iterable

from .. import delta

MIN_SIZE = 64 * 1024


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


class _Capped:
    def __init__(self, f, limit: int, on_bytes: Callable[[int], None] | None):
        self.f, self.left, self.on_bytes = f, limit, on_bytes

    def write(self, b) -> int:
        self.left -= len(b)
        if self.left < 0:
            raise delta.DeltaError("delta is larger than the server said")
        if self.on_bytes:
            self.on_bytes(len(b))
        return self.f.write(b)


class DeltaSource:
    """Older copies for one release's files: the regular files directly in `places` (folders or files)."""

    def __init__(self, client, package: str, version: str, places: Iterable[Path | str]):
        self.client, self.package, self.version = client, package, version
        self.places = [Path(p) for p in places]
        self._listing: list[dict] | None = None
        self._hashes: dict[tuple, str] = {}

    def _files(self) -> list[tuple[int, Path]]:
        out = []
        for place in self.places:
            try:
                paths = sorted(place.iterdir()) if place.is_dir() else [place]
            except OSError:
                continue
            for p in paths:
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode) and st.st_size > 0:
                    out.append((st.st_size, p))
        return out

    def _url(self, *more: str) -> str:
        q = [urllib.parse.quote(x, safe="") for x in (self.package, self.version, *more)]
        return "/".join([f"/v1/packages/{q[0]}/versions/{q[1]}/deltas", *q[2:]])

    def _deltas(self) -> list[dict]:
        if self._listing is None:
            import json

            self._listing = []
            body = self.client._get(self._url(), auth=True)
            if body is not None:
                self._listing = [d for d in json.loads(body)["deltas"] if isinstance(d, dict)]
        return self._listing

    def _hash(self, path: Path) -> str:
        st = path.stat()
        key = (str(path), st.st_size, st.st_mtime_ns)
        if key not in self._hashes:
            self._hashes[key] = _sha256(path)
        return self._hashes[key]

    def fetch(self, asset: dict, out: Path, on_bytes: Callable[[int], None] | None = None) -> int | None:
        """Try to produce `asset` (name, size, sha256 from the signed manifest) in the file `out`. Returns the
        bytes downloaded, or None if the whole file has to be downloaded; `out` is empty then."""
        if asset["size"] < MIN_SIZE or not delta.available():
            return None
        try:
            files = self._files()
            if not files:
                return None
            options = [d for d in self._deltas() if d["name"] == asset["name"] and d["sha256"] == asset["sha256"]
                       and 0 < d["size"] < asset["size"]]
            for d in sorted(options, key=lambda d: d["size"]):
                for size, path in files:
                    if size == d["from_size"] and self._hash(path) == d["from"]:
                        return self._apply(asset, d, path, out, on_bytes)
        except (delta.DeltaError, OSError, ValueError, KeyError, TypeError, MemoryError, _http_error()):
            pass
        with open(out, "wb"):
            pass
        return None

    def _apply(self, asset: dict, d: dict, old: Path, out: Path, on_bytes) -> int:
        with tempfile.TemporaryFile() as tmp:
            status = self.client.download_file(self._url(asset["name"], d["from"]), _Capped(tmp, d["size"], on_bytes))
            if status != 200:
                raise delta.DeltaError(f"delta download failed: HTTP {status}")
            got = tmp.tell()
            tmp.seek(0)
            with open(out, "wb") as f:
                result = delta.apply(tmp, old.read_bytes(), f)
        if result != (asset["sha256"], asset["size"]):
            raise delta.DeltaError("rebuilt file does not match the signed manifest")
        return got


def _http_error():
    from .api import HTTPError

    return HTTPError
