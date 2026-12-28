"""Delta downloads: patches between versions of a raw package's files, so alloyctl fetches only what changed.

Off unless ``[deltas] enabled = true``. The patches themselves (alloy.delta) are built by ``alloy delta build``, run
from a timer (deploy/alloy-deltas.timer) and never by the server process: building one takes several times the
file's unpacked size in memory. The server only hands out what is there.

Deltas are a cache in ``<data_dir>/deltas``, one file per pair, named ``<old sha256>-<new sha256>.delta``. Published
files are only read: blobs, the S3 bucket, the export tree and signed metadata don't know deltas exist, and deleting
the folder costs nothing but rebuilding. A ``.skip`` file marks a pair that was tried and isn't worth it; it holds the
builder's version (delta.BUILDER), so an improved builder tries again.

A pair is only listed while both files belong to versions of the package asked for, so a delta never reveals
anything about a file the client could not download whole.
"""

from __future__ import annotations

import hashlib
import io
import logging
import os
import re
import tempfile
from contextlib import contextmanager
from pathlib import Path

from .. import delta

log = logging.getLogger("alloy.deltas")

SUFFIX = ".delta"
SKIP = ".skip"
FILE_RE = re.compile(r"^([0-9a-f]{64})-([0-9a-f]{64})\.(delta|skip)$")


def _predecessor(asset, older: list):
    """The file of an older version that `asset` replaces: same name apart from the version in it. Names don't always
    spell the version the way it was published (app-v7a.zip in 0.7a0), so failing that, the one file whose name
    differs only in its numbers."""
    def plain(a):
        return a["name"].replace(a["version"], "\0")

    def numberless(a):
        return re.sub(r"[0-9]+", "0", plain(a).replace("\0", "0"))

    for key in (plain, numberless):
        found = [b for b in older if key(b) == key(asset)]
        if len(found) == 1:
            return found[0]
    return None


class DeltaStore:
    def __init__(self, repo):
        self.repo = repo
        self.cfg = repo.cfg.deltas
        self.dir = repo.cfg.data_dir / "deltas"

    def files(self) -> list[tuple[str, str, str, Path]]:
        """(old sha256, new sha256, "delta" or "skip", path) of everything in the folder."""
        if not self.dir.is_dir():
            return []
        out = []
        for name in sorted(os.listdir(self.dir)):
            m = FILE_RE.match(name)
            if m:
                out.append((m[1], m[2], m[3], self.dir / name))
        return out

    # --- serving -------------------------------------------------------------------------------------

    def listing(self, package: str, version: str) -> list[dict]:
        """Deltas that lead to the files of this version, from files of other versions of the package."""
        if not self.cfg.enabled:
            return []
        have: dict[str, list[tuple[str, Path]]] = {}
        for old, new, kind, path in self.files():
            if kind == "delta":
                have.setdefault(new, []).append((old, path))
        if not have:
            return []
        rows = self._assets(self.repo.db.connect(), package)
        sizes = {r["sha256"]: r["size"] for r in rows}
        out = []
        for r in rows:
            if r["version"] != version:
                continue
            for old, path in have.get(r["sha256"], []):
                if old not in sizes:
                    continue
                try:
                    size = path.stat().st_size
                except FileNotFoundError:
                    continue
                out.append({"name": r["name"], "sha256": r["sha256"], "from": old, "from_size": sizes[old], "size": size})
        return out

    def path(self, package: str, version: str, name: str, old: str) -> Path | None:
        for d in self.listing(package, version):
            if d["name"] == name and d["from"] == old:
                return self.dir / f"{old}-{d['sha256']}{SUFFIX}"
        return None

    @staticmethod
    def _assets(conn, package: str | None = None) -> list:
        return conn.execute(
            "SELECT p.id pid, p.name package, v.id vid, v.version, a.name, a.size, a.sha256 FROM assets a "
            "JOIN versions v ON v.id=a.version_id JOIN packages p ON p.id=v.package_id "
            + ("WHERE p.name=? " if package is not None else "") + "ORDER BY p.name, v.id, a.name",
            (package,) if package is not None else ()).fetchall()

    # --- building --------------------------------------------------------------------------------------

    def _survey(self) -> tuple[list[dict], set[tuple[str, str]]]:
        """(pairs to have, pairs that may stay). Targets are the newest version of a package and every version a
        channel points at; each gets deltas from the `from_versions` versions before it, and from older ones a
        channel still points at (what people on that channel have installed). A delta outlives its place in that
        list, because somebody may still run the old version, until its target is replaced or a file is deleted."""
        conn = self.repo.db.connect()
        pinned: dict[int, set[int]] = {}
        for c in conn.execute("SELECT package_id, version_id FROM channels"):
            pinned.setdefault(c["package_id"], set()).add(c["version_id"])
        packages: dict[int, dict[int, list]] = {}
        for r in self._assets(conn):
            packages.setdefault(r["pid"], {}).setdefault(r["vid"], []).append(r)
        want: dict[tuple[str, str], dict] = {}
        keep: set[tuple[str, str]] = set()
        for pid, versions in packages.items():
            order = sorted(versions)
            pins = pinned.get(pid, set())
            everything = {a["sha256"] for assets in versions.values() for a in assets}
            for vid in (v for v in reversed(order) if v == order[-1] or v in pins):
                older = [v for v in order if v < vid]
                recent = older[-self.cfg.from_versions:] if self.cfg.from_versions > 0 else []
                bases = [v for v in reversed(older) if v in recent or v in pins]
                for a in versions[vid]:
                    keep.update((old, a["sha256"]) for old in everything)
                    if not self.cfg.min_file_bytes <= a["size"] <= self.cfg.max_file_bytes:
                        continue
                    for b in (_predecessor(a, versions[v]) for v in bases):
                        if b is not None and b["sha256"] != a["sha256"] and b["size"] <= self.cfg.max_file_bytes:
                            want.setdefault((b["sha256"], a["sha256"]), {
                                "package": a["package"], "name": a["name"], "from_version": b["version"],
                                "version": a["version"], "size": a["size"]})
        return [{"old": o, "new": n, **d} for (o, n), d in want.items()], keep

    def build(self, on_result=None) -> dict:
        """Build every missing delta and drop those no longer needed. One run at a time."""
        done = {"built": 0, "skipped": 0, "failed": 0, "removed": 0}
        with self.lock() as mine:
            if not mine:
                return {**done, "busy": True}
            for leftover in self.dir.glob("*.tmp"):
                leftover.unlink(missing_ok=True)
            want, keep = self._survey()
            for old, new, kind, path in self.files():
                if (old, new) not in keep:
                    path.unlink(missing_ok=True)
                    done["removed"] += 1
                elif kind == "skip" and path.read_text() != str(delta.BUILDER):
                    path.unlink()
            have = {(old, new) for old, new, _, _ in self.files()}
            for pair in want:
                if (pair["old"], pair["new"]) in have:
                    continue
                try:
                    size = self._build_one(pair)
                except Exception:  # storage unreachable, disk full: the next run tries again
                    log.exception("delta for %s %s failed", pair["package"], pair["name"])
                    done["failed"] += 1
                    continue
                done["built" if size else "skipped"] += 1
                if on_result:
                    on_result(pair, size)
            # A version deleted while its delta was being built: don't keep what is left of its contents.
            _, keep = self._survey()
            for old, new, _, path in self.files():
                if (old, new) not in keep:
                    path.unlink(missing_ok=True)
        return done

    def _build_one(self, pair: dict) -> int:
        """Build, try out and store one delta. Returns its size, or 0 if the pair isn't worth one."""
        old, new = (self._read(pair[k]) for k in ("old", "new"))
        stem = str(self.dir / f"{pair['old']}-{pair['new']}")
        # Until there is a result the pair counts as not worth it. If this process is killed for using too much
        # memory, the next run goes on with other files instead of dying on the same one forever.
        Path(stem + SKIP).write_text(str(delta.BUILDER))
        os.chmod(stem + SKIP, 0o640)
        try:
            return self._store(pair, old, new, stem)
        except BaseException:
            Path(stem + SKIP).unlink(missing_ok=True)
            raise

    def _store(self, pair: dict, old: bytes, new: bytes, stem: str) -> int:
        body = b""
        try:
            body = delta.build(old, new, self.cfg.max_unpacked_bytes, self.cfg.level)
        except delta.DeltaError as e:
            log.info("no delta for %s %s -> %s: %s", pair["package"], pair["from_version"], pair["version"], e)
        worth = 0 < len(body) <= len(new) * self.cfg.max_ratio
        if worth:
            result = delta.apply(io.BytesIO(body), old, _Null(), self.cfg.max_unpacked_bytes)
            if result != (pair["new"], len(new)):
                log.error("delta for %s %s does not rebuild the file; not using it", pair["package"], pair["name"])
                worth = False
        if not worth:
            return 0
        fd, tmp = tempfile.mkstemp(dir=self.dir, suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(body)
            os.chmod(tmp, 0o640)
            os.replace(tmp, stem + SUFFIX)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        Path(stem + SKIP).unlink(missing_ok=True)
        return len(body)

    def _read(self, sha256: str) -> bytes:
        data = self.repo.storage.ensure_local(sha256).read_bytes()
        if hashlib.sha256(data).hexdigest() != sha256:
            raise OSError(f"blob {sha256} is damaged")
        return data

    @contextmanager
    def lock(self, wait: bool = False):
        """One process at a time builds patches, for downloads or for storage (alloy.server.packing)."""
        self.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.dir, 0o750)
        with open(self.dir / ".lock", "w") as f:
            try:
                import fcntl
                fcntl.flock(f, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
            except ImportError:  # not on Windows servers; tests and dev only
                pass
            except BlockingIOError:
                yield False
                return
            yield True

    # --- cleanup ----------------------------------------------------------------------------------------

    def forget(self, sha256: str) -> None:
        """A blob was deleted: so are the deltas from and to it, which hold parts of its contents."""
        for old, new, _, path in self.files():
            if sha256 in (old, new):
                path.unlink(missing_ok=True)

    def clear(self) -> int:
        n = 0
        for _, _, _, path in self.files():
            path.unlink(missing_ok=True)
            n += 1
        return n

    def status(self) -> dict:
        files = self.files()
        built = [p for _, _, kind, p in files if kind == "delta"]
        return {"enabled": self.cfg.enabled, "deltas": len(built), "bytes": sum(p.stat().st_size for p in built),
                "not_worth_it": len(files) - len(built)}


class _Null:
    def write(self, b) -> int:
        return len(b)
