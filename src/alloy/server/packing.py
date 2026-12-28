"""Old versions kept as patches ("packed") instead of whole files.

Off unless ``[packing] enabled = true``. ``alloy storage pack``, run from a timer
(deploy/alloy-pack.timer), replaces files of old raw-package versions by a patch (alloy.delta) from a file that stays
whole, usually the same file in the newest version at the time. A download rebuilds the file and keeps the result for a
while. Clients notice nothing: the bytes, sizes, hashes and signatures are the same.

On disk, under the blob store::

    packed/ab/<sha256>-<base sha256>.patch    how to make <sha256> from <base sha256>
    packed/ab/<sha256>-<base sha256>.skip     tried, not worth it (holds delta.BUILDER)
    packed/ab/<sha256>.deleted                a base no version has any more, waiting for its patches to move
    rebuilt/<sha256>                          copies made for downloads, dropped after `keep_rebuilt_hours`

With a bucket (S3Storage) that has a full mirror on local disk, only the local copies are packed, and only of files the
bucket holds: it keeps every file whole, downloads of packed files come from there, and the patches are for when it is
unreachable. With local storage, unlike download patches, these are the only copy, so:

* A base is always a whole file, never another patch: one step rebuilds anything, and a damaged patch costs one file.
* A whole file is only removed once its patch is on disk and has rebuilt it, read back from there by the same code that
  serves downloads, with the right SHA-256.
* A base is not removed while a patch needs it, even if its own version is deleted. Nobody can download it then, and the
  next run moves the patches to another base and removes it.
* Those two steps, and deleting a blob, exclude each other through a lock, across processes.
* Every rebuilt file is compared with its SHA-256 before it is used.

Packed files are found by looking at the disk, not at the configuration, so turning packing off leaves them readable;
``alloy storage unpack`` makes them all whole again.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from .. import delta
from .storage import StorageUnavailable

log = logging.getLogger("alloy.packing")

PATCH = ".patch"
SKIP = ".skip"
DELETED = ".deleted"
FILE_RE = re.compile(r"^([0-9a-f]{64})-([0-9a-f]{64})\.(patch|skip)$")
MAX_WAITING = 4          # downloads that may wait for a rebuild (one runs at a time) before others are turned away
REBUILD_TIMEOUT = 300    # seconds
BASES_TO_TRY = 2


def _fsync_dir(d: Path) -> None:
    try:
        fd = os.open(d, os.O_RDONLY)
    except OSError:  # Windows
        return
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


class PackedFiles:
    """The packed part of a LocalStorage: finding, rebuilding, unpacking. Knows nothing about packages."""

    def __init__(self, storage):
        self.storage = storage
        self.dir = storage.root / "packed"
        self.cache = storage.root / "rebuilt"
        self._one = threading.Lock()
        self._places = threading.BoundedSemaphore(MAX_WAITING)

    # --- looking -----------------------------------------------------------------------------------------

    def files(self, kind: str = "patch") -> list[tuple[str, str, Path]]:
        """(sha256, base sha256, path) of every patch (or skip marker)."""
        out = []
        for p in sorted(self.dir.glob("??/*")):
            m = FILE_RE.match(p.name)
            if m and m[3] == kind:
                out.append((m[1], m[2], p))
        return out

    def find(self, sha256: str) -> list[tuple[str, Path]]:
        """(base sha256, path) of the patches that make this file. Normally none or one."""
        return [(m[2], p) for p in sorted((self.dir / sha256[:2]).glob(f"{sha256}-*{PATCH}"))
                if (m := FILE_RE.match(p.name))]

    def dependents(self, base: str) -> list[str]:
        return [sha for sha, b, _ in self.files() if b == base]

    def path(self, sha256: str, base: str, suffix: str = PATCH) -> Path:
        return self.dir / sha256[:2] / f"{sha256}-{base}{suffix}"

    @contextmanager
    def lock(self):
        """Held while a whole file or a patch is removed or takes the other's place. Short."""
        if not self.dir.is_dir():  # nothing was ever packed
            yield
            return
        with open(self.dir / ".lock", "w") as f:
            try:
                import fcntl
                fcntl.flock(f, fcntl.LOCK_EX)
            except ImportError:  # not on Windows servers; tests and dev only
                pass
            yield

    # --- rebuilding --------------------------------------------------------------------------------------

    def run(self, sha256: str, patch: Path, base: Path) -> Path:
        """Rebuild into a new temporary file and check it. Raises StorageUnavailable."""
        fd, tmp = tempfile.mkstemp(dir=self.storage.root / "tmp")
        os.close(fd)
        try:
            try:
                r = subprocess.run([sys.executable, "-I", "-m", "alloy.server.rebuild", str(patch), str(base), tmp],
                                   capture_output=True, text=True, timeout=REBUILD_TIMEOUT)
            except subprocess.TimeoutExpired:
                raise StorageUnavailable(f"rebuilding {sha256} took too long") from None
            if r.returncode != 0:
                why = r.stderr.strip()[-500:] or f"exit status {r.returncode}"
                if r.returncode == -9:
                    why = "stopped by the system, probably for lack of memory"
                raise StorageUnavailable(f"could not rebuild {sha256}: {why}")
            if r.stdout.split() != [sha256, str(os.path.getsize(tmp))]:
                raise StorageUnavailable(f"rebuilding {sha256} gave a different file; {patch} or its base is damaged")
            os.chmod(tmp, 0o644)
            return Path(tmp)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise

    def rebuild(self, sha256: str) -> Path | None:
        """A rebuilt copy of a packed file, or None if the file isn't packed. Blocks for as long as it takes."""
        copy = self.cache / sha256
        if not self.find(sha256):
            return None
        if self.fresh(copy):
            return copy
        if not self._places.acquire(blocking=False):
            raise StorageUnavailable(f"too many old files are being rebuilt already; not rebuilding {sha256}")
        try:
            with self._one:
                if self.fresh(copy):
                    return copy
                error = None
                for _ in range(2):  # again if a pack run changed the base in between
                    for base, patch in self.find(sha256):
                        try:
                            tmp = self.run(sha256, patch, self.storage.path(base))
                        except StorageUnavailable as e:
                            error = e
                            continue
                        self.cache.mkdir(exist_ok=True)
                        os.replace(tmp, copy)
                        return copy
                if error:
                    raise error
                return None
        finally:
            self._places.release()

    @staticmethod
    def fresh(copy: Path) -> bool:
        try:
            os.utime(copy)  # used now: keep it a while longer
            return True
        except FileNotFoundError:
            return False

    def expire(self, hours: float) -> tuple[int, int]:
        """Drop rebuilt copies nobody asked for in this long. (files, bytes)"""
        n = freed = 0
        for p in self.cache.glob("*"):
            st = p.stat()
            if time.time() - st.st_mtime >= hours * 3600:
                p.unlink(missing_ok=True)
                n += 1
                freed += st.st_size
        return n, freed

    # --- changing ----------------------------------------------------------------------------------------

    def forget(self, sha256: str) -> list[str]:
        """Remove the patches and rebuilt copy of a file. Returns the bases they used. Call with the lock held."""
        bases = []
        for base, p in self.find(sha256):
            p.unlink(missing_ok=True)
            bases.append(base)
        (self.cache / sha256).unlink(missing_ok=True)
        return bases

    def delete(self, sha256: str) -> list[str]:
        """Delete a file, whole or packed. A base that patches need stays for now, marked. Returns the bases its own
        patches used: the caller deletes those that no version has."""
        marker = self.dir / sha256[:2] / (sha256 + DELETED)
        with self.lock():
            bases = self.forget(sha256)
            if self.dependents(sha256):
                marker.parent.mkdir(exist_ok=True)
                marker.touch()
                return bases
            self.storage.path(sha256).unlink(missing_ok=True)
            marker.unlink(missing_ok=True)
        return bases

    def deleted_bases(self) -> list[str]:
        return [p.name[:-len(DELETED)] for p in self.dir.glob(f"??/*{DELETED}")]

    def unpack(self, sha256: str) -> bool:
        """Make a packed file whole again. False if it isn't packed."""
        whole = self.storage.path(sha256)
        if not self.find(sha256):
            return False
        if not (whole.is_file() and _sha256(whole) == sha256):
            copy = self.rebuild(sha256) if whole.is_file() else self.storage.ensure_local(sha256)
            if copy is None or not copy.is_file():
                return False
            whole.parent.mkdir(parents=True, exist_ok=True)
            os.replace(copy, whole)
            _fsync_dir(whole.parent)
        with self.lock():
            if whole.is_file():
                self.forget(sha256)
        return True

    def commit(self, sha256: str, base: str, tmp: Path) -> bool:
        """Put a tried patch in place of the whole file."""
        final = self.path(sha256, base)
        whole = self.storage.path(sha256)
        with self.lock():
            if not whole.is_file() or not self.storage.path(base).is_file() or self.find(base) \
                    or self.dependents(sha256):
                return False  # deleted in the meantime
            os.replace(tmp, final)
            _fsync_dir(final.parent)
            whole.unlink()
        return True

    def status(self) -> dict:
        patches = self.files()
        return {"packed_files": len(patches), "packed_bytes": sum(p.stat().st_size for *_, p in patches),
                "rebuilt_bytes": sum(p.stat().st_size for p in self.cache.glob("*"))}


class Packer:
    """Decides which files to pack, from the database. Only `alloy storage` commands use it, never the server."""

    def __init__(self, repo):
        self.repo = repo
        self.cfg = repo.cfg.packing
        self.packed: PackedFiles = repo.storage.packed

    def _survey(self) -> tuple[list[dict[int, list]], set[str]]:
        """(files by version for every raw package, SHA-256s that have to be whole files).

        Whole: the newest version, every version a channel points at, versions younger than `after_days`, and what the
        export tree or another kind of repository holds."""
        from . import export

        conn = self.repo.db.connect()
        pinned = {r["version_id"] for r in conn.execute("SELECT version_id FROM channels")}
        young = {r["id"] for r in conn.execute("SELECT id FROM versions WHERE julianday(created) > julianday('now') - ?",
                                               (self.cfg.after_days,))}
        exported = export.snapshot(conn, self.repo.cfg.export_repositories) if self.repo.cfg.export_dir else {}
        packages: dict[int, dict[int, list]] = {}
        for r in self.repo.deltas._assets(conn):
            packages.setdefault(r["pid"], {}).setdefault(r["vid"], []).append(r)
        whole = self.repo.blobs_of_other_formats(conn)
        for versions in packages.values():
            for vid, assets in versions.items():
                if vid == max(versions) or vid in pinned or vid in young or assets[0]["package"] in exported:
                    whole.update(a["sha256"] for a in assets)
        return list(packages.values()), whole

    def pack(self, on_result=None, max_seconds: float = 0) -> dict:
        """One pass over everything. Stops starting new files after `max_seconds`; the next run goes on."""
        stop = time.monotonic() + max_seconds if max_seconds else None
        done = {"packed": 0, "skipped": 0, "failed": 0, "unpacked": 0, "saved": 0, "out_of_time": False}
        self.packed.dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.packed.dir, 0o750)
        with self.repo.deltas.lock(wait=True):  # shared with `alloy delta build`: both need a lot of memory
            for leftover in self.packed.dir.glob("??/*.tmp"):
                leftover.unlink(missing_ok=True)
            self.packed.expire(self.cfg.keep_rebuilt_hours)
            packages, whole = self._survey()
            self._tidy(whole, done)
            for versions in packages:
                self._pack_package(versions, whole, done, stop, on_result)
            self._drop_unused_bases()
        return done

    def _tidy(self, whole: set[str], done: dict) -> None:
        """Undo what no longer holds: files that must be whole again, and bases whose version was deleted."""
        for sha, base, path in self.packed.files():
            if not self.repo.blob_in_use(sha):
                with self.packed.lock():
                    self.packed.forget(sha)
                continue
            if sha in whole or not self.repo.blob_in_use(base) or self.repo.storage.path(sha).is_file():
                try:
                    done["unpacked"] += self.packed.unpack(sha)
                except StorageUnavailable as e:
                    log.error("%s", e)
                    done["failed"] += 1
        for sha, base, path in self.packed.files("skip"):
            if not (self.repo.blob_in_use(sha) and self.repo.blob_in_use(base)) or \
                    path.read_text() != str(delta.BUILDER):
                path.unlink(missing_ok=True)

    def _drop_unused_bases(self) -> None:
        """Bases that outlived their version: remove those no patch needs any more."""
        for sha in self.packed.deleted_bases():
            if self.repo.blob_in_use(sha):  # published again
                self.packed.path(sha, "").with_name(sha + DELETED).unlink(missing_ok=True)
            else:
                self.repo._gc_blobs([sha])

    def _pack_package(self, versions: dict[int, list], whole: set[str], done: dict, stop, on_result) -> None:
        from .deltas import _predecessor

        order = sorted(versions, reverse=True)
        bases = {b for _, b, _ in self.packed.files()}
        stays = set(whole)      # files known not to be packed in this run, so patches may build on them
        for i, vid in enumerate(order):
            for a in versions[vid]:
                sha = a["sha256"]
                if sha in stays or self.packed.find(sha):
                    continue
                if sha in bases or not self.cfg.min_file_bytes <= a["size"] <= self.cfg.max_file_bytes:
                    stays.add(sha)
                    continue
                # A base already in use first, so few files stay whole; then the closest version.
                found = []
                for j, other in enumerate(order):
                    b = _predecessor(a, versions[other]) if other != vid else None
                    if b is not None and b["sha256"] != sha and b["size"] <= self.cfg.max_file_bytes and (
                            b["sha256"] in stays or b["sha256"] in bases):
                        found.append((b["sha256"] not in bases, abs(i - j), j, b))
                for _, _, _, b in sorted(found, key=lambda f: f[:3])[:BASES_TO_TRY]:
                    if self.packed.path(sha, b["sha256"], SKIP).exists():
                        continue
                    if stop and time.monotonic() > stop:
                        done["out_of_time"] = True
                        return
                    try:
                        if not self.repo.storage.may_pack(sha):
                            continue
                        size = self._pack_one(sha, b["sha256"])
                    except Exception:  # disk full, damaged file: the whole file is still there
                        log.exception("packing %s %s %s failed", a["package"], a["version"], a["name"])
                        done["failed"] += 1
                        continue
                    done["packed" if size else "skipped"] += 1
                    if on_result:
                        on_result(a, b, size)
                    if size:
                        done["saved"] += a["size"] - size
                        bases.add(b["sha256"])
                        break
                else:
                    stays.add(sha)

    def _read(self, sha256: str) -> bytes:
        data = self.repo.storage.path(sha256).read_bytes()
        if hashlib.sha256(data).hexdigest() != sha256:
            raise OSError(f"blob {sha256} is damaged")
        return data

    def _pack_one(self, sha256: str, base: str) -> int:
        """Replace one whole file by a patch. Returns the patch's size, or 0 if it isn't worth it."""
        skip = self.packed.path(sha256, base, SKIP)
        skip.parent.mkdir(exist_ok=True)
        # As in DeltaStore: if this process is killed for using too much memory, don't try the same pair forever.
        skip.write_text(str(delta.BUILDER))
        try:
            size = self._try(sha256, base)
        except BaseException:
            skip.unlink(missing_ok=True)
            raise
        if size:
            skip.unlink(missing_ok=True)
        return size

    def _try(self, sha256: str, base: str) -> int:
        target = self._read(sha256)
        try:
            body = delta.build(self._read(base), target, self.cfg.max_unpacked_bytes, self.cfg.level)
        except delta.DeltaError as e:
            log.info("not packing %s: %s", sha256, e)
            return 0
        if len(body) > len(target) * self.cfg.max_ratio:
            return 0
        size = len(body)
        fd, name = tempfile.mkstemp(dir=self.packed.path(sha256, base).parent, suffix=".tmp")
        tmp = Path(name)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(body)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o640)
            del body, target
            self.packed.run(sha256, tmp, self.repo.storage.path(base)).unlink()  # raises if it isn't the same file
            return size if self.packed.commit(sha256, base, tmp) else 0
        finally:
            tmp.unlink(missing_ok=True)

    def unpack_all(self, on_result=None) -> tuple[int, int]:
        """Make every packed file whole again. (done, failed)"""
        n = failed = 0
        if not self.packed.dir.is_dir():
            return 0, 0
        with self.repo.deltas.lock(wait=True):
            for sha, _, _ in self.packed.files():
                try:
                    n += self.packed.unpack(sha)
                    if on_result:
                        on_result(sha, None)
                except (StorageUnavailable, OSError) as e:
                    failed += 1
                    if on_result:
                        on_result(sha, str(e))
            self._drop_unused_bases()
        return n, failed

    def check(self, on_problem) -> tuple[int, int]:
        """Read every whole file and rebuild every packed one. (files checked, problems)"""
        n = bad = 0
        for p in self.repo.storage.local_files():
            try:
                ok = _sha256(p) == p.name
            except FileNotFoundError:  # packed or deleted just now
                continue
            n += 1
            if not ok:
                bad += 1
                on_problem(p.name, "the stored file is damaged")
        for sha, base, path in self.packed.files():
            n += 1
            try:
                self.packed.run(sha, path, self.repo.storage.path(base)).unlink()
            except StorageUnavailable as e:
                if path.exists():
                    bad += 1
                    on_problem(sha, str(e))
                else:
                    n -= 1
        return n, bad
