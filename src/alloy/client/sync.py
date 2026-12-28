"""`alloyctl sync`: keep a local folder identical to one verified release.

    alloyctl sync example-pkg@stable ./example-pkg/ --dry-run
    alloyctl sync example-pkg@stable ./example-pkg/
    alloyctl sync example-pkg@1.2.3 ./example-pkg/ --verify --delete

How it works:

1. One signed manifest is fetched and verified (the same TUF chain as ``alloyctl pull``), and the channel
   is resolved to one immutable version up front. Every file then comes from that version's URL, so a channel
   that moves mid-sync can never give a folder half of one release and half of another.
2. The folder is compared with that release file by file: size first, then SHA-256. A small state file,
   ``.alloy-sync.json``, remembers what the last sync wrote (hash, size, modification time) so an untouched
   file is not hashed again; ``--verify`` hashes everything regardless.
3. Missing or different files are downloaded to a temporary name in the folder, checked against the signed
   size and SHA-256, and only then renamed into place. An interrupted sync leaves the old file or the new
   one, never a partial one, and the next run picks up where it stopped (whole files; there is no byte-range
   resume yet).
4. With ``--delete``, files the previous sync wrote that the new release no longer has are removed, but only
   if they still have the content Alloy wrote. Files Alloy never wrote are listed and left alone.

If the server offers patches (alloy.server.deltas) and the folder still holds the previous version of a file, under
any name, only the difference is downloaded and the file is rebuilt from it. The checks in step 3 are the same.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat as stmod
import sys
import tempfile
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable

from .. import metadata as md
from .api import Client, HTTPError
from .deltas import DeltaSource
from .trust import TrustError

STATE_NAME = ".alloy-sync.json"
STATE_VERSION = 1
TEMP_PREFIX = ".alloy-sync-"
TEMP_SUFFIX = ".part"

# What the server accepts as an asset name (service.ASSET_RE), repeated here so a server that sends anything
# else (a path, "..", a hidden file) is refused instead of written somewhere unexpected.
SAFE_NAME = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_ ()-]{0,199}$")
WINDOWS_RESERVED = {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}


class SyncError(md.MetadataError):
    pass


@dataclass
class Action:
    kind: str  # add | update | keep | delete | stale | extra
    name: str
    size: int = 0
    sha256: str = ""
    reason: str = ""
    downloaded: int = 0  # filled in by apply(): less than `size` for a file patched from an older one


@dataclass
class Plan:
    server: str
    package: str
    ref: str
    version: str
    dest: Path
    delete: bool
    actions: list[Action] = field(default_factory=list)

    def of(self, *kinds: str) -> list[Action]:
        return [a for a in self.actions if a.kind in kinds]

    @property
    def download_bytes(self) -> int:
        return sum(a.size for a in self.of("add", "update"))

    @property
    def downloaded_bytes(self) -> int:
        """What apply() really fetched."""
        return sum(a.downloaded for a in self.of("add", "update"))

    @property
    def changes(self) -> bool:
        return bool(self.of("add", "update", "delete"))


def check_name(name: str) -> str:
    if not isinstance(name, str) or not SAFE_NAME.match(name) or name in (".", "..") or Path(name).name != name:
        raise SyncError(f"refusing unsafe file name from the server: {name!r}")
    if sys.platform == "win32":
        if name.split(".")[0].upper() in WINDOWS_RESERVED or name.endswith((" ", ".")):
            raise SyncError(f"{name!r} cannot be written on Windows")
    return name


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def read_state(dest: Path) -> dict | None:
    p = dest / STATE_NAME
    try:
        if p.is_symlink() or not p.is_file():
            return None
        st = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(st, dict) or st.get("alloy_sync") != STATE_VERSION or not isinstance(st.get("files"), dict):
        return None
    return st


def _ours(entry: os.stat_result, recorded: dict | None) -> bool:
    """Whether a file still is exactly what the last sync wrote, judged by size and mtime."""
    return bool(recorded) and entry.st_size == recorded.get("size") and entry.st_mtime_ns == recorded.get("mtime_ns")


def plan(client: Client, package: str, ref: str, dest: Path | str, *, delete: bool = False,
         verify: bool = False) -> Plan:
    """Work out what a sync would do. Reads the folder, writes nothing."""
    dest = Path(dest)
    manifest = client.manifest(package)
    version = client.resolve(manifest, ref)
    assets = manifest["versions"][version]["assets"]
    p = Plan(client.server, package, ref, version, dest, delete)

    seen: dict[str, str] = {}
    for a in assets:
        name = check_name(a["name"])
        folded = name.casefold()
        if folded in seen:  # would be the same file on Windows and macOS
            raise SyncError(f"{seen[folded]!r} and {name!r} differ only in case; refusing to sync")
        seen[folded] = name

    if dest.exists() and not dest.is_dir():
        raise SyncError(f"{dest} exists and is not a folder")
    state = read_state(dest) if dest.is_dir() else None
    if state is not None and (state.get("package") != package or state.get("server", "").rstrip("/") != client.server):
        raise SyncError(f"{dest} is synced from {state.get('package')} on {state.get('server')}; "
                        f"pick another folder for {package}")
    recorded: dict = (state or {}).get("files", {})

    for a in assets:
        name, size, digest = a["name"], int(a["size"]), a["sha256"]
        target = dest / name
        try:
            st = os.lstat(target)
        except FileNotFoundError:
            p.actions.append(Action("add", name, size, digest))
            continue
        if stmod.S_ISDIR(st.st_mode):
            raise SyncError(f"{target} is a folder; the release has a file by that name")
        if stmod.S_ISLNK(st.st_mode) or not stmod.S_ISREG(st.st_mode):
            p.actions.append(Action("update", name, size, digest, "not a regular file (replaced, never followed)"))
            continue
        if st.st_size != size:
            p.actions.append(Action("update", name, size, digest, "size differs"))
            continue
        r = recorded.get(name)
        if not verify and r and r.get("sha256") == digest and _ours(st, r):
            p.actions.append(Action("keep", name, size, digest))
            continue
        if sha256_file(target) == digest:
            p.actions.append(Action("keep", name, size, digest))
        else:
            p.actions.append(Action("update", name, size, digest, "SHA-256 differs"))

    wanted = {a["name"] for a in assets}
    for name, r in sorted(recorded.items()):
        if name in wanted or not isinstance(r, dict):
            continue
        try:
            check_name(name)
            st = os.lstat(dest / name)
        except (SyncError, FileNotFoundError):
            continue
        if not stmod.S_ISREG(st.st_mode):
            p.actions.append(Action("extra", name, reason="no longer in the release, not a regular file: kept"))
        elif st.st_size == r.get("size") and (_ours(st, r) or sha256_file(dest / name) == r.get("sha256")):
            p.actions.append(Action("delete" if delete else "stale", name, st.st_size, r.get("sha256", ""),
                                    "no longer in the release"))
        else:
            p.actions.append(Action("extra", name, reason="no longer in the release, changed locally: kept"))

    if dest.is_dir():
        known = wanted | set(recorded) | {STATE_NAME}
        for entry in sorted(os.listdir(dest)):
            if entry not in known and not (entry.startswith(TEMP_PREFIX) and entry.endswith(TEMP_SUFFIX)):
                p.actions.append(Action("extra", entry, reason="not written by alloyctl sync: kept"))
    return p


class _Counting:
    def __init__(self, f, on_bytes: Callable[[int], None] | None):
        self.f, self.on_bytes = f, on_bytes

    def write(self, b) -> int:
        n = self.f.write(b)
        if self.on_bytes:
            self.on_bytes(len(b))
        return n


def _file_mode() -> int:
    umask = os.umask(0)
    os.umask(umask)
    return 0o666 & ~umask


def apply(client: Client, p: Plan, on_event: Callable[[str, Action, int], None] | None = None, *,
          bases: Iterable[Path | str] = (), delta: bool = True) -> Plan:
    """Carry out a plan. Older copies to patch from are looked for in the folder and in `bases`. `on_event(kind, action, n)` gets "start", "bytes" (n new bytes),
    "restart" (the whole file is being downloaded: count from zero) and "done"."""
    def emit(kind, a, n=0):
        if on_event:
            on_event(kind, a, n)

    dest = p.dest
    dest.mkdir(parents=True, exist_ok=True)
    for entry in os.listdir(dest):  # leftovers of an interrupted run
        if entry.startswith(TEMP_PREFIX) and entry.endswith(TEMP_SUFFIX):
            try:
                if (dest / entry).is_file() and not (dest / entry).is_symlink():
                    os.unlink(dest / entry)
            except OSError:
                pass
    mode = _file_mode()
    files: dict[str, dict] = {}
    source = DeltaSource(client, p.package, p.version, [dest, *bases]) if delta else None
    for a in p.of("add", "update"):
        emit("start", a)
        fd, tmp = tempfile.mkstemp(dir=dest, prefix=TEMP_PREFIX, suffix=TEMP_SUFFIX)
        try:
            os.close(fd)
            got = source.fetch({"name": a.name, "size": a.size, "sha256": a.sha256}, Path(tmp),
                               lambda n, a=a: emit("bytes", a, n)) if source else None
            if got is None:
                emit("restart", a)
                with open(tmp, "wb") as f:
                    status = client.download_file(
                        f"/files/{urllib.parse.quote(p.package)}/{urllib.parse.quote(p.version)}/{urllib.parse.quote(a.name)}",
                        _Counting(f, lambda n, a=a: emit("bytes", a, n)))
                if status != 200:
                    raise HTTPError(status, f"download of {a.name} failed")
                got = a.size
            a.downloaded = got
            if os.path.getsize(tmp) != a.size or sha256_file(Path(tmp)) != a.sha256:
                raise TrustError(f"{a.name}: size or SHA-256 does not match the signed manifest")
            os.chmod(tmp, mode)
            os.replace(tmp, dest / a.name)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        emit("done", a)
    for a in p.of("delete"):
        emit("start", a)
        os.unlink(dest / a.name)
        emit("done", a)
    for a in p.of("add", "update", "keep"):
        st = os.lstat(dest / a.name)
        files[a.name] = {"sha256": a.sha256, "size": a.size, "mtime_ns": st.st_mtime_ns}
    # Files the release dropped but --delete was not given stay ours, so a later --delete can remove them.
    old = (read_state(dest) or {}).get("files", {})
    for a in p.of("stale"):
        if a.name in old:
            files[a.name] = old[a.name]
    state = {"alloy_sync": STATE_VERSION, "server": p.server, "package": p.package, "ref": p.ref,
             "version": p.version, "synced": md.iso(md.utcnow()), "files": files}
    fd, tmp = tempfile.mkstemp(dir=dest, prefix=TEMP_PREFIX, suffix=TEMP_SUFFIX)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=1, sort_keys=True)
        f.write("\n")
    os.chmod(tmp, mode)
    os.replace(tmp, dest / STATE_NAME)
    return p


def sync(client: Client, package: str, ref: str, dest: Path | str, *, delete: bool = False, verify: bool = False,
         dry_run: bool = False, on_event=None, bases: Iterable[Path | str] = (), delta: bool = True) -> Plan:
    p = plan(client, package, ref, dest, delete=delete, verify=verify)
    return p if dry_run else apply(client, p, on_event, bases=bases, delta=delta)
