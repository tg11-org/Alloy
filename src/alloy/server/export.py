"""A read-only folder tree of public releases, for rsync/SFTP clients.

Off unless ``[export] dir`` is set in alloy.toml. Only packages in repositories named in
``[export] repositories`` that are also public are exported; nothing private, no blobs store, no database.

Layout::

    <dir>/current -> .gen-20261217T071500Z-3f2a      (swapped atomically on every change)
    <dir>/.gen-.../README.txt
    <dir>/.gen-.../<package>/versions/<version>/<asset>
    <dir>/.gen-.../<package>/versions/<version>/.SHA256SUMS      (sha256sum -c format)
    <dir>/.gen-.../<package>/versions/<version>/.alloy-release.json
    <dir>/.gen-.../<package>/<channel>/...           same files as the version the channel points at

Files are hard links to the content-addressed blobs (copies if the export lives on another filesystem), so an
export costs almost no disk. Each generation is complete and never changed after it is published: a client
whose session started on one generation sees only that generation, so a channel moving mid-transfer cannot mix
two releases. An SSH forced command should point at ``<dir>/current``; rrsync resolves it once per session.
Keep ``dir`` inside the data dir: under systemd's ReadWritePaths sandbox a hard link across two mounts fails.

Old generations are kept for ``keep_hours`` so transfers in flight can finish, except when a package leaves the
export (made private, deleted, repository removed from the list): then every old generation is removed at once.
The channel name ``versions`` is reserved and not exported.
"""

from __future__ import annotations

import datetime as dt
import errno
import hashlib
import json
import logging
import os
import shutil
from contextlib import contextmanager
from pathlib import Path

log = logging.getLogger("alloy.export")

CURRENT = "current"
GEN_PREFIX = ".gen-"
INFO = ".alloy-export.json"
RESERVED_CHANNELS = {"versions"}

README = """Alloy public releases, read-only.

  <package>/<channel>/            the release a channel points at (stable, testing, ...)
  <package>/versions/<version>/   every kept version

Each release folder has .SHA256SUMS (check with: sha256sum -c .SHA256SUMS) and .alloy-release.json.
To check a copy against Alloy's signed manifest as well:  alloyctl sync <package>@<version> <folder> --verify --dry-run
"""


def snapshot(conn, repositories: list[str]) -> dict:
    """What should be exported right now: {package: {"versions": {v: [assets]}, "channels": {ch: v}}}."""
    if not repositories:
        return {}
    marks = ",".join("?" * len(repositories))
    rows = conn.execute(
        f"SELECT p.id, p.name FROM packages p JOIN repositories r ON r.id=p.repository_id "
        f"WHERE r.visibility='public' AND r.format='raw' AND r.type='hosted' AND r.name IN ({marks}) ORDER BY p.name",
        list(repositories)).fetchall()
    out = {}
    for p in rows:
        versions = {}
        for v in conn.execute("SELECT id, version, created FROM versions WHERE package_id=? ORDER BY id", (p["id"],)):
            versions[v["version"]] = {
                "published": v["created"],
                "assets": [dict(a) for a in conn.execute(
                    "SELECT name, size, sha256 FROM assets WHERE version_id=? ORDER BY name", (v["id"],))],
            }
        channels = {c["name"]: c["version"] for c in conn.execute(
            "SELECT c.name, v.version FROM channels c JOIN versions v ON v.id=c.version_id WHERE c.package_id=? "
            "ORDER BY c.name", (p["id"],)) if c["name"] not in RESERVED_CHANNELS}
        out[p["name"]] = {"versions": versions, "channels": channels}
    return out


def fingerprint(snap: dict) -> str:
    return hashlib.sha256(json.dumps(snap, sort_keys=True).encode()).hexdigest()


def _link_or_copy(src: Path, dst: Path) -> None:
    try:
        os.link(src, dst)
    except OSError as e:
        if e.errno not in (errno.EXDEV, errno.EPERM, errno.EMLINK, errno.ENOTSUP):
            raise
        shutil.copyfile(src, dst)
        os.chmod(dst, 0o644)


def _write(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    os.chmod(path, 0o644)


def _safe(component: str) -> str:
    if not component or component.startswith(".") or "/" in component or "\\" in component or "\0" in component:
        raise ValueError(f"unsafe name in export: {component!r}")
    return component


def _mkdir(d: Path) -> Path:
    d.mkdir()
    os.chmod(d, 0o755)
    return d


def _release_dir(d: Path, package: str, version: str, info: dict, blob_path) -> None:
    _mkdir(d)
    for a in info["assets"]:
        _link_or_copy(blob_path(a["sha256"]), d / _safe(a["name"]))
    _write(d / ".SHA256SUMS", "".join(f"{a['sha256']}  {a['name']}\n" for a in info["assets"]))
    _write(d / ".alloy-release.json", json.dumps(
        {"package": package, "version": version, "published": info["published"], "assets": info["assets"]},
        indent=1, sort_keys=True) + "\n")


@contextmanager
def _lock(root: Path):
    root.mkdir(parents=True, exist_ok=True)
    f = open(root / ".lock", "w")
    try:
        try:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX)
        except ImportError:  # not on Windows servers; tests and dev only
            pass
        yield
    finally:
        f.close()


def current_info(root: Path) -> dict | None:
    try:
        return json.loads((root / CURRENT / INFO).read_text())
    except (OSError, ValueError):
        return None


def build(root: Path, snap: dict, blob_path, keep_hours: float = 6, force: bool = False) -> str | None:
    """Publish a new generation if `snap` differs from the current one. Returns its name, or None."""
    root = Path(root)
    with _lock(root):
        fp = fingerprint(snap)
        cur = current_info(root)
        if cur and cur.get("fingerprint") == fp and not force:
            return None
        now = dt.datetime.now(dt.timezone.utc)
        name = f"{GEN_PREFIX}{now.strftime('%Y%m%dT%H%M%S%fZ')}-{fp[:8]}"
        gen = root / name
        _mkdir(gen)
        try:
            for package, p in snap.items():
                pdir = _mkdir(gen / _safe(package))
                vdir = _mkdir(pdir / "versions")
                for version, info in p["versions"].items():
                    _release_dir(vdir / _safe(version), package, version, info, blob_path)
                for channel, version in p["channels"].items():
                    _release_dir(pdir / _safe(channel), package, version, p["versions"][version], blob_path)
            _write(gen / "README.txt", README)
            _write(gen / INFO, json.dumps({"fingerprint": fp, "built": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
                                           "packages": sorted(snap)}, indent=1) + "\n")
        except BaseException:
            shutil.rmtree(gen, ignore_errors=True)
            raise
        if cur and (root / CURRENT).is_symlink():
            try:  # the superseded generation's grace period starts now
                os.utime(root / os.readlink(root / CURRENT))
            except OSError:
                pass
        tmp = root / f".{CURRENT}.tmp"
        if tmp.is_symlink() or tmp.exists():
            tmp.unlink()
        os.symlink(name, tmp)
        os.replace(tmp, root / CURRENT)
        removed = bool(cur) and bool(set(cur.get("packages", [])) - set(snap))
        _gc(root, name, 0 if removed else keep_hours, now)
        return name


def _gc(root: Path, keep: str, keep_hours: float, now: dt.datetime) -> None:
    for entry in os.listdir(root):
        if not entry.startswith(GEN_PREFIX) or entry == keep:
            continue
        p = root / entry
        if p.is_symlink() or not p.is_dir():
            continue
        if keep_hours <= 0 or now.timestamp() - p.stat().st_mtime >= keep_hours * 3600:
            shutil.rmtree(p, ignore_errors=True)


def clear(root: Path) -> None:
    """Remove every generation and the `current` link (export switched off)."""
    root = Path(root)
    if not root.is_dir():
        return
    with _lock(root):
        if (root / CURRENT).is_symlink():
            (root / CURRENT).unlink()
        for entry in os.listdir(root):
            if entry.startswith(GEN_PREFIX):
                shutil.rmtree(root / entry, ignore_errors=True)
