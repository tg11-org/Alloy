"""apt repositories: hosted (Alloy builds and signs the indexes) and proxy (cached upstream mirror).

URL layout, the same for both kinds, so a later group repository can sit at the same place:

    /apt/<repo>/dists/<dist>/InRelease | Release | Release.gpg | <component>/binary-<arch>/Packages[.gz]
    /apt/<repo>/pool/<component>/<prefix>/<source>/<package>_<version>_<arch>.deb
    /apt/keys/alloy.asc                     the OpenPGP key hosted repositories are signed with

Proxy repositories pass the upstream signatures through untouched: apt still checks them against the
distribution's own keyring, so a cache or Alloy itself cannot slip in a modified package.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import gzip
import hashlib
import io
import json
import logging
import os
import re
import tarfile
from dataclasses import dataclass
from pathlib import Path

from .. import metadata as md
from ..openpgp import SigningKey, armored_keyring, clearsign, detached
from .auth import Principal
from .contentguard import passive_type
from .room import Incoming, content_length
from .service import AlloyError, Conflict, Forbidden, NotFound, NotReady, Upload, check_name
from .traffic import FromUpstream

log = logging.getLogger("alloy.apt")

DIST_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
COMPONENT_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
PKG_RE = re.compile(r"^[a-z0-9][a-z0-9+.-]{0,99}$")
DEB_VERSION_RE = re.compile(r"^([0-9]+:)?[0-9A-Za-z][0-9A-Za-z.+~-]{0,99}$")
ARCH_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
DEFAULT_ARCHES = ("amd64", "arm64")
PPA_RE = re.compile(r"^ppa:([a-z0-9][a-z0-9.-]{0,63})/([a-z0-9][a-z0-9.-]{0,63})$")
PPA_HOST = "https://ppa.launchpadcontent.net"
LAUNCHPAD_API = "https://api.launchpad.net/1.0"
KEYSERVER = "https://keyserver.ubuntu.com"
MAX_CONTROL_BYTES = 16 * 1024 * 1024
APT_KEY_UID = "Alloy apt signing key (alloy.tg11.org)"
MAKE_ROOM = 64 * 1024**2   # how much the proxies' caches give up at once while the disk is short of space
_DAYS = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")
_MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")


def rfc2822(t: dt.datetime) -> str:
    t = t.astimezone(dt.timezone.utc)
    return f"{_DAYS[t.weekday()]}, {t.day:02d} {_MONTHS[t.month - 1]} {t.year} {t:%H:%M:%S} UTC"


# --- .deb and deb822 -------------------------------------------------------------------------

class BadPackage(AlloyError):
    pass


def parse_deb822(text: str) -> list[tuple[str, str]]:
    """One paragraph -> ordered (field, value) pairs; continuation lines stay in the value."""
    fields: list[list[str]] = []
    for line in text.strip("\n").split("\n"):
        if not line.strip():
            break
        if line[0] in " \t":
            if not fields:
                raise BadPackage("control file starts with a continuation line")
            fields[-1][1] += "\n" + line
        else:
            name, sep, value = line.partition(":")
            if not sep or not re.match(r"^[A-Za-z0-9][A-Za-z0-9-]*$", name):
                raise BadPackage(f"bad control line: {line[:60]!r}")
            if name.lower() in {k.lower() for k, _ in fields}:
                raise BadPackage(f"control field {name} is there twice")
            fields.append([name, value.strip()])
    return [(k, v) for k, v in fields]


def deb_control(path: Path) -> str:
    """Read the `control` file out of a .deb (an ar archive holding control.tar.{gz,xz,zst})."""
    with open(path, "rb") as f:
        if f.read(8) != b"!<arch>\n":
            raise BadPackage("not a .deb (no ar header)")
        while True:
            hdr = f.read(60)
            if len(hdr) < 60:
                raise BadPackage("no control.tar member in .deb")
            if hdr[58:60] != b"`\n":
                raise BadPackage("corrupt ar header")
            name = hdr[:16].decode("ascii", "replace").strip().rstrip("/")
            size = int(hdr[48:58].decode().strip() or 0)
            if name.startswith("control.tar"):
                if size > MAX_CONTROL_BYTES:
                    raise BadPackage("control.tar is too large")
                data = f.read(size)
                break
            f.seek(size + (size & 1), os.SEEK_CUR)
    if name.endswith(".zst"):
        try:
            import zstandard
        except ImportError:  # pragma: no cover
            raise BadPackage("this .deb uses zstd; install the `zstandard` package on the server") from None
        data = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(data)).read(MAX_CONTROL_BYTES + 1)
    elif not (name.endswith((".gz", ".xz")) or name == "control.tar"):
        raise BadPackage(f"unsupported member {name}")
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tar:
            for m in tar.getmembers():
                if m.isfile() and m.name in ("control", "./control"):
                    raw = tar.extractfile(m).read(1 << 20)
                    return raw.decode("utf-8")
    except (tarfile.TarError, EOFError, UnicodeDecodeError, OSError) as e:
        raise BadPackage(f"cannot read control.tar: {e}") from None
    raise BadPackage("no control file in control.tar")


@dataclass
class DebInfo:
    package: str
    version: str
    architecture: str
    source: str
    fields: list[tuple[str, str]]

    @classmethod
    def from_control(cls, text: str) -> "DebInfo":
        fields = [(k, v) for k, v in parse_deb822(text)
                  if k.lower() not in ("filename", "size", "md5sum", "sha1", "sha256", "sha512")]
        get = {k.lower(): v for k, v in fields}
        pkg, ver, arch = get.get("package", ""), get.get("version", ""), get.get("architecture", "")
        if not PKG_RE.match(pkg):
            raise BadPackage(f"bad Package: {pkg!r}")
        if not DEB_VERSION_RE.match(ver):
            raise BadPackage(f"bad Version: {ver!r}")
        if not ARCH_RE.match(arch):
            raise BadPackage(f"bad Architecture: {arch!r}")
        source = (get.get("source") or pkg).split()[0]
        if not PKG_RE.match(source):
            raise BadPackage(f"bad Source: {source!r}")
        return cls(pkg, ver, arch, source, fields)

    def pool_path(self, component: str) -> str:
        prefix = self.source[:4] if self.source.startswith("lib") and len(self.source) > 3 else self.source[0]
        upstream = self.version.split(":", 1)[-1]
        return f"pool/{component}/{prefix}/{self.source}/{self.package}_{upstream}_{self.architecture}.deb"

    def control_text(self) -> str:
        out = []
        for k, v in self.fields:
            out.append(f"{k}: {v}" if not v.startswith("\n") else f"{k}:{v}")
        return "\n".join(out)


# --- hosted ----------------------------------------------------------------------------------

class AptService:
    """apt hosted repositories. Synchronous, shares the Repository's database and blob store."""

    def __init__(self, repo):
        self.repo = repo
        self.cfg = repo.cfg
        self._keys: list[SigningKey] | None = None
        self._keys_state: tuple = ()

    # keys
    #
    # apt.key is the primary key. Extra keys being rolled in sit in apt.d/<FINGERPRINT>.key. Every
    # active key signs every InRelease/Release.gpg, so clients that hold any one of them keep working
    # through a rollover (see docs/keys.md, "Upgrading keys without locking anyone out").
    @property
    def key_path(self) -> Path:
        return self.cfg.key_dir / "apt.key"

    @property
    def extra_dir(self) -> Path:
        return self.cfg.key_dir / "apt.d"

    def _key_files(self) -> list[Path]:
        files = [self.key_path] if self.key_path.exists() else []
        if self.extra_dir.is_dir():
            files += sorted(self.extra_dir.glob("*.key"))
        return files

    def signing_keys(self) -> list[SigningKey]:
        """Active keys, primary first. Re-read when the files change, so `alloy keys add-apt` run from
        the shell takes effect in the running server without a restart."""
        files = self._key_files()
        state = tuple((str(p), p.stat().st_mtime_ns) for p in files)
        if self._keys is None or state != self._keys_state:
            keys: list[SigningKey] = []
            for p in files:
                k = SigningKey.load(p)
                if all(k.fingerprint != o.fingerprint for o in keys):
                    keys.append(k)
            self._keys, self._keys_state = keys, state
        return self._keys

    def signing_key_or_none(self) -> SigningKey | None:
        keys = self.signing_keys()
        return keys[0] if keys else None

    def signing_key(self) -> SigningKey:
        k = self.signing_key_or_none()
        if k is None:
            raise NotReady(f"no apt signing key at {self.key_path}; run `alloy keys generate-apt`")
        return k

    def _keys_changed(self) -> None:
        self._keys = None
        keys = self.signing_keys()
        if keys:
            (self.cfg.key_dir / "apt.asc").write_text(armored_keyring(keys))
        # Everything already published must now carry the new set of signatures.
        self.resign_if_needed(force=True)

    def generate_key(self, uid: str = APT_KEY_UID, force: bool = False, extra_entropy: bytes | None = None) -> SigningKey:
        """First key, or (force) replace the primary key outright. For a rollover use add_key()."""
        self.cfg.key_dir.mkdir(parents=True, exist_ok=True)
        if self.key_path.exists():
            if not force:
                raise Conflict(f"{self.key_path} exists; use `alloy keys add-apt` to roll in a new key "
                               "without cutting off clients, or --force to replace it at once")
            self.key_path.rename(self.key_path.with_suffix(f".key.old-{md.utcnow():%Y%m%d%H%M%S}"))
        k = SigningKey.generate(uid, extra_entropy)
        k.save(self.key_path)
        self._keys_changed()
        return k

    def add_key(self, uid: str = APT_KEY_UID, extra_entropy: bytes | None = None) -> SigningKey:
        """Start signing with an extra key alongside the current ones (step 1 of a rollover)."""
        if not self.signing_keys():
            return self.generate_key(uid, extra_entropy=extra_entropy)
        self.extra_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.extra_dir, 0o700)
        k = SigningKey.generate(uid, extra_entropy)
        k.save(self.extra_dir / f"{k.fingerprint}.key")
        (self.extra_dir / f"{k.fingerprint}.asc").write_text(k.armored_certificate())
        self._keys_changed()
        return k

    def _find(self, fingerprint: str) -> tuple[SigningKey, Path]:
        fpr = fingerprint.replace(" ", "").upper()
        for k in self.signing_keys():
            if k.fingerprint == fpr or (len(fpr) >= 16 and k.fingerprint.endswith(fpr)):
                p = self.key_path if (self.key_path.exists() and SigningKey.load(self.key_path).fingerprint
                                      == k.fingerprint) else self.extra_dir / f"{k.fingerprint}.key"
                return k, p
        raise NotFound(f"no active apt key {fingerprint}")

    def retire_key(self, fingerprint: str) -> SigningKey:
        """Stop signing with a key (last step of a rollover). The key file is kept under apt.d/retired/."""
        k, path = self._find(fingerprint)
        keys = self.signing_keys()
        rest = [o for o in keys if o.fingerprint != k.fingerprint]
        if not rest:
            raise Conflict("that is the only apt signing key; add its successor first (`alloy keys add-apt`)")
        root = self.repo.current_root()
        certified = set(((root or {}).get("signed", {}).get("openpgp") or {}).get("apt") or [])
        if root is not None and certified and not any(o.fingerprint in certified for o in rest):
            raise Conflict("no remaining key is certified by the current root; import a root that "
                           "certifies the new key before retiring the old one")
        retired = self.extra_dir / "retired"
        retired.mkdir(parents=True, exist_ok=True)
        os.chmod(self.extra_dir, 0o700)
        path.rename(retired / f"{k.fingerprint}.key")
        if path == self.key_path:
            # Promote the next key to primary so apt.key always exists.
            nxt = rest[0]
            src = self.extra_dir / f"{nxt.fingerprint}.key"
            src.rename(self.key_path)
            (self.extra_dir / f"{nxt.fingerprint}.asc").unlink(missing_ok=True)
        else:
            (self.extra_dir / f"{k.fingerprint}.asc").unlink(missing_ok=True)
        self._keys_changed()
        return k

    # repositories
    def _hosted(self, conn, name: str):
        r = conn.execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
        if r is None or r["format"] != "apt":
            raise NotFound(f"no apt repository {name}")
        if r["type"] != "hosted":
            raise AlloyError(f"{name} is a {r['type']} repository; upload to a hosted one")
        return r

    def upload(self, who: Principal, repo_name: str, dist: str, component: str, uploads: list[Upload],
               ip: str | None = None) -> list[dict]:
        check_name("distribution", dist, DIST_RE)
        check_name("component", component, COMPONENT_RE)
        if not uploads:
            raise AlloyError("no .deb files given")
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
        if not who.may_use_repo(r["id"], "publish"):
            raise Forbidden(f"token may not upload to {repo_name}")
        self.signing_key()

        stored = []
        try:
            for u in uploads:
                digest, size = self.repo.storage.put(u.stream, self.cfg.max_upload_bytes)
                stored.append((u.name, digest, size))
            parsed = []
            for name, digest, size in stored:
                path = self.repo.storage.path(digest)
                try:
                    info = DebInfo.from_control(deb_control(path))
                except BadPackage as e:
                    raise BadPackage(f"{name}: {e}") from None
                if not who.allows("publish", info.package):
                    raise Forbidden(f"token may not publish {info.package}")
                h = hashlib.md5(usedforsecurity=False)
                with open(path, "rb") as f:
                    while chunk := f.read(1 << 20):
                        h.update(chunk)
                parsed.append((info, digest, size, h.hexdigest()))

            results = []
            now = md.iso(md.utcnow())
            with self.repo.db.connect() as conn:
                r = self._hosted(conn, repo_name)
                for info, digest, size, md5 in parsed:
                    pool = info.pool_path(component)
                    ref = f"{info.package}={info.version} [{info.architecture}]"
                    same = conn.execute(
                        "SELECT sha256 FROM apt_packages WHERE repository_id=? AND dist=? AND component=? AND package=?"
                        " AND version=? AND architecture=?",
                        (r["id"], dist, component, info.package, info.version, info.architecture)).fetchone()
                    if same is not None:
                        if same["sha256"] != digest:
                            raise Conflict(f"{ref} is already in {dist}/{component} with different contents; "
                                           "bump the version")
                        results.append({"package": info.package, "version": info.version,
                                        "architecture": info.architecture, "filename": pool, "sha256": digest,
                                        "status": "unchanged"})
                        continue
                    other = conn.execute("SELECT sha256 FROM apt_packages WHERE repository_id=? AND filename=?",
                                         (r["id"], pool)).fetchone()
                    if other is not None and other["sha256"] != digest:
                        raise Conflict(f"{pool} already exists in {repo_name} with different contents; "
                                       "the same version must be the same file in every distribution")
                    conn.execute(
                        "INSERT INTO apt_packages (repository_id, dist, component, package, version, architecture,"
                        " filename, size, sha256, md5, control, uploaded, uploaded_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (r["id"], dist, component, info.package, info.version, info.architecture, pool, size,
                         digest, md5, info.control_text(), now, who.actor))
                    self.repo.audit(conn, who.actor, "apt.upload", f"{repo_name}/{dist}/{component}: {ref}",
                                    {"sha256": digest, "size": size, "filename": pool}, ip)
                    results.append({"package": info.package, "version": info.version,
                                    "architecture": info.architecture, "filename": pool, "sha256": digest,
                                    "status": "added", "size": size})
                added: dict[tuple[str, str], list[dict]] = {}
                for x in results:
                    if x["status"] == "added":
                        added.setdefault((x["package"], x["version"]), []).append(x)
                for (pkg, ver), xs in added.items():
                    self.repo.emit(conn, r, "publish", pkg, ver, who.actor, dist=dist, component=component,
                                   architectures=sorted({x["architecture"] for x in xs}),
                                   files=[{"name": x["filename"].rsplit("/", 1)[-1], "sha256": x["sha256"],
                                           "size": x.pop("size")} for x in xs])
                for x in results:
                    x.pop("size", None)
                self._generate(conn, r, dist)
            return results
        finally:
            self.repo._gc_blobs([d for _, d, _ in stored])

    def remove(self, who: Principal, repo_name: str, dist: str, package: str, version: str | None = None,
               architecture: str | None = None, ip: str | None = None) -> int:
        if not who.allows("delete", package):
            raise Forbidden(f"token may not delete {package}")
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
            if not who.may_use_repo(r["id"], "delete"):
                raise Forbidden(f"token may not delete from {repo_name}")
            q = "SELECT id, sha256, version, architecture, component FROM apt_packages WHERE repository_id=? AND dist=? AND package=?"
            args: list = [r["id"], dist, package]
            if version:
                q += " AND version=?"
                args.append(version)
            if architecture:
                q += " AND architecture=?"
                args.append(architecture)
            rows = conn.execute(q, args).fetchall()
            if not rows:
                raise NotFound(f"{package} {version or ''} is not in {repo_name}/{dist}")
            for row in rows:
                conn.execute("DELETE FROM apt_packages WHERE id=?", (row["id"],))
                self.repo.audit(conn, who.actor, "apt.remove",
                                f"{repo_name}/{dist}/{row['component']}: {package}={row['version']} [{row['architecture']}]",
                                {}, ip)
            for ver in sorted({row["version"] for row in rows}):
                self.repo.emit(conn, r, "delete", package, ver, who.actor, dist=dist,
                               architectures=sorted({x["architecture"] for x in rows if x["version"] == ver}))
            self._generate(conn, r, dist)
        self.repo._gc_blobs([row["sha256"] for row in rows])
        return len(rows)

    def copy(self, who: Principal, repo_name: str, src: str, dest: str, package: str, version: str,
             ip: str | None = None) -> int:
        """Promote: put the exact same .deb(s) of `package=version` from `src` into `dest`."""
        check_name("distribution", dest, DIST_RE)
        if not who.allows("promote", package):
            raise Forbidden(f"token may not promote {package}")
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
            if not who.may_use_repo(r["id"], "promote"):
                raise Forbidden(f"token may not promote in {repo_name}")
            rows = conn.execute("SELECT * FROM apt_packages WHERE repository_id=? AND dist=? AND package=? AND version=?",
                                (r["id"], src, package, version)).fetchall()
            if not rows:
                raise NotFound(f"{package}={version} is not in {repo_name}/{src}")
            n = 0
            for row in rows:
                if conn.execute("SELECT 1 FROM apt_packages WHERE repository_id=? AND dist=? AND component=? AND package=?"
                                " AND version=? AND architecture=?", (r["id"], dest, row["component"], package, version,
                                                                    row["architecture"])).fetchone():
                    continue
                conn.execute(
                    "INSERT INTO apt_packages (repository_id, dist, component, package, version, architecture,"
                    " filename, size, sha256, md5, control, uploaded, uploaded_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (r["id"], dest, row["component"], package, version, row["architecture"], row["filename"],
                     row["size"], row["sha256"], row["md5"], row["control"], md.iso(md.utcnow()), who.actor))
                n += 1
            self.repo.audit(conn, who.actor, "apt.copy", f"{repo_name}: {package}={version} {src} -> {dest}",
                            {"copied": n}, ip)
            if n:
                self.repo.emit(conn, r, "promote", package, version, who.actor, dist=src, to=dest, channel=dest)
            self._generate(conn, r, dest)
        return n

    # index generation
    def _generate(self, conn, r, dist: str) -> None:
        keys = self.signing_keys()
        if not keys:
            self.signing_key()  # raises NotReady
        cfg = json.loads(r["config"] or "{}")
        default_desc = f"Alloy hosted apt repository {r['name']}"
        rows = conn.execute(
            "SELECT * FROM apt_packages WHERE repository_id=? AND dist=? ORDER BY package, id",
            (r["id"], dist)).fetchall()
        components = sorted({row["component"] for row in rows}) or ["main"]
        arches = sorted(set(cfg.get("architectures") or DEFAULT_ARCHES)
                        | {row["architecture"] for row in rows if row["architecture"] != "all"})
        files: dict[str, bytes] = {}
        for comp in components:
            for arch in arches:
                stanzas = []
                for row in rows:
                    if row["component"] == comp and row["architecture"] in (arch, "all"):
                        stanzas.append(row["control"] + f"\nFilename: {row['filename']}\nSize: {row['size']}"
                                       f"\nMD5sum: {row['md5']}\nSHA256: {row['sha256']}\n")
                body = "\n".join(stanzas).encode()
                base = f"{comp}/binary-{arch}/Packages"
                files[base] = body
                files[base + ".gz"] = gzip.compress(body, mtime=0)
                files[f"{comp}/binary-{arch}/Release"] = (
                    f"Archive: {dist}\nComponent: {comp}\nOrigin: {cfg.get('origin', 'TG11')}\n"
                    f"Label: {cfg.get('label', 'Alloy')}\nArchitecture: {arch}\n").encode()
        now = md.utcnow()
        valid = now + dt.timedelta(seconds=self.cfg.apt_release_lifetime)
        head = [
            f"Origin: {cfg.get('origin', 'TG11')}",
            f"Label: {cfg.get('label', 'Alloy')}",
            f"Suite: {dist}",
            f"Codename: {dist}",
            f"Date: {rfc2822(now)}",
            f"Valid-Until: {rfc2822(valid)}",
            f"Architectures: {' '.join(arches)}",
            f"Components: {' '.join(components)}",
            f"Description: {cfg.get('description', default_desc)}",
        ]
        md5s, shas = ["MD5Sum:"], ["SHA256:"]
        for path in sorted(files):
            b = files[path]
            md5s.append(f" {hashlib.md5(b, usedforsecurity=False).hexdigest()} {len(b):>16} {path}")
            shas.append(f" {hashlib.sha256(b).hexdigest()} {len(b):>16} {path}")
        release = "\n".join(head + md5s + shas) + "\n"
        files["Release"] = release.encode()
        files["Release.gpg"] = detached(release.encode(), keys).encode()
        files["InRelease"] = clearsign(release, keys).encode()

        conn.execute("DELETE FROM apt_files WHERE repository_id=? AND dist=?", (r["id"], dist))
        conn.executemany("INSERT INTO apt_files (repository_id, dist, path, body) VALUES (?,?,?,?)",
                         [(r["id"], dist, p, b) for p, b in files.items()])
        conn.execute(
            "INSERT INTO apt_dists (repository_id, dist, valid_until, generated) VALUES (?,?,?,?) "
            "ON CONFLICT(repository_id, dist) DO UPDATE SET valid_until=excluded.valid_until, generated=excluded.generated",
            (r["id"], dist, md.iso(valid), md.iso(now)))

    def resign_if_needed(self, force: bool = False) -> list[str]:
        if self.signing_key_or_none() is None:
            return []
        done = []
        now = md.utcnow()
        half = dt.timedelta(seconds=self.cfg.apt_release_lifetime / 2)
        with self.repo.db.connect() as conn:
            for d in conn.execute(
                "SELECT d.dist, d.valid_until, r.* FROM apt_dists d JOIN repositories r ON r.id=d.repository_id"
            ).fetchall():
                if force or md.parse_iso(d["valid_until"]) - now < half:
                    self._generate(conn, d, d["dist"])
                    done.append(f"apt:{d['name']}/{d['dist']}")
        return done

    # reads
    def dist_file(self, repo_id: int, dist: str, path: str) -> bytes | None:
        row = self.repo.db.connect().execute(
            "SELECT body FROM apt_files WHERE repository_id=? AND dist=? AND path=?", (repo_id, dist, path)).fetchone()
        return bytes(row["body"]) if row else None

    def pool_file(self, repo_id: int, filename: str) -> tuple[dict, Path] | None:
        row = self.repo.db.connect().execute(
            "SELECT package, sha256, size FROM apt_packages WHERE repository_id=? AND filename=? LIMIT 1",
            (repo_id, filename)).fetchone()
        if row is None:
            return None
        return dict(row), self.repo.storage.path(row["sha256"])

    def dists(self, repo_id: int) -> list[dict]:
        conn = self.repo.db.connect()
        out = []
        for d in conn.execute("SELECT dist, generated FROM apt_dists WHERE repository_id=? ORDER BY dist", (repo_id,)):
            pk = conn.execute(
                "SELECT package, version, architecture, component, uploaded FROM apt_packages "
                "WHERE repository_id=? AND dist=? ORDER BY package, id", (repo_id, d["dist"])).fetchall()
            out.append({"dist": d["dist"], "generated": d["generated"], "packages": [dict(p) for p in pk]})
        return out


# --- proxy -----------------------------------------------------------------------------------

_SEG = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~=-]*$")


def classify(path: str) -> str | None:
    """'immutable' (pool files, by-hash indexes), 'mutable' (other dists/ files) or None (refused)."""
    parts = path.split("/")
    if len(parts) < 2 or parts[0] not in ("dists", "pool") or not all(_SEG.match(p) for p in parts):
        return None
    if parts[0] == "pool" or "by-hash" in parts:
        return "immutable"
    return "mutable"


def package_in_path(path: str) -> str | None:
    """The package a repository path is a file of, None for an index. Pool files are named <package>_<version>...,
    and so are packages that some repositories keep under dists/."""
    name = path.rsplit("/", 1)[-1]
    if path.startswith("dists/") and not name.endswith((".deb", ".udeb", ".ddeb", ".dsc")):
        return None
    return name.partition("_")[0]


def cached_path(cfg, fmt: str, name: str, path: str) -> Path:
    """Where a proxy repository of format `fmt` keeps the cached file for `path`."""
    if fmt == "hf":
        from .hf import cache_file

        return cache_file(cfg.cache_dir / "hf", name, path)
    return cfg.cache_dir / fmt / name / path


class AptProxy:
    """Pull-through cache in front of an upstream Debian/Ubuntu mirror."""

    def __init__(self, repo, transport=None):
        self.repo = repo
        self.cfg = repo.cfg
        self.root = self.cfg.cache_dir / "apt"
        self._transport = transport
        self._client = None
        self._prune_lock = asyncio.Lock()

    def client(self):
        if self._client is None:
            import httpx

            from .. import __version__
            from .netguard import upstream_client

            self._client = upstream_client(
                self.cfg, self._transport, follow_redirects=True,
                timeout=httpx.Timeout(30.0, read=120.0),
                headers={"User-Agent": f"Alloy/{__version__} (apt proxy)", "Accept-Encoding": "identity"},
            )
        return self._client

    async def close(self):
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def local_path(self, r, path: str) -> Path:
        return cached_path(self.cfg, r["format"], r["name"], path)

    def _row(self, r, path):
        return self.repo.db.connect().execute(
            "SELECT * FROM proxy_cache WHERE repository_id=? AND path=?", (r["id"], path)).fetchone()

    def _touch(self, r, path, row) -> None:
        now = md.utcnow()
        if row is not None and now - md.parse_iso(row["last_access"]) < dt.timedelta(hours=1):
            return
        with self.repo.db.connect() as conn:
            conn.execute("UPDATE proxy_cache SET last_access=? WHERE repository_id=? AND path=?",
                         (md.iso(now), r["id"], path))

    async def get(self, r, path: str, url: str | None = None, kind: str | None = None, media_type: str | None = None):
        """A FileResponse from the cache, or a StreamingResponse that fills the cache as it goes.

        Other proxies (snap) reuse this for their big files by passing the upstream `url` and `kind`."""
        from fastapi.responses import FileResponse, StreamingResponse
        import httpx

        kind = kind or classify(path)
        if kind is None:
            raise NotFound("not an apt repository path")
        cfg = json.loads(r["config"] or "{}")
        ttl = int(cfg.get("metadata_ttl", self.cfg.proxy_metadata_ttl))
        local = self.local_path(r, path)
        row = self._row(r, path)
        have = row is not None and local.is_file()

        def serve_local(note: str = "hit"):
            self._touch(r, path, row)
            return FileResponse(local, media_type=passive_type(media_type or row["content_type"]),
                                headers={"X-Alloy-Cache": note})

        if have and (kind == "immutable" or
                     (md.utcnow() - md.parse_iso(row["fetched"])).total_seconds() < ttl):
            return serve_local()

        headers = {}
        if have and kind == "mutable":
            if row["etag"]:
                headers["If-None-Match"] = row["etag"]
            if row["last_modified"]:
                headers["If-Modified-Since"] = row["last_modified"]
        url = url or f"{cfg['upstream']}/{path}"
        client = self.client()
        try:
            resp = await client.send(client.build_request("GET", url, headers=headers), stream=True)
        except httpx.HTTPError as e:
            if have:
                log.warning("upstream %s failed (%s); serving stale copy", url, e)
                return serve_local("stale")
            raise UpstreamError(f"upstream unreachable: {e.__class__.__name__}") from None

        if resp.status_code == 304 and have:
            await resp.aclose()
            with self.repo.db.connect() as conn:
                conn.execute("UPDATE proxy_cache SET fetched=? WHERE repository_id=? AND path=?",
                             (md.iso(md.utcnow()), r["id"], path))
            return serve_local("revalidated")
        if resp.status_code in (404, 410):
            await resp.aclose()
            raise NotFound(f"upstream has no {path}")
        if resp.status_code != 200:
            await resp.aclose()
            if have:
                log.warning("upstream %s answered %s; serving stale copy", url, resp.status_code)
                return serve_local("stale")
            raise UpstreamError(f"upstream answered HTTP {resp.status_code}")

        out_headers = {"X-Alloy-Cache": "miss"}
        if resp.headers.get("content-length"):
            out_headers["Content-Length"] = resp.headers["content-length"]
        ctype = passive_type(media_type or resp.headers.get("content-type"))
        limit = int(cfg.get("max_file_bytes", 0)) or self.cfg.proxy_max_file_bytes
        return StreamingResponse(self._tee(r, path, resp, ctype, limit), media_type=ctype, headers=out_headers)

    async def _tee(self, r, path: str, resp, ctype: str, limit: int):
        """Stream upstream bytes to the client while writing them to the cache; keep only complete files up to `limit`."""
        tmpdir = self.root / ".tmp"
        tmpdir.mkdir(parents=True, exist_ok=True)
        copy = Incoming(self.repo.room, tmpdir, content_length(resp.headers), limit)
        size = 0
        try:
            async for chunk in resp.aiter_raw():
                copy.write(chunk)
                size += len(chunk)
                yield chunk
            expected = resp.headers.get("content-length")
            tmp = copy.finish()
            if tmp is not None and (expected is None or int(expected) == size):
                local = self.local_path(r, path)
                local.parent.mkdir(parents=True, exist_ok=True)
                os.chmod(tmp, 0o640)
                os.replace(tmp, local)
                now = md.iso(md.utcnow())
                with self.repo.db.connect() as conn:
                    conn.execute(
                        "INSERT INTO proxy_cache (repository_id, path, size, fetched, last_access, etag, last_modified,"
                        " content_type) VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(repository_id, path) DO UPDATE SET"
                        " size=excluded.size, fetched=excluded.fetched, last_access=excluded.last_access,"
                        " etag=excluded.etag, last_modified=excluded.last_modified, content_type=excluded.content_type",
                        (r["id"], path, size, now, now, resp.headers.get("etag"), resp.headers.get("last-modified"),
                         ctype))
                keep_within_limit(self.repo)
        finally:
            copy.discard()
            await resp.aclose()

    # PPA signing keys
    #
    # A Launchpad PPA is signed with its own key. Launchpad's API names the key's fingerprint; the key
    # itself comes from keyserver.ubuntu.com and is only served if its fingerprint is exactly that one
    # (the same check add-apt-repository makes). Kept beside the cache, refreshed daily, stale if down.
    async def ppa_key(self, r) -> tuple[str, str]:
        """(fingerprint, armored public key) of a PPA proxy's signing key."""
        import httpx

        from ..openpgp import OpenPGPError, armor, split_certificates

        ppa = json.loads(r["config"] or "{}").get("ppa")
        if not ppa:
            raise NotFound(f"{r['name']} is not a PPA proxy")
        owner, name = ppa.split("/", 1)
        local = self.local_path(r, ".ppa-key.json")
        cached = None
        if local.is_file():
            cached = json.loads(local.read_text())
            age = md.utcnow() - md.parse_iso(cached["fetched"])
            if age < dt.timedelta(days=1):
                return cached["fingerprint"], cached["key"]
        client = self.client()
        try:
            resp = await client.get(f"{LAUNCHPAD_API}/~{owner}/+archive/ubuntu/{name}",
                                    headers={"Accept": "application/json"})
            if resp.status_code == 404:
                raise NotFound(f"Launchpad has no PPA {ppa}")
            if resp.status_code != 200:
                raise UpstreamError(f"Launchpad answered HTTP {resp.status_code}")
            fpr = str(resp.json().get("signing_key_fingerprint") or "").upper()
            if not re.match(r"^[0-9A-F]{40}$", fpr):
                raise UpstreamError(f"Launchpad gave no signing key for {ppa} (is it built yet?)")
            resp = await client.get(f"{KEYSERVER}/pks/lookup", params={"op": "get", "search": "0x" + fpr,
                                                                      "options": "mr", "exact": "on"})
            if resp.status_code != 200:
                raise UpstreamError(f"keyserver answered HTTP {resp.status_code} for {fpr}")
            try:
                certs = dict(split_certificates(resp.content))
            except (OpenPGPError, ValueError, IndexError) as e:
                raise UpstreamError(f"keyserver sent no usable key for {fpr}: {e}") from None
            if fpr not in certs:
                raise UpstreamError(f"keyserver sent {', '.join(certs) or 'nothing'}, not {fpr}")
        except (httpx.HTTPError, ValueError, UpstreamError) as e:
            if cached:
                log.warning("PPA key refresh for %s failed (%s); serving the cached key", ppa, e)
                return cached["fingerprint"], cached["key"]
            if isinstance(e, UpstreamError):
                raise
            raise UpstreamError(f"cannot fetch the PPA key: {e.__class__.__name__}") from None
        key = armor("PUBLIC KEY BLOCK", certs[fpr])
        local.parent.mkdir(parents=True, exist_ok=True)
        tmp = local.with_suffix(".tmp")
        tmp.write_text(json.dumps({"fingerprint": fpr, "key": key, "fetched": md.iso(md.utcnow())}))
        os.replace(tmp, local)
        return fpr, key

    # retention
    def prune(self, max_bytes: int | None = None, unused_days: int | None = None, max_files: int | None = None,
              free: int = 0) -> tuple[int, int]:
        """Drop cached files unused for `unused_days`, then least recently used until under `max_bytes` and `max_files`.
        `free` more bytes go to give the disk room, but no file that was used in the last ten minutes for that.

        ISO images have a limit of their own ([iso] max_cache_bytes; a smaller max_bytes given here counts for them
        too): a few of them would otherwise push out every package."""
        iso_bytes = self.cfg.iso.max_cache_bytes if max_bytes is None else min(max_bytes, self.cfg.iso.max_cache_bytes)
        max_bytes = self.cfg.proxy_max_cache_bytes if max_bytes is None else max_bytes
        unused_days = self.cfg.proxy_unused_days if unused_days is None else unused_days
        max_files = self.cfg.proxy_max_files if max_files is None else max_files
        recent = md.iso(md.utcnow() - dt.timedelta(minutes=10))
        cutoff = md.iso(md.utcnow() - dt.timedelta(days=unused_days))
        conn = self.repo.db.connect()
        rows = conn.execute(
            "SELECT c.repository_id, c.path, c.size, c.last_access, r.name, r.format FROM proxy_cache c "
            "JOIN repositories r ON r.id=c.repository_id ORDER BY c.last_access, c.size DESC").fetchall()
        total = {True: 0, False: 0}  # is it for an ISO proxy?
        for x in rows:
            total[x["format"] == "iso"] += x["size"]
        files = sum(x["format"] != "iso" for x in rows)
        limit = {True: iso_bytes, False: max_bytes}
        drop = []
        for x in rows:
            iso = x["format"] == "iso"
            if x["last_access"] < cutoff or total[iso] > limit[iso] or not iso and (
                    files > max_files or free > 0 and x["last_access"] < recent):
                drop.append(x)
                total[iso] -= x["size"]
                if not iso:
                    files -= 1
                    free -= x["size"]
        freed = 0
        with conn:
            for x in drop:
                p = cached_path(self.cfg, x["format"], x["name"], x["path"])
                if p.exists():
                    p.unlink()
                conn.execute("DELETE FROM proxy_cache WHERE repository_id=? AND path=?", (x["repository_id"], x["path"]))
                freed += x["size"]
        return len(drop), freed

    def stats(self) -> list[dict]:
        return [dict(x) for x in self.repo.db.connect().execute(
            "SELECT r.name, r.format, count(c.path) files, coalesce(sum(c.size),0) bytes, max(c.last_access) last_access "
            "FROM repositories r LEFT JOIN proxy_cache c ON c.repository_id=r.id WHERE r.type='proxy' GROUP BY r.id")]


def keep_within_limit(repo) -> None:
    """After a file was added to a proxy's cache: make room at once if the caches are over `[proxy] max_cache_bytes`
    now, or hold more than `max_files`, rather than at the hourly pass, so that many downloads in a row can't fill the
    disk in between. While the disk is short of space (alloy.server.room), the caches shrink with every file added."""
    total, files = repo.db.connect().execute(
        "SELECT coalesce(sum(c.size), 0), count(*) FROM proxy_cache c JOIN repositories r ON r.id=c.repository_id"
        " WHERE r.format != 'iso'").fetchone()
    most, short = repo.cfg.proxy_max_files, repo.room.short(running=False)
    if total > repo.cfg.proxy_max_cache_bytes or files > most or short:
        # Some more than needed, since going through a cache of very many files takes a moment.
        n, freed = AptProxy(repo).prune(max_files=most - most // 20 if files > most else most, free=MAKE_ROOM if short else 0)
        if n:
            log.info("proxy cache over its limit: dropped %d files (%d bytes)", n, freed)


class UpstreamError(FromUpstream, AlloyError):
    status = 502
