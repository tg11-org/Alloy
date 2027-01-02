"""Repository logic: publish, promote, delete, sign, prune. HTTP-free so the CLI and tests share it."""

from __future__ import annotations

import datetime as dt
import json
import re
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterable

from .. import crypto, formats, metadata as md
from ..config import Config
from ..keys import HybridKey
from .auth import Principal
from .db import Database
from .netguard import AllowList, refused_url
from .room import CacheRoom
from .storage import make_storage

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$")
ASSET_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_ ()-]{0,199}$")
CHANNEL_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")
RESERVED = {"metadata", "packages", "files", "static", "admin", "api", "v1", "root", "timestamp", "keys"}
REPO_KINDS = {("hosted", "raw"), ("hosted", "apt"), ("proxy", "apt"), ("proxy", "hf"), ("group", "apt"), ("group", "hf"),
              ("hosted", "pypi"), ("proxy", "pypi"), ("group", "pypi"), ("proxy", "snap"),
              ("proxy", "github"), ("hosted", "npm"), ("proxy", "npm"), ("group", "npm"),
              ("hosted", "cargo"), ("proxy", "cargo"), ("group", "cargo"),
              ("hosted", "nuget"), ("proxy", "nuget"), ("group", "nuget"),
              ("hosted", "docker"), ("proxy", "docker"), ("proxy", "go"), ("proxy", "maven"), ("proxy", "conda"),
              ("proxy", "iso")}
# Where a new proxy repository points when no --upstream is given.
DEFAULT_UPSTREAMS = {"hf": "https://huggingface.co", "pypi": "https://pypi.org/simple", "snap": "https://api.snapcraft.io",
                     "github": "https://github.com", "npm": "https://registry.npmjs.org",
                     "cargo": "https://index.crates.io", "nuget": "https://api.nuget.org/v3/index.json",
                     "docker": "https://registry-1.docker.io",
                     "go": "https://proxy.golang.org", "maven": "https://repo1.maven.org/maven2",
                     "conda": "https://conda.anaconda.org/conda-forge"}


class AlloyError(Exception):
    status = 400


class NotFound(AlloyError):
    status = 404


class Conflict(AlloyError):
    status = 409


class Forbidden(AlloyError):
    status = 403


class NotReady(AlloyError):
    status = 503


def check_name(kind: str, value: str, regex: re.Pattern) -> str:
    if not isinstance(value, str) or not regex.match(value) or value in RESERVED:
        raise AlloyError(f"invalid {kind}: {value!r}")
    if kind != "asset name" and ".." in value:
        raise AlloyError(f"invalid {kind}: {value!r}")
    return value


# Every table that refers to files in the blob store. A file none of them has is deleted.
BLOB_TABLES = ("assets", "apt_packages", "pypi_files", "npm_versions", "cargo_versions", "nuget_versions",
               "docker_blobs")


@dataclass
class Upload:
    name: str
    stream: BinaryIO


class Repository:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.db = Database(cfg.db_path)
        self.storage = make_storage(cfg)
        self.room = CacheRoom(cfg)
        self._sign_lock = threading.RLock()
        self._timestamps: dict[tuple, bytes] = {}  # timestamp_with(): (version, names) -> signed body
        self._keys: dict[str, tuple[tuple, HybridKey]] = {}
        self._apt = None
        self._pypi = None
        self._npm = None
        self._cargo = None
        self._deltas = None
        self._nuget = None
        self._docker = None
        self.on_event = None   # set by the server: wakes the webhook thread

    def emit(self, conn, repo_row, event: str, package: str, version: str | None, actor: str, **extra) -> None:
        """Queue webhook deliveries for this change (alloy.server.webhooks). Call inside its transaction."""
        from . import webhooks

        if webhooks.emit(conn, self.cfg, repo_row, event, package, version, actor, **extra) and self.on_event:
            self.on_event()

    def _repo_of(self, conn, pkg_id: int):
        return conn.execute("SELECT r.* FROM packages p JOIN repositories r ON r.id=p.repository_id WHERE p.id=?",
                            (pkg_id,)).fetchone()

    @property
    def apt(self):
        """apt hosted repositories (alloy.server.apt.AptService)."""
        if self._apt is None:
            from .apt import AptService

            self._apt = AptService(self)
        return self._apt

    @property
    def pypi(self):
        """Python hosted repositories (alloy.server.pypi.PypiService)."""
        if self._pypi is None:
            from .pypi import PypiService

            self._pypi = PypiService(self)
        return self._pypi

    @property
    def npm(self):
        """npm hosted repositories (alloy.server.npm.NpmService)."""
        if self._npm is None:
            from .npm import NpmService

            self._npm = NpmService(self)
        return self._npm

    @property
    def cargo(self):
        """Cargo hosted repositories (alloy.server.cargo.CargoService)."""
        if self._cargo is None:
            from .cargo import CargoService

            self._cargo = CargoService(self)
        return self._cargo

    @property
    def deltas(self):
        """Patches between versions of raw packages (alloy.server.deltas.DeltaStore)."""
        if self._deltas is None:
            from .deltas import DeltaStore

            self._deltas = DeltaStore(self)
        return self._deltas

    @property
    def nuget(self):
        """NuGet and Chocolatey hosted repositories (alloy.server.nuget.NugetService)."""
        if self._nuget is None:
            from .nuget import NugetService

            self._nuget = NugetService(self)
        return self._nuget

    @property
    def docker(self):
        """Docker hosted repositories (alloy.server.docker_hosted.DockerHosted)."""
        if self._docker is None:
            from .docker_hosted import DockerHosted

            self._docker = DockerHosted(self)
        return self._docker

    # --- keys ----------------------------------------------------------------------------

    def online_key_path(self, role: str, slot: str = "") -> Path:
        """slot "" is the key in use; "next" is one generated ahead of a rollover."""
        stem = f"{role}.{slot}" if slot else role
        p = self.cfg.key_dir / f"{stem}{formats.EXT_KEY}"
        if not slot and not p.exists():
            legacy = self.cfg.key_dir / f"{role}.key"  # written before .alkey existed
            if legacy.exists():
                return legacy
        return p

    def online_key(self, role: str) -> HybridKey:
        """The key in use for an online role. Re-read when the file changes, so `alloy keys
        activate-online` takes effect in the running server without a restart."""
        p = self.online_key_path(role)
        if not p.exists():
            raise NotReady(f"no {role} key at {p}; run `alloy keys generate-online`")
        stamp = (str(p), p.stat().st_mtime_ns)
        cached = self._keys.get(role)
        if cached is None or cached[0] != stamp:
            self._keys[role] = (stamp, HybridKey.load(p))
        return self._keys[role][1]

    def root_expiry_warning(self, days: int = 60) -> str | None:
        """A warning when the newest root is close to expiry. An expired root locks every client out
        until a renewed one is imported, so this is logged on every re-sign pass from `days` out."""
        root = self.current_root()
        if root is None:
            return None
        left = md.parse_iso(root["signed"]["expires"]) - md.utcnow()
        if left > dt.timedelta(days=days):
            return None
        if left.total_seconds() <= 0:
            return (f"root v{root['signed']['version']} EXPIRED at {root['signed']['expires']}: clients refuse "
                    "all updates until a renewed root is imported (`alloy root renew`, docs/keys.md)")
        return (f"root v{root['signed']['version']} expires in {left.days} days ({root['signed']['expires']}); "
                "renew it on the offline machine with `alloy root renew` and import it")

    def current_root(self, conn=None) -> dict | None:
        conn = conn or self.db.connect()
        row = conn.execute(
            "SELECT body FROM metadata WHERE kind='root' ORDER BY version DESC LIMIT 1"
        ).fetchone()
        return json.loads(row["body"]) if row else None

    def import_root(self, envelope: dict, actor: str = "cli") -> int:
        new = md.check_type(envelope, "root")
        md.verify_role(envelope, "root", new)
        with self.db.connect() as conn:
            cur = self.current_root(conn)
            if cur is not None:
                md.verify_root_update(cur["signed"], envelope)
            # The online keys on disk must be the ones this root names.
            for role in ("release", "timestamp"):
                ids = {k.keyid for k in self.online_key(role).keys}
                if not ids <= set(new["roles"][role]["keyids"]):
                    raise AlloyError(f"root does not list this server's {role} key")
            apt_fprs = (new.get("openpgp") or {}).get("apt")
            if apt_fprs:
                mine = [k.fingerprint for k in self.apt.signing_keys()]
                if not set(mine) & set(apt_fprs):
                    raise AlloyError("root certifies no apt signing key this server holds; "
                                     "run `alloy keys generate-apt` (or add-apt) first and use its apt.asc")
            self._store_meta(conn, "root", "", envelope)
            self.audit(conn, actor, "root.import", f"root v{new['version']}", {})
            # New root may change online keys or algorithms: re-sign everything.
            for row in conn.execute("SELECT id FROM packages").fetchall():
                self._sign_package(conn, row["id"])
            self._sign_timestamp(conn)
        return new["version"]

    # --- metadata ------------------------------------------------------------------------

    def _store_meta(self, conn, kind: str, name: str, envelope: dict) -> bytes:
        body = md.dumps(envelope)
        s = envelope["signed"]
        conn.execute(
            "INSERT INTO metadata (kind, name, version, body, expires, created) VALUES (?,?,?,?,?,?)",
            (kind, name, s["version"], body, s["expires"], md.iso(md.utcnow())),
        )
        return body

    def latest_meta(self, kind: str, name: str = "") -> bytes | None:
        row = self.db.connect().execute(
            "SELECT body FROM metadata WHERE kind=? AND name=? ORDER BY version DESC LIMIT 1", (kind, name)
        ).fetchone()
        return bytes(row["body"]) if row else None

    def meta_version(self, kind: str, version: int, name: str = "") -> bytes | None:
        row = self.db.connect().execute(
            "SELECT body FROM metadata WHERE kind=? AND name=? AND version=?", (kind, name, version)
        ).fetchone()
        return bytes(row["body"]) if row else None

    def _next_version(self, conn, kind: str, name: str) -> int:
        row = conn.execute("SELECT max(version) m FROM metadata WHERE kind=? AND name=?", (kind, name)).fetchone()
        return (row["m"] or 0) + 1

    def _require_root(self, conn) -> dict:
        root = self.current_root(conn)
        if root is None:
            raise NotReady("no root metadata imported yet; run `alloy root import`")
        return root

    def package_manifest(self, conn, package_id: int) -> dict:
        p = conn.execute(
            "SELECT p.*, r.name repo FROM packages p JOIN repositories r ON r.id = p.repository_id WHERE p.id=?",
            (package_id,),
        ).fetchone()
        versions = {}
        for v in conn.execute("SELECT * FROM versions WHERE package_id=? ORDER BY id", (package_id,)):
            assets = [
                {"name": a["name"], "size": a["size"], "sha256": a["sha256"], "uploaded": a["uploaded"]}
                for a in conn.execute("SELECT * FROM assets WHERE version_id=? ORDER BY name", (v["id"],))
            ]
            versions[v["version"]] = {"published": v["created"], "assets": assets}
        channels = {
            c["name"]: c["version"]
            for c in conn.execute(
                "SELECT c.name, v.version FROM channels c JOIN versions v ON v.id=c.version_id WHERE c.package_id=?",
                (package_id,),
            )
        }
        return {
            "_type": "package",
            "spec_version": md.SPEC_VERSION,
            "name": p["name"],
            "repository": p["repo"],
            "description": p["description"],
            "versions": versions,
            "channels": channels,
        }

    def _sign_package(self, conn, package_id: int) -> None:
        with self._sign_lock:
            self._require_root(conn)
            signed = self.package_manifest(conn, package_id)
            signed["version"] = self._next_version(conn, "package", signed["name"])
            signed["expires"] = md.iso(md.utcnow() + dt.timedelta(seconds=self.cfg.manifest_lifetime))
            env = md.sign("release", signed, [self.online_key("release")])
            self._store_meta(conn, "package", signed["name"], env)

    _LATEST_MANIFESTS = (
        "SELECT m.name, m.version, m.body FROM metadata m JOIN ("
        " SELECT name, max(version) v FROM metadata WHERE kind='package' GROUP BY name"
        ") l ON l.name=m.name AND l.v=m.version"
        " JOIN packages p ON p.name=m.name JOIN repositories r ON r.id=p.repository_id"
        " WHERE m.kind='package' AND ")

    @staticmethod
    def _manifest_entry(row) -> dict:
        body = bytes(row["body"])
        return {"version": row["version"], "sha256": crypto.sha256_hex(body), "length": len(body)}

    def _sign_timestamp(self, conn) -> None:
        """The timestamp everyone gets: it lists the packages of public repositories only (timestamp_with() adds
        private ones for those who may read them)."""
        with self._sign_lock:
            root = self._require_root(conn)
            manifests = {row["name"]: self._manifest_entry(row) for row in conn.execute(
                self._LATEST_MANIFESTS + "coalesce(r.visibility, 'public') = 'public'")}
            signed = {
                "_type": "timestamp",
                "spec_version": md.SPEC_VERSION,
                "version": self._next_version(conn, "timestamp", ""),
                "expires": md.iso(md.utcnow() + dt.timedelta(seconds=self.cfg.timestamp_lifetime)),
                "root_version": root["signed"]["version"],
                "manifests": manifests,
            }
            ssh = self.ssh_host_info()
            if ssh:  # the rsync service: clients pin its host key from here, never on first use
                signed["ssh"] = ssh
            self._timestamps.clear()
            env = md.sign("timestamp", signed, [self.online_key("timestamp")])
            self._store_meta(conn, "timestamp", "", env)

    def public_timestamp(self) -> bytes | None:
        """The timestamp for everyone. Signed anew first if it no longer lists exactly the public packages, as after
        a repository was made private or public (by the admin pages or `alloy repo set`, in whatever process)."""
        conn = self.db.connect()
        body = self.latest_meta("timestamp")
        if body is None:
            return None
        want = {row["name"]: row["version"] for row in conn.execute(
            self._LATEST_MANIFESTS.replace("m.body", "0 AS body") + "coalesce(r.visibility, 'public') = 'public'")}
        have = {k: v["version"] for k, v in json.loads(body)["signed"]["manifests"].items()}
        if want != have:
            with self.db.connect() as conn:
                self._sign_timestamp(conn)
            body = self.latest_meta("timestamp")
        return body

    def timestamp_with(self, names: list[str]) -> bytes | None:
        """The public timestamp plus these packages of private repositories, for a caller who may read them. It has
        the public one's version and expiry, so a client that sees both never sees a version go backwards."""
        body = self.public_timestamp()
        if body is None:
            return None
        signed = json.loads(body)["signed"]
        key = (signed["version"], signed["expires"], tuple(sorted(set(names))))
        with self._sign_lock:
            hit = self._timestamps.get(key)
            if hit is None:
                conn = self.db.connect()
                marks = ",".join("?" * len(key[2]))
                for row in conn.execute(self._LATEST_MANIFESTS + f"coalesce(r.visibility, 'public') != 'public'"
                                        f" AND m.name IN ({marks})", key[2]):
                    signed["manifests"][row["name"]] = self._manifest_entry(row)
                signed["manifests"] = dict(sorted(signed["manifests"].items()))
                if len(self._timestamps) >= 64:
                    self._timestamps.clear()
                hit = self._timestamps[key] = md.dumps(md.sign("timestamp", signed, [self.online_key("timestamp")]))
            return hit

    def resign_if_needed(self, force: bool = False) -> list[str]:
        """Re-sign anything past half its lifetime. Run from a timer or the server's loop."""
        done = []
        now = md.utcnow()
        with self.db.connect() as conn:
            if self.current_root(conn) is None:
                return done
            for row in conn.execute("SELECT id, name FROM packages").fetchall():
                body = self.latest_meta("package", row["name"])
                exp = md.parse_iso(json.loads(body)["signed"]["expires"]) if body else now
                if force or exp - now < dt.timedelta(seconds=self.cfg.manifest_lifetime / 2):
                    self._sign_package(conn, row["id"])
                    done.append(row["name"])
            body = self.latest_meta("timestamp")
            exp = md.parse_iso(json.loads(body)["signed"]["expires"]) if body else now
            if force or done or exp - now < dt.timedelta(seconds=self.cfg.timestamp_lifetime / 2):
                self._sign_timestamp(conn)
                done.append("timestamp")
        done += self.apt.resign_if_needed(force)
        return done

    # --- repositories --------------------------------------------------------------------

    def create_repository(self, name: str, type_: str = "hosted", fmt: str = "raw", actor: str = "cli",
                          config: dict | None = None) -> None:
        check_name("repository name", name, NAME_RE)
        if (type_, fmt) not in REPO_KINDS:
            kinds = ", ".join(f"{t} {f}" for t, f in sorted(REPO_KINDS))
            raise AlloyError(f"{type_} {fmt} repositories are not supported yet (have: {kinds})")
        config = dict(config or {})
        if type_ == "proxy" and fmt == "apt":
            from .apt import PPA_HOST, PPA_RE

            m = PPA_RE.match(str(config.get("upstream", "")).strip())
            if m:  # ppa:owner/name, as add-apt-repository takes it
                config["ppa"] = f"{m[1]}/{m[2]}"
                config["upstream"] = f"{PPA_HOST}/{m[1]}/{m[2]}/ubuntu"
        if fmt == "iso":  # its upstreams are built in, one or more per distribution
            from .iso import check_config

            if config.pop("upstream", ""):
                raise AlloyError("an ISO proxy takes no upstream; `mirrors` can replace a distribution's")
            check_config(config, self.cfg)
        elif type_ == "proxy":
            up = str(config.get("upstream", "")).rstrip("/")
            if not re.match(r"^https?://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~/-]*)?$", up):
                raise AlloyError("a proxy repository needs --upstream http(s)://host/path")
            config["upstream"] = up
            allow = AllowList(self.cfg.proxy_allow_private)
            for k in ("upstream", "files_upstream", "api_upstream"):
                why = refused_url(str(config.get(k) or ""), allow)
                if why:
                    raise AlloyError(why)
        with self.db.connect() as conn:
            if conn.execute("SELECT 1 FROM repositories WHERE name=?", (name,)).fetchone():
                raise Conflict(f"repository {name} exists")
            if type_ == "group":
                config["members"] = self.check_group_members(conn, name, fmt, config.get("members"))
            conn.execute(
                "INSERT INTO repositories (name, type, format, config, created) VALUES (?,?,?,?,?)",
                (name, type_, fmt, json.dumps(config, sort_keys=True), md.iso(md.utcnow())),
            )
            self.audit(conn, actor, "repository.create", name, {"type": type_, "format": fmt, **config})

    @staticmethod
    def check_group_members(conn, name: str, fmt: str, members) -> list[str]:
        """A group's members, in the order they are asked: existing, same format, not groups themselves."""
        if isinstance(members, str):
            members = [m for m in re.split(r"[\s,]+", members) if m]
        out: list[str] = []
        for m in members or []:
            m = str(m).strip()
            if not m or m in out:
                continue
            if m == name:
                raise AlloyError("a group cannot contain itself")
            r = conn.execute("SELECT type, format FROM repositories WHERE name=?", (m,)).fetchone()
            if r is None:
                raise NotFound(f"no repository {m}")
            if r["format"] != fmt:
                raise AlloyError(f"{m} is a {r['format']} repository; this group is {fmt}")
            if r["type"] == "group":
                raise AlloyError(f"{m} is itself a group; groups hold hosted and proxy repositories")
            out.append(m)
        if not out:
            raise AlloyError("a group needs at least one member repository (--member NAME, in lookup order)")
        return out

    def set_group_members(self, name: str, members, actor: str = "cli", ip: str | None = None) -> list[str]:
        with self.db.connect() as conn:
            r = conn.execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
            if r is None:
                raise NotFound(f"no repository {name}")
            if r["type"] != "group":
                raise AlloyError(f"{name} is not a group repository")
            out = self.check_group_members(conn, name, r["format"], members)
            config = json.loads(r["config"] or "{}")
            config["members"] = out
            conn.execute("UPDATE repositories SET config=? WHERE id=?", (json.dumps(config, sort_keys=True), r["id"]))
            self.audit(conn, actor, "repository.update", name, {"members": out}, ip)
        return out

    def repository(self, name: str) -> dict:
        row = self.db.connect().execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
        if row is None:
            raise NotFound(f"no repository {name}")
        d = dict(row)
        d["config"] = json.loads(d["config"] or "{}")
        return d

    # --- publishing ----------------------------------------------------------------------

    def publish(
        self,
        who: Principal,
        package: str,
        version: str,
        uploads: Iterable[Upload],
        repository: str | None = None,
        description: str | None = None,
        changelog: str = "",
        readme: str = "",
        channel: str | None = None,
        ip: str | None = None,
    ) -> dict:
        check_name("package name", package, NAME_RE)
        check_name("version", version, VERSION_RE)
        if not who.allows("publish", package):
            raise Forbidden(f"token may not publish {package}")
        if channel:
            check_name("channel", channel, CHANNEL_RE)
            if not who.allows("promote", package):
                raise Forbidden(f"token may not move channels of {package}")
        uploads = list(uploads)
        if not uploads:
            raise AlloyError("a version needs at least one file")
        names = [check_name("asset name", u.name, ASSET_RE) for u in uploads]
        if len(set(names)) != len(names):
            raise AlloyError("duplicate file names")

        # Check before storing blobs, then again inside the transaction.
        self._check_new_version(self.db.connect(), package, version)
        stored = []
        for u in uploads:
            digest, size = self.storage.put(u.stream, self.cfg.max_upload_bytes)
            stored.append((u.name, digest, size))

        now = md.iso(md.utcnow())
        with self.db.connect() as conn:
            self._require_root(conn)
            self._check_new_version(conn, package, version)
            pkg = conn.execute("SELECT * FROM packages WHERE name=?", (package,)).fetchone()
            if pkg is None:
                repo_name = repository or "raw"
                repo = conn.execute("SELECT * FROM repositories WHERE name=?", (repo_name,)).fetchone()
                if repo is None or repo["type"] != "hosted" or repo["format"] != "raw":
                    raise NotFound(f"no hosted raw repository {repo_name}")
                if not who.may_use_repo(repo["id"], "publish"):
                    raise Forbidden(f"token may not publish to repository {repo_name}")
                cur = conn.execute(
                    "INSERT INTO packages (name, repository_id, description, created) VALUES (?,?,?,?)",
                    (package, repo["id"], description or "", now),
                )
                pkg_id = cur.lastrowid
                self.audit(conn, who.actor, "package.create", package, {"repository": repo_name}, ip)
            else:
                pkg_id = pkg["id"]
                if not who.may_use_repo(pkg["repository_id"], "publish"):
                    raise Forbidden(f"token may not publish {package}")
                if repository and conn.execute(
                    "SELECT name FROM repositories WHERE id=?", (pkg["repository_id"],)
                ).fetchone()["name"] != repository:
                    raise Conflict(f"{package} lives in another repository")
                if description is not None:
                    conn.execute("UPDATE packages SET description=? WHERE id=?", (description, pkg_id))
            vid = conn.execute(
                "INSERT INTO versions (package_id, version, created, published_by, changelog, readme) VALUES (?,?,?,?,?,?)",
                (pkg_id, version, now, who.actor, changelog, readme),
            ).lastrowid
            for name, digest, size in stored:
                conn.execute(
                    "INSERT INTO assets (version_id, name, size, sha256, uploaded) VALUES (?,?,?,?,?)",
                    (vid, name, size, digest, now),
                )
            self.audit(
                conn, who.actor, "version.publish", f"{package}@{version}",
                {"assets": [{"name": n, "sha256": d, "size": s} for n, d, s in stored]}, ip,
            )
            if channel:
                self._set_channel(conn, pkg_id, channel, vid)
                self.audit(conn, who.actor, "channel.set", f"{package}:{channel}", {"version": version}, ip)
            self.emit(conn, self._repo_of(conn, pkg_id), "publish", package, version, who.actor,
                      files=[{"name": n, "sha256": d, "size": s} for n, d, s in stored],
                      channel=channel, changelog=changelog or None)
            self._sign_package(conn, pkg_id)
            self._sign_timestamp(conn)
        self.refresh_export()
        return {"package": package, "version": version, "assets": [
            {"name": n, "sha256": d, "size": s} for n, d, s in stored]}

    @staticmethod
    def _check_repo_right(conn, who: Principal, pkg_id: int, action: str, package: str) -> None:
        rid = conn.execute("SELECT repository_id FROM packages WHERE id=?", (pkg_id,)).fetchone()["repository_id"]
        if not who.may_use_repo(rid, action):
            raise Forbidden(f"token may not {action} {package}")

    def _check_new_version(self, conn, package: str, version: str) -> None:
        if conn.execute(
            "SELECT 1 FROM versions v JOIN packages p ON p.id=v.package_id WHERE p.name=? AND v.version=?",
            (package, version),
        ).fetchone():
            raise Conflict(f"{package}@{version} already exists; versions are immutable, publish a new one")

    def _set_channel(self, conn, pkg_id: int, channel: str, vid: int) -> None:
        conn.execute(
            "INSERT INTO channels (package_id, name, version_id, updated) VALUES (?,?,?,?) "
            "ON CONFLICT(package_id, name) DO UPDATE SET version_id=excluded.version_id, updated=excluded.updated",
            (pkg_id, channel, vid, md.iso(md.utcnow())),
        )

    def set_channel(self, who: Principal, package: str, channel: str, version: str, ip: str | None = None) -> None:
        check_name("channel", channel, CHANNEL_RE)
        if not who.allows("promote", package):
            raise Forbidden(f"token may not move channels of {package}")
        with self.db.connect() as conn:
            pkg_id, vid = self._find_version(conn, package, version)
            self._check_repo_right(conn, who, pkg_id, "promote", package)
            old = conn.execute(
                "SELECT v.version FROM channels c JOIN versions v ON v.id=c.version_id WHERE c.package_id=? AND c.name=?",
                (pkg_id, channel),
            ).fetchone()
            self._set_channel(conn, pkg_id, channel, vid)
            self.audit(conn, who.actor, "channel.set", f"{package}:{channel}",
                       {"version": version, "previous": old["version"] if old else None}, ip)
            if not old or old["version"] != version:
                self.emit(conn, self._repo_of(conn, pkg_id), "promote", package, version, who.actor,
                          channel=channel, previous=old["version"] if old else None)
            self._sign_package(conn, pkg_id)
            self._sign_timestamp(conn)
        self.refresh_export()

    def delete_version(self, who: Principal, package: str, version: str, ip: str | None = None) -> None:
        if not who.allows("delete", package):
            raise Forbidden(f"token may not delete versions of {package}")
        with self.db.connect() as conn:
            pkg_id, vid = self._find_version(conn, package, version)
            self._check_repo_right(conn, who, pkg_id, "delete", package)
            ch = [r["name"] for r in conn.execute("SELECT name FROM channels WHERE version_id=?", (vid,))]
            if ch:
                raise Conflict(f"{package}@{version} is on channel(s) {', '.join(ch)}; move them first")
            digests = self._delete_version_rows(conn, vid)
            self.audit(conn, who.actor, "version.delete", f"{package}@{version}", {}, ip)
            self.emit(conn, self._repo_of(conn, pkg_id), "delete", package, version, who.actor)
            self._sign_package(conn, pkg_id)
            self._sign_timestamp(conn)
        self._gc_blobs(digests)
        self.refresh_export()

    def delete_package(self, package: str, actor: str = "cli") -> list[str]:
        """Admin only: remove a package, its channels and every version. Clients stop seeing it
        at the next timestamp."""
        with self.db.connect() as conn:
            p = conn.execute("SELECT id FROM packages WHERE name=?", (package,)).fetchone()
            if p is None:
                raise NotFound(f"no package {package}")
            versions = [r["version"] for r in conn.execute("SELECT version FROM versions WHERE package_id=?", (p["id"],))]
            conn.execute("DELETE FROM channels WHERE package_id=?", (p["id"],))
            digests = []
            for r in conn.execute("SELECT id FROM versions WHERE package_id=?", (p["id"],)).fetchall():
                digests += self._delete_version_rows(conn, r["id"])
            conn.execute("DELETE FROM downloads WHERE package_id=?", (p["id"],))
            conn.execute("DELETE FROM metadata WHERE kind='package' AND name=?", (package,))
            conn.execute("DELETE FROM packages WHERE id=?", (p["id"],))
            self.audit(conn, actor, "package.delete", package, {"versions": versions})
            self._sign_timestamp(conn)
        self._gc_blobs(digests)
        self.refresh_export()
        return versions

    def _delete_version_rows(self, conn, vid: int) -> list[str]:
        digests = [r["sha256"] for r in conn.execute("SELECT sha256 FROM assets WHERE version_id=?", (vid,))]
        conn.execute("DELETE FROM assets WHERE version_id=?", (vid,))
        conn.execute("DELETE FROM downloads WHERE version_id=?", (vid,))
        conn.execute("DELETE FROM versions WHERE id=?", (vid,))
        return digests

    def blob_in_use(self, sha256: str) -> bool:
        conn = self.db.connect()
        return any(conn.execute(f"SELECT 1 FROM {t} WHERE sha256=?", (sha256,)).fetchone() for t in BLOB_TABLES)

    def blobs_of_other_formats(self, conn) -> set[str]:
        """What anything but raw packages holds."""
        return {r["sha256"] for t in BLOB_TABLES if t != "assets" for r in conn.execute(f"SELECT sha256 FROM {t}")}

    def _gc_blobs(self, digests: list[str]) -> None:
        todo = set(digests)
        while todo:
            d = todo.pop()
            if not self.blob_in_use(d):
                todo.update(self.storage.delete(d))
                self.deltas.forget(d)

    def prune(self, keep: int | None = None, actor: str = "cli") -> list[str]:
        """Keep the newest `keep` versions per package plus every version a channel points at."""
        keep = self.cfg.keep_versions if keep is None else keep
        removed, digests = [], []
        with self.db.connect() as conn:
            for p in conn.execute("SELECT id, name FROM packages").fetchall():
                pinned = {r["version_id"] for r in conn.execute("SELECT version_id FROM channels WHERE package_id=?", (p["id"],))}
                rows = conn.execute("SELECT id, version FROM versions WHERE package_id=? ORDER BY id DESC", (p["id"],)).fetchall()
                changed = False
                for r in rows[keep:]:
                    if r["id"] in pinned:
                        continue
                    digests += self._delete_version_rows(conn, r["id"])
                    self.audit(conn, actor, "version.prune", f"{p['name']}@{r['version']}", {})
                    removed.append(f"{p['name']}@{r['version']}")
                    changed = True
                if changed:
                    self._sign_package(conn, p["id"])
            if removed:
                self._sign_timestamp(conn)
        self._gc_blobs(digests)
        if removed:
            self.refresh_export()
        return removed

    # --- read-only export tree (rsync/SFTP) -----------------------------------------------

    def ssh_host_info(self) -> dict | None:
        from . import sshkeys

        try:
            return sshkeys.host_info(self.cfg)
        except AlloyError:
            import logging
            logging.getLogger("alloy.export").exception("ssh_host_key_file is not a valid public key")
            return None

    def write_ssh_keys(self, strict: bool = False) -> int | None:
        """Rewrite the rsync service's authorized_keys from enrolled keys (no-op unless configured)."""
        if self.cfg.ssh_authorized_keys is None:
            return None
        from . import sshkeys

        try:
            return sshkeys.write_authorized_keys(self.db.connect(), self.cfg.ssh_authorized_keys, self.cfg.ssh_command)
        except Exception:
            if strict:
                raise
            import logging
            logging.getLogger("alloy.export").exception("writing ssh authorized_keys failed")
            return None

    def refresh_export(self, force: bool = False, strict: bool = False) -> str | None:
        """Rebuild the export tree if what it should hold changed. Never lets a failure break the caller
        (publish, promote ...) unless `strict`; the server's hourly pass retries."""
        if self.cfg.export_dir is None:
            return None
        from . import export

        try:
            snap = export.snapshot(self.db.connect(), self.cfg.export_repositories)
            return export.build(self.cfg.export_dir, snap, self.storage.ensure_local, self.cfg.export_keep_hours, force)
        except Exception:
            if strict:
                raise
            import logging
            logging.getLogger("alloy.export").exception("export tree rebuild failed")
            return None

    def _find_version(self, conn, package: str, version: str) -> tuple[int, int]:
        r = conn.execute(
            "SELECT p.id pid, v.id vid FROM versions v JOIN packages p ON p.id=v.package_id WHERE p.name=? AND v.version=?",
            (package, version),
        ).fetchone()
        if r is None:
            raise NotFound(f"{package}@{version} not found")
        return r["pid"], r["vid"]

    # --- reads ---------------------------------------------------------------------------

    def resolve(self, package: str, ref: str) -> dict:
        """ref is a channel name or an exact version."""
        conn = self.db.connect()
        p = conn.execute("SELECT * FROM packages WHERE name=?", (package,)).fetchone()
        if p is None:
            raise NotFound(f"no package {package}")
        v = conn.execute(
            "SELECT v.* FROM channels c JOIN versions v ON v.id=c.version_id WHERE c.package_id=? AND c.name=?",
            (p["id"], ref),
        ).fetchone()
        if v is None:
            v = conn.execute("SELECT * FROM versions WHERE package_id=? AND version=?", (p["id"], ref)).fetchone()
        if v is None:
            raise NotFound(f"{package} has no channel or version {ref}")
        assets = [dict(a) for a in conn.execute("SELECT name, size, sha256, uploaded FROM assets WHERE version_id=? ORDER BY name", (v["id"],))]
        return {"package": dict(p), "version": dict(v), "assets": assets}

    def asset(self, package: str, version: str, name: str) -> tuple[dict, Path]:
        conn = self.db.connect()
        r = conn.execute(
            "SELECT a.*, p.id pid, v.id vid FROM assets a JOIN versions v ON v.id=a.version_id "
            "JOIN packages p ON p.id=v.package_id WHERE p.name=? AND v.version=? AND a.name=?",
            (package, version, name),
        ).fetchone()
        if r is None:
            raise NotFound("no such file")
        return dict(r), self.storage.path(r["sha256"])

    def count_download(self, pid: int, vid: int) -> None:
        with self.db.connect() as conn:
            conn.execute(
                "INSERT INTO downloads (package_id, version_id, day, count) VALUES (?,?,?,1) "
                "ON CONFLICT(package_id, version_id, day) DO UPDATE SET count=count+1",
                (pid, vid, md.utcnow().strftime("%Y-%m-%d")),
            )

    # --- audit ---------------------------------------------------------------------------

    def audit(self, conn, actor: str, action: str, target: str, detail: dict, ip: str | None = None) -> None:
        conn.execute(
            "INSERT INTO audit (ts, actor, action, target, detail, ip) VALUES (?,?,?,?,?,?)",
            (md.iso(md.utcnow()), actor, action, target, json.dumps(detail, sort_keys=True), ip),
        )
