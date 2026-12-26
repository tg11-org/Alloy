"""Cargo repositories: a Rust crate registry that cargo builds from and `cargo publish` publishes to.

Three kinds, like the npm ones:

* hosted: `cargo publish` stores the .crate file here (in the blob store, so it can live in S3/R2 too). Versions are
  immutable; `cargo yank` and `cargo yank --undo` work. Deleting a version is `alloy cargo remove` (or
  DELETE /v1/cargo/<repo>/crates/<name>/versions/<version>).
* proxy: a pull-through cache in front of crates.io (or another sparse registry). Index files are kept for
  `metadata_ttl` and served stale if the upstream is down; .crate files are kept once they match the SHA-256 in the
  index. Index files pass through byte for byte, so `[source.crates-io] replace-with` works and Cargo.lock keeps
  naming crates.io.
* group: one registry URL over several members. A crate is answered whole by the FIRST member that has it, never
  merged, so a private crate name can't be taken over by a public one (dependency confusion). Put hosted members first.

Index URL: sparse+https://alloy.tg11.org/cargo/<repo>/ . Paths under it: `config.json`, the index files
(`1/a`, `2/ab`, `3/a/abc`, `se/rd/serde`), `crates/<name>/<version>/download`, and cargo's web API at
`api/v1/crates...` (publish, yank, unyank, search). cargo sends the token as the bare Authorization value.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import logging
import re
import struct
import tarfile
import zlib
from urllib.parse import quote

from .. import metadata as md
from .apt import UpstreamError
from .auth import Principal
from .proxycache import CachedProxy
from .service import AlloyError, Conflict, Forbidden, NotFound

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib

log = logging.getLogger("alloy.cargo")

DEFAULT_UPSTREAM = "https://index.crates.io"
CRATES_IO_INDEX = "https://github.com/rust-lang/crates.io-index"  # how cargo names crates.io in manifests and locks
MAX_INDEX_BYTES = 64 * 1024**2
MAX_META_BYTES = 16 * 1024**2
MAX_UNPACKED_BYTES = 1024**3
CONFIG_KEY = "config.json"

NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{0,63}$")
_N = r"(?:0|[1-9][0-9]*)"
_P = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
VERSION_RE = re.compile(rf"^{_N}\.{_N}\.{_N}(?:-{_P}(?:\.{_P})*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$")


class PublishError(AlloyError):
    status = 400


def check_name(name, exc=NotFound) -> str:
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise exc(f"not a valid crate name: {name!r}")
    return name


def check_version(version, exc=NotFound) -> str:
    if not isinstance(version, str) or len(version) > 128 or not VERSION_RE.match(version):
        raise exc(f"not a semantic version: {version!r}")
    return version


def norm(name: str) -> str:
    """Names that differ only in case or `-`/`_` are the same crate name, as on crates.io."""
    return name.lower().replace("-", "_")


def index_path(name: str) -> str:
    """Where a crate's index file is: 'serde' -> 'se/rd/serde'."""
    n = name.lower()
    if len(n) <= 2:
        return f"{len(n)}/{n}"
    if len(n) == 3:
        return f"3/{n[0]}/{n}"
    return f"{n[:2]}/{n[2:4]}/{n}"


def index_name(path: str) -> str:
    """The crate an index path asks for; NotFound if it isn't one."""
    name = check_name(path.rsplit("/", 1)[-1])
    if index_path(name) != path.lower():
        raise NotFound(f"no {path}")
    return name.lower()


def is_index_path(path: str) -> bool:
    return bool(re.match(r"^(?:[12]|3/[^/]|[^/]{2}/[^/]{1,2})/[^/]+$", path))


def semver_key(version: str) -> tuple:
    """Sort key with semver precedence (pre-releases before their release)."""
    core, _, pre = version.partition("+")[0].partition("-")
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split(".")) if pre else ()
    return tuple(int(x) for x in core.split(".")), not pre, ids


def highest(versions: list[str]) -> str:
    """The highest release, or the highest pre-release if there are only those."""
    return max(versions, key=lambda v: ("-" not in v.partition("+")[0], semver_key(v)), default="")


def _need(ok: bool, message: str) -> None:
    if not ok:
        raise PublishError(message)


def index_entry(meta: dict, cksum: str, pubtime: str) -> dict:
    """The index line for what `cargo publish` sent (the two spell dependencies differently)."""
    deps = []
    raw_deps = meta.get("deps") or []
    _need(isinstance(raw_deps, list) and all(isinstance(d, dict) for d in raw_deps), "deps must be a list of objects")
    for d in raw_deps:
        name, rename = check_name(d.get("name"), PublishError), d.get("explicit_name_in_toml") or None
        _need(rename is None or (isinstance(rename, str) and len(rename) <= 64), f"bad new name for dependency {name}")
        req, feats, kind = d.get("version_req"), d.get("features") or [], d.get("kind") or "normal"
        _need(isinstance(req, str) and len(req) <= 256, f"dependency {name} has no version requirement")
        _need(isinstance(feats, list) and all(isinstance(f, str) for f in feats), f"bad features for dependency {name}")
        _need(kind in ("normal", "build", "dev"), f"bad kind for dependency {name}")
        for k in ("target", "registry"):
            _need(d.get(k) is None or isinstance(d[k], str), f"bad {k} for dependency {name}")
        e = {"name": rename or name, "req": req, "features": feats, "optional": bool(d.get("optional")),
             "default_features": bool(d.get("default_features", True)), "target": d.get("target"), "kind": kind}
        if d.get("registry"):
            e["registry"] = d["registry"]
        if rename:
            e["package"] = name
        deps.append(e)
    features = meta.get("features") or {}
    _need(isinstance(features, dict) and all(
        isinstance(v, list) and all(isinstance(f, str) for f in v) for v in features.values()), "bad features")
    # Like crates.io: `dep:x` and `x?/y` go in features2 with v=2, so cargo older than 1.60 skips the version
    # instead of misreading it.
    new = {k: v for k, v in features.items() if any(f.startswith("dep:") or "?/" in f for f in v)}
    entry = {"name": meta["name"], "vers": meta["vers"], "deps": deps, "cksum": cksum,
             "features": {k: v for k, v in features.items() if k not in new}, "yanked": False}
    for k in ("links", "rust_version"):
        _need(meta.get(k) is None or isinstance(meta[k], str), f"bad {k}")
        if meta.get(k):
            entry[k] = meta[k]
    if new:
        entry["features2"] = new
        entry["v"] = 2
    entry["pubtime"] = pubtime
    return entry


class _Capped:
    """Stops a small archive from unpacking to a huge one."""

    def __init__(self, f, limit: int):
        self.f, self.left = f, limit

    def read(self, n: int = -1) -> bytes:
        data = self.f.read(min(n, self.left + 1) if n >= 0 else self.left + 1)
        self.left -= len(data)
        if self.left < 0:
            raise PublishError("the crate unpacks to more than 1 GiB")
        return data


def check_crate(f, name: str, version: str) -> None:
    """The .crate must be a gzipped tar of <name>-<version>/ whose Cargo.toml says the same name and version."""
    top, manifest = f"{name}-{version}", None
    try:
        with gzip.GzipFile(fileobj=f, mode="rb") as gz, tarfile.open(fileobj=_Capped(gz, MAX_UNPACKED_BYTES), mode="r|") as tar:
            for m in tar:
                parts = m.name.split("/")
                _need(parts[0] == top and ".." not in parts, f"the crate holds {m.name!r}, outside {top}/")
                _need(m.isfile() or m.isdir(), f"the crate holds {m.name!r}, which is not a regular file")
                if m.name == f"{top}/Cargo.toml":
                    _need(m.size <= MAX_META_BYTES, "Cargo.toml is too large")
                    manifest = tar.extractfile(m).read()
    except (tarfile.TarError, zlib.error, OSError, EOFError, ValueError):
        raise PublishError("the .crate file is not a gzipped tar archive") from None
    _need(manifest is not None, f"the crate has no {top}/Cargo.toml")
    try:
        pkg = tomllib.loads(manifest.decode()).get("package")
    except ValueError:
        raise PublishError("the crate's Cargo.toml is not valid TOML") from None
    _need(isinstance(pkg, dict) and pkg.get("name") == name and pkg.get("version") == version,
          f"the crate's Cargo.toml is not for {name} {version}")


def read_publish_body(f, size: int) -> tuple[dict, int]:
    """(metadata, crate size) from cargo's publish body: u32 length, JSON, u32 length, .crate. Leaves f at the
    start of the .crate."""
    def u32() -> int:
        b = f.read(4)
        _need(len(b) == 4, "truncated publish request")
        return struct.unpack("<I", b)[0]

    n = u32()
    _need(n <= min(size, MAX_META_BYTES), "bad metadata length in the publish request")
    try:
        meta = json.loads(f.read(n))
    except ValueError:
        raise PublishError("publish metadata is not JSON") from None
    _need(isinstance(meta, dict), "publish metadata must be an object")
    crate = u32()
    _need(8 + n + crate == size, "the .crate length does not match the publish request")
    return meta, crate


class CargoService:
    """Hosted Cargo repositories."""

    def __init__(self, repo):
        self.repo = repo
        self.cfg = repo.cfg

    def _hosted(self, conn, name: str):
        r = conn.execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
        if r is None or r["format"] != "cargo":
            raise NotFound(f"no Cargo repository {name}")
        if r["type"] != "hosted":
            raise AlloyError(f"{name} is a {r['type']} repository; publish to a hosted one")
        return r

    def _check_rights(self, who: Principal, r, crate: str, action: str) -> None:
        if not who.may_use_repo(r["id"], action):
            raise Forbidden(f"token may not {action} in {r['name']}")
        # Scopes are matched in lower case (that is all they can hold); crate names may have capitals.
        if not who.allows(action, crate.lower()):
            raise Forbidden(f"token may not {action} {crate}")

    # --- writing ------------------------------------------------------------------------------

    def publish(self, who: Principal, repo_name: str, f, size: int, ip: str | None = None) -> dict:
        """f: a seekable file holding the body of `cargo publish`."""
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
        meta, crate_size = read_publish_body(f, size)
        name = check_name(meta.get("name"), PublishError)
        version = check_version(meta.get("vers"), PublishError)
        self._check_rights(who, r, name, "publish")
        start = f.tell()
        check_crate(f, name, version)
        f.seek(start)
        h = hashlib.sha256()
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
        now = md.iso(md.utcnow())
        entry = index_entry(meta, h.hexdigest(), now)
        f.seek(start)
        digest, _ = self.repo.storage.put(f, self.cfg.max_upload_bytes)
        try:
            with self.repo.db.connect() as conn:
                r = self._hosted(conn, repo_name)
                for x in conn.execute("SELECT name, version FROM cargo_versions WHERE repository_id=? AND norm=?",
                                      (r["id"], norm(name))):
                    if x["name"] != name:
                        raise Conflict(f"{repo_name} already has a crate named {x['name']}; {name} is too close to it")
                    if x["version"].partition("+")[0] == version.partition("+")[0]:
                        raise Conflict(f"{name} {x['version']} is already published; publish a new version")
                conn.execute(
                    "INSERT INTO cargo_versions (repository_id, name, norm, version, entry, description, size, sha256,"
                    " published, published_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
                    (r["id"], name, norm(name), version, json.dumps(entry, separators=(",", ":")),
                     str(meta.get("description") or "").strip()[:1000], crate_size, digest, now, who.actor))
                self.repo.audit(conn, who.actor, "cargo.publish", f"{repo_name}/{name}@{version}",
                                {"sha256": digest, "size": crate_size}, ip)
                self.repo.emit(conn, r, "publish", name, version, who.actor,
                               files=[{"name": f"{name}-{version}.crate", "sha256": digest, "size": crate_size}])
        finally:
            self.repo._gc_blobs([digest])
        return {"warnings": {"invalid_categories": [], "invalid_badges": [], "other": []}}

    def _version(self, conn, r, name: str, version: str):
        row = conn.execute("SELECT * FROM cargo_versions WHERE repository_id=? AND lower(name)=? AND version=?",
                           (r["id"], name.lower(), version)).fetchone()
        if row is None:
            raise NotFound(f"no {name} {version} in {r['name']}")
        return row

    def yank(self, who: Principal, repo_name: str, name: str, version: str, yanked: bool, ip: str | None = None) -> None:
        """A yanked version still downloads for a Cargo.lock that names it, but is not picked for new ones."""
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
            self._check_rights(who, r, name, "publish")
            row = self._version(conn, r, name, version)
            if bool(row["yanked"]) == yanked:
                return
            conn.execute("UPDATE cargo_versions SET yanked=? WHERE id=?", (int(yanked), row["id"]))
            self.repo.audit(conn, who.actor, "cargo.yank" if yanked else "cargo.unyank",
                            f"{repo_name}/{row['name']}@{version}", {}, ip)
            if yanked:
                self.repo.emit(conn, r, "yank", row["name"], version, who.actor)

    def remove(self, who: Principal, repo_name: str, name: str, version: str, ip: str | None = None) -> None:
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
            self._check_rights(who, r, name, "delete")
            row = self._version(conn, r, name, version)
            conn.execute("DELETE FROM cargo_versions WHERE id=?", (row["id"],))
            self.repo.audit(conn, who.actor, "cargo.remove", f"{repo_name}/{row['name']}@{version}", {}, ip)
            self.repo.emit(conn, r, "delete", row["name"], version, who.actor)
        self.repo._gc_blobs([row["sha256"]])

    # --- reading ------------------------------------------------------------------------------

    def index(self, r, name: str) -> bytes | None:
        """The crate's index file: one JSON line per version. None if there is no such crate."""
        rows = self.repo.db.connect().execute(
            "SELECT entry, yanked FROM cargo_versions WHERE repository_id=? AND lower(name)=? ORDER BY id",
            (r["id"], name.lower())).fetchall()
        lines = []
        for x in rows:
            e = json.loads(x["entry"])
            e["yanked"] = bool(x["yanked"])
            lines.append(json.dumps(e, separators=(",", ":")))
        return ("\n".join(lines) + "\n").encode() if lines else None

    def claims(self, r, name: str) -> bool:
        """Does this repository have a crate of this name, give or take case and `-`/`_`?"""
        return self.repo.db.connect().execute("SELECT 1 FROM cargo_versions WHERE repository_id=? AND norm=?",
                                              (r["id"], norm(name))).fetchone() is not None

    def crate(self, r, name: str, version: str):
        return self._version(self.repo.db.connect(), r, name, version)

    def summary(self, repo_id: int) -> list[dict]:
        crates: dict[str, dict] = {}
        for x in self.repo.db.connect().execute(
                "SELECT name, version, description, yanked, published FROM cargo_versions WHERE repository_id=?"
                " ORDER BY id", (repo_id,)):
            c = crates.setdefault(x["name"], {"name": x["name"], "all": [], "live": []})
            c["all"].append(x["version"])
            if not x["yanked"]:
                c["live"].append(x["version"])
            c["updated"], c["description"] = x["published"], x["description"]
        return [{"name": c["name"], "latest": highest(c["live"] or c["all"]), "versions": len(c["all"]),
                 "yanked": not c["live"], "updated": c["updated"], "description": c["description"]}
                for c in sorted(crates.values(), key=lambda c: c["name"].lower())]

    def search(self, repo_id: int, text: str) -> list[dict]:
        words = norm(text).split()
        return [s for s in self.summary(repo_id)
                if all(w in norm(s["name"]) or w in norm(s["description"]) for w in words)]


class CargoProxy(CachedProxy):
    """Pull-through cache in front of crates.io (or another registry with a sparse index)."""

    fmt = "cargo"
    agent = "cargo proxy"

    def settings(self, r) -> dict:
        rc = self.rc(r)
        return {"upstream": rc.get("upstream", DEFAULT_UPSTREAM).rstrip("/"),
                "ttl": int(rc.get("metadata_ttl", 0)) or self.cfg.proxy_metadata_ttl,
                "max_file": int(rc.get("max_file_bytes", 0)) or self.cfg.cargo_max_file_bytes}

    def cached_crates(self, r) -> list[str]:
        return sorted(x["path"].rsplit("/", 1)[-1] for x in self.repo.db.connect().execute(
            "SELECT path FROM proxy_cache WHERE repository_id=? AND path LIKE 'index/%/%'", (r["id"],)))

    async def fetch(self, r, key: str, path: str, fresh: bool = False) -> tuple[bytes, str]:
        """(an index file or config.json exactly as the upstream sent it, cache note)."""
        import httpx

        s = self.settings(r)
        row = self.cached(r, key)

        def load(note: str):
            self.touch(r, key, row, fetched=(note == "revalidated"))
            return self.local(r, key).read_bytes(), note

        if row is not None and not fresh and self.age(row) < s["ttl"]:
            return load("hit")
        headers = {"If-None-Match": row["etag"]} if row is not None and row["etag"] else {}
        try:
            resp = await self.client().get(f"{s['upstream']}/{path}", headers=headers)
        except httpx.HTTPError as e:
            if row is not None:
                return load("stale")
            raise UpstreamError(f"upstream unreachable: {e.__class__.__name__}") from None
        if resp.status_code == 304 and row is not None:
            return load("revalidated")
        if resp.status_code in (404, 410, 451):
            raise NotFound(f"upstream has no {path}")
        if resp.status_code != 200 or len(resp.content) > MAX_INDEX_BYTES:
            if row is not None:
                log.warning("upstream answered %s for %s; serving stale copy", resp.status_code, path)
                return load("stale")
            raise UpstreamError(f"upstream answered HTTP {resp.status_code}")
        self.store_bytes(r, key, resp.content, resp.headers.get("etag"), "text/plain")
        return resp.content, "miss"

    async def index(self, r, name: str, fresh: bool = False) -> tuple[bytes, str]:
        path = index_path(name)
        return await self.fetch(r, "index/" + path, path, fresh)

    async def config(self, r) -> dict:
        try:
            body, _ = await self.fetch(r, CONFIG_KEY, "config.json")
            conf = json.loads(body)
        except (NotFound, ValueError):
            conf = None
        if not isinstance(conf, dict) or not re.match(r"^https?://", str(conf.get("dl", ""))):
            raise UpstreamError("the upstream has no usable config.json; is it a sparse Cargo index?")
        return conf

    @staticmethod
    def find(index: bytes, version: str) -> dict | None:
        for line in index.splitlines():
            try:
                e = json.loads(line)
            except ValueError:
                continue
            if isinstance(e, dict) and e.get("vers") == version:
                return e
        return None

    @staticmethod
    def download_url(dl: str, name: str, version: str, cksum: str) -> str:
        """config.json's `dl` with its markers filled in, the way cargo does it."""
        if not re.search(r"\{(crate|version|prefix|lowerprefix|sha256-checksum)\}", dl):
            dl = dl.rstrip("/") + "/{crate}/{version}/download"
        lower = index_path(name).rsplit("/", 1)[0]
        prefix = {1: "1", 2: "2", 3: f"3/{name[0]}"}.get(len(name), f"{name[:2]}/{name[2:4]}")
        for k, v in (("crate", name), ("version", quote(version)), ("prefix", prefix), ("lowerprefix", lower),
                     ("sha256-checksum", cksum)):
            dl = dl.replace("{" + k + "}", v)
        return dl

    async def crate(self, r, name: str, version: str, cache_control: str):
        from fastapi.responses import FileResponse, Response, StreamingResponse
        import httpx

        s = self.settings(r)
        key = f"crates/{name.lower()}/{name.lower()}-{version}.crate"
        row = self.cached(r, key)
        if row is not None:
            self.touch(r, key, row)
            return FileResponse(self.local(r, key), media_type="application/gzip",
                                headers={"X-Alloy-Cache": "hit", "Cache-Control": cache_control})
        body, note = await self.index(r, name)
        entry = self.find(body, version)
        if entry is None and note == "hit":  # published since our copy of the index
            entry = self.find((await self.index(r, name, fresh=True))[0], version)
        if entry is None:
            raise NotFound(f"upstream has no {name} {version}")
        cksum = str(entry.get("cksum", ""))
        if not re.match(r"^[0-9a-f]{64}$", cksum):
            raise UpstreamError(f"the upstream index has no checksum for {name} {version}")
        url = self.download_url((await self.config(r))["dl"], check_name(entry.get("name"), UpstreamError), version, cksum)
        client = self.client()
        try:
            resp = await client.send(client.build_request("GET", url), stream=True)
        except httpx.HTTPError as e:
            raise UpstreamError(f"upstream unreachable: {e.__class__.__name__}") from None
        if resp.status_code != 200:
            await resp.aclose()
            if resp.status_code in (403, 404, 410):
                raise NotFound(f"upstream has no file for {name} {version}")
            raise UpstreamError(f"upstream answered HTTP {resp.status_code}")
        length = resp.headers.get("content-length")
        if length and length.isdigit() and int(length) > s["max_file"]:
            await resp.aclose()
            return Response(status_code=302, headers={"Location": url, "X-Alloy-Cache": "redirect"})
        h = {"X-Alloy-Cache": "miss", "Cache-Control": cache_control}
        if length and length.isdigit():
            h["Content-Length"] = length
        return StreamingResponse(self.tee(r, key, resp, "application/gzip", s["max_file"], want_sha256=cksum),
                                 media_type="application/gzip", headers=h)

    async def search(self, r, text: str, size: int) -> tuple[list[dict], int]:
        """(crates, total) from the upstream's search; nothing is cached. ([], 0) if it has none."""
        import httpx

        try:
            api = (await self.config(r)).get("api")
            if not api:
                return [], 0
            resp = await self.client().get(f"{str(api).rstrip('/')}/api/v1/crates", params={"q": text, "per_page": size})
            doc = resp.json() if resp.status_code == 200 else {}
            return ([{"name": c["name"], "max_version": c["max_version"], "description": c.get("description")}
                     for c in doc.get("crates", [])], int(doc.get("meta", {}).get("total", 0)))
        except (httpx.HTTPError, UpstreamError, ValueError, KeyError, TypeError, AttributeError):
            return [], 0


def browse_href(r, path: str) -> str:
    base = f"/cargo/{quote(r['name'])}/"
    if path.startswith("index/"):
        return base + quote(path[len("index/"):])
    if path.startswith("crates/"):
        _, name, fname = path.split("/", 2)
        return base + f"crates/{quote(name)}/{quote(fname[len(name) + 1:-len('.crate')])}/download"
    return base + quote(path)
