"""NuGet repositories: Windows and .NET package feeds for `dotnet`, Visual Studio, nuget.exe and Chocolatey.

Three kinds, like the npm and Cargo ones:

* hosted: `dotnet nuget push`, `nuget push` and `choco push` store the .nupkg here (in the blob store, so it can live
  in S3/R2 too). Versions are immutable. `nuget delete` unlists a version, as on nuget.org: it no longer shows up in
  searches or as the latest, but still installs by exact version. Deleting for good is `alloy nuget remove` (or
  DELETE /v1/nuget/<repo>/packages/<id>/versions/<version>).
* proxy: a pull-through cache in front of nuget.org (a V3 feed) or the Chocolatey Community Repository (a V2 feed).
  Version lists are kept for `metadata_ttl` and served stale if the upstream is down; .nupkg files are kept once they
  match the hash the upstream publishes. They pass through byte for byte, so package signatures still verify.
* group: one feed URL over several members. A package id is answered whole by the FIRST member that has it, never
  merged, so a private id can't be taken over by a public one (dependency confusion). Put hosted members first.

Every repository speaks both protocols, whatever its upstream speaks: V3 at /nuget/<repo>/v3/index.json and V2 (OData)
at /nuget/<repo>/v2/. In between, a package version is a plain dict, an "entry" (see entry_from_nuspec), which
nuget_feed.py reads from and writes to both.
"""

from __future__ import annotations

import asyncio
import base64
import binascii
import hashlib
import json
import logging
import re
import zipfile
import zlib
from pathlib import Path
from urllib.parse import quote, urljoin

from .. import metadata as md
from . import nuget_feed as feed
from .apt import UpstreamError
from .auth import Principal
from .nuget_feed import FeedError, parse_xml, text_of, version_key
from .proxycache import CachedProxy
from .service import AlloyError, Conflict, Forbidden, NotFound

log = logging.getLogger("alloy.nuget")

DEFAULT_UPSTREAM = "https://api.nuget.org/v3/index.json"
MAX_META_BYTES = 64 * 1024**2
MAX_NUSPEC_BYTES = 1024**2
MAX_ENTRIES = 100_000   # files in one .nupkg
MAX_PAGES = 400         # of a V2 feed or a V3 registration, for one package
PAGES_AT_ONCE = 8

ID_RE = re.compile(r"[A-Za-z0-9_]+(?:[.-][A-Za-z0-9_]+)*")


class PushError(AlloyError):
    status = 400


def check_id(name, exc=NotFound) -> str:
    if not isinstance(name, str) or len(name) > 100 or not ID_RE.fullmatch(name):
        raise exc(f"not a valid package id: {name!r}")
    return name


def _number(s) -> int:
    s = str(s or "").strip()
    return int(s) if s.isdecimal() and len(s) < 10 else 0


def check_version(version, exc=NotFound) -> str:
    """The normalized version ('1.0' -> '1.0.0', no build metadata): what identifies it."""
    norm = feed.normalize(version)
    if norm is None:
        raise exc(f"not a valid package version: {version!r}")
    return norm


# --- .nupkg files ---------------------------------------------------------------------------------

EXTRA_URLS = {"projectSourceUrl": "ProjectSourceUrl", "packageSourceUrl": "PackageSourceUrl", "docsUrl": "DocsUrl",
              "mailingListUrl": "MailingListUrl", "bugTrackerUrl": "BugTrackerUrl"}  # Chocolatey's nuspec additions


def entry_from_nuspec(nuspec: bytes) -> dict:
    """An entry from a .nuspec. The caller adds what it can't know: listed, published, size and hash."""
    try:
        root = parse_xml(nuspec)
    except FeedError as e:
        raise PushError(f"the .nuspec is not valid XML: {e}") from None
    meta = next((c for c in root if feed.local(c) == "metadata"), None)
    if feed.local(root) != "package" or meta is None:
        raise PushError("the .nuspec has no <metadata>")
    fields = {feed.local(c): c for c in meta}

    def get(name: str) -> str:
        return text_of(fields.get(name)).strip()

    def dep(d) -> dict:
        rng = (d.get("version") or "").strip()
        if len(rng) > 256 or re.search(r"[:|]", rng):  # the V2 feed packs dependencies as id:range:framework|...
            raise PushError(f"bad version range for dependency {d.get('id')!r}")
        return {"id": check_id(d.get("id"), PushError), "range": rng}

    groups, flat = [], []
    for c in fields.get("dependencies", ()):
        if feed.local(c) == "group":
            tfm = (c.get("targetFramework") or "").strip()
            if len(tfm) > 128 or re.search(r"[:|]", tfm):
                raise PushError(f"bad targetFramework: {tfm!r}")
            groups.append({"tfm": tfm, "deps": [dep(d) for d in c if feed.local(d) == "dependency"]})
        elif feed.local(c) == "dependency":
            flat.append(dep(c))
    if flat:
        groups.append({"tfm": "", "deps": flat})
    lic = fields.get("license")
    version = get("version")
    check_id(get("id"), PushError)
    check_version(version, PushError)
    return {
        "id": get("id"), "version": version, "title": get("title"), "authors": get("authors"),
        "description": get("description"), "summary": get("summary"), "tags": " ".join(get("tags").split()),
        "projectUrl": get("projectUrl"), "iconUrl": get("iconUrl"), "licenseUrl": get("licenseUrl"),
        "licenseExpression": get("license") if lic is not None and lic.get("type") == "expression" else "",
        "requireLicenseAcceptance": get("requireLicenseAcceptance").lower() == "true",
        "minClientVersion": str(meta.get("minClientVersion") or ""), "releaseNotes": get("releaseNotes"),
        "copyright": get("copyright"), "language": get("language"), "deps": groups,
        "types": [str(t.get("name")) for t in fields.get("packageTypes", ()) if t.get("name")],
        "extra": {v: ["", get(k)] for k, v in EXTRA_URLS.items() if get(k)},
    }


class _Seekable:
    """An uploaded file for zipfile: before Python 3.11, SpooledTemporaryFile has no seekable()."""

    def __init__(self, f):
        self.read, self.seek, self.tell = f.read, f.seek, f.tell

    def seekable(self) -> bool:
        return True


def read_nuspec(f) -> bytes:
    """The .nuspec inside a .nupkg (a path or a seekable file), after checking that the archive is sane."""
    if not isinstance(f, Path):
        f = _Seekable(f)
    try:
        with zipfile.ZipFile(f) as z:
            infos = z.infolist()
            if len(infos) > MAX_ENTRIES:
                raise PushError("the package holds too many files")
            for i in infos:
                parts = i.filename.replace("\\", "/").split("/")
                if ".." in parts or not parts[0] or ":" in parts[0]:
                    raise PushError(f"the package holds {i.filename!r}, which would unpack outside its folder")
            specs = [i for i in infos if "/" not in i.filename and i.filename.lower().endswith(".nuspec")]
            if len(specs) != 1:
                raise PushError(f"a package needs one .nuspec file at its root; this one has {len(specs)}")
            with z.open(specs[0]) as s:
                body = s.read(MAX_NUSPEC_BYTES + 1)
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError, RuntimeError, NotImplementedError, ValueError):
        raise PushError("the file is not a .nupkg (zip) package") from None
    if len(body) > MAX_NUSPEC_BYTES:
        raise PushError("the .nuspec is larger than 1 MiB")
    return body


class NugetService:
    """Hosted NuGet repositories."""

    def __init__(self, repo):
        self.repo = repo
        self.cfg = repo.cfg

    def _hosted(self, conn, name: str):
        r = conn.execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
        if r is None or r["format"] != "nuget":
            raise NotFound(f"no NuGet repository {name}")
        if r["type"] != "hosted":
            raise AlloyError(f"{name} is a {r['type']} repository; push to a hosted one")
        return r

    def _check_rights(self, who: Principal, r, package: str, action: str) -> None:
        if not who.may_use_repo(r["id"], action):
            raise Forbidden(f"token may not {action} in {r['name']}")
        # Scopes are matched in lower case (that is all they can hold); package ids may have capitals.
        if not who.allows(action, package.lower()):
            raise Forbidden(f"token may not {action} {package}")

    # --- writing ------------------------------------------------------------------------------

    def publish(self, who: Principal, repo_name: str, f, ip: str | None = None) -> dict:
        """f: a seekable file holding the .nupkg."""
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
        nuspec = read_nuspec(f)
        entry = entry_from_nuspec(nuspec)
        name, version = entry["id"], entry["version"]
        self._check_rights(who, r, name, "publish")
        if "SymbolsPackage" in entry["types"]:
            raise PushError("symbol packages (.snupkg) are not supported; push the .nupkg only")
        f.seek(0)
        h, size = hashlib.sha512(), 0
        while chunk := f.read(1024 * 1024):
            h.update(chunk)
            size += len(chunk)
        if size > self.cfg.max_upload_bytes:
            raise PushError(f"the package is too large (at most {self.cfg.max_upload_bytes} bytes)")
        f.seek(0)
        digest, _ = self.repo.storage.put(f, self.cfg.max_upload_bytes)
        now = md.iso(md.utcnow())
        norm = check_version(version, PushError)
        try:
            with self.repo.db.connect() as conn:
                r = self._hosted(conn, repo_name)
                x = conn.execute("SELECT version FROM nuget_versions WHERE repository_id=? AND lower_id=?"
                                 " AND norm_version=?", (r["id"], name.lower(), norm.lower())).fetchone()
                if x is not None:
                    raise Conflict(f"{name} {x['version']} is already published; push a new version")
                conn.execute(
                    "INSERT INTO nuget_versions (repository_id, name, lower_id, version, norm_version, entry, nuspec,"
                    " size, sha256, sha512, published, published_by) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (r["id"], name, name.lower(), version, norm.lower(), json.dumps(entry, separators=(",", ":")),
                     nuspec, size, digest, base64.b64encode(h.digest()).decode(), now, who.actor))
                self.repo.audit(conn, who.actor, "nuget.publish", f"{repo_name}/{name}@{version}",
                                {"sha256": digest, "size": size}, ip)
                self.repo.emit(conn, r, "publish", name, version, who.actor,
                               files=[{"name": f"{name}.{norm}.nupkg", "sha256": digest, "size": size}])
        finally:
            self.repo._gc_blobs([digest])
        return {"id": name, "version": version, "sha256": digest}

    def _version(self, conn, r, name: str, version: str):
        row = conn.execute("SELECT * FROM nuget_versions WHERE repository_id=? AND lower_id=? AND norm_version=?",
                           (r["id"], name.lower(), check_version(version).lower())).fetchone()
        if row is None:
            raise NotFound(f"no {name} {version} in {r['name']}")
        return row

    def set_listed(self, who: Principal, repo_name: str, name: str, version: str, listed: bool,
                   ip: str | None = None) -> None:
        """An unlisted version still installs by exact version, but is not found, offered or picked as the latest."""
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
            self._check_rights(who, r, name, "publish")
            row = self._version(conn, r, name, version)
            if bool(row["listed"]) == listed:
                return
            conn.execute("UPDATE nuget_versions SET listed=? WHERE id=?", (int(listed), row["id"]))
            self.repo.audit(conn, who.actor, "nuget.relist" if listed else "nuget.unlist",
                            f"{repo_name}/{row['name']}@{row['version']}", {}, ip)
            if not listed:
                self.repo.emit(conn, r, "yank", row["name"], row["version"], who.actor)

    def remove(self, who: Principal, repo_name: str, name: str, version: str, ip: str | None = None) -> None:
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
            self._check_rights(who, r, name, "delete")
            row = self._version(conn, r, name, version)
            conn.execute("DELETE FROM nuget_versions WHERE id=?", (row["id"],))
            self.repo.audit(conn, who.actor, "nuget.remove", f"{repo_name}/{row['name']}@{row['version']}", {}, ip)
            self.repo.emit(conn, r, "delete", row["name"], row["version"], who.actor)
        self.repo._gc_blobs([row["sha256"]])

    # --- reading ------------------------------------------------------------------------------

    @staticmethod
    def _entry(row) -> dict:
        e = json.loads(row["entry"])
        e.update(listed=bool(row["listed"]), published=row["published"], size=row["size"], hash=row["sha512"],
                 algo="SHA512")
        return e

    def versions(self, r, name: str) -> list[dict]:
        """Every version's entry, oldest version first; empty if there is no such package."""
        return sorted((self._entry(x) for x in self.repo.db.connect().execute(
            "SELECT * FROM nuget_versions WHERE repository_id=? AND lower_id=?", (r["id"], name.lower()))),
            key=lambda e: version_key(e["version"]))

    def claims(self, r, name: str) -> bool:
        return self.repo.db.connect().execute("SELECT 1 FROM nuget_versions WHERE repository_id=? AND lower_id=?",
                                              (r["id"], name.lower())).fetchone() is not None

    def package(self, r, name: str, version: str):
        return self._version(self.repo.db.connect(), r, name, version)

    def all(self, repo_id: int) -> list[list[dict]]:
        """Each package's entries (as versions() gives them), by package id."""
        packages: dict[str, list[dict]] = {}
        for x in self.repo.db.connect().execute(
                "SELECT * FROM nuget_versions WHERE repository_id=? ORDER BY lower_id", (repo_id,)):
            packages.setdefault(x["lower_id"], []).append(self._entry(x))
        return [sorted(v, key=lambda e: version_key(e["version"])) for v in packages.values()]

    def summary(self, repo_id: int) -> list[dict]:
        out = []
        for entries in self.all(repo_id):
            live = [e for e in entries if e["listed"]]
            last = feed.latest(live or entries)
            out.append({"name": last["id"], "latest": last["version"], "versions": len(entries), "unlisted": not live,
                        "updated": max(e["published"] for e in entries),
                        "description": last["summary"] or last["description"][:300]})
        return out


# --- proxies --------------------------------------------------------------------------------------

class NugetProxy(CachedProxy):
    """Pull-through cache in front of a V3 feed (upstream ends in index.json) or a V2 feed (anything else)."""

    fmt = "nuget"
    agent = "nuget proxy"

    def settings(self, r) -> dict:
        rc = self.rc(r)
        up = rc.get("upstream", DEFAULT_UPSTREAM).rstrip("/")
        return {"upstream": up, "v3": up.lower().endswith("index.json"),
                "ttl": int(rc.get("metadata_ttl", 0)) or self.cfg.proxy_metadata_ttl,
                "max_file": int(rc.get("max_file_bytes", 0)) or self.cfg.nuget_max_file_bytes}

    def cached_packages(self, r) -> list[str]:
        return sorted({x["path"].split("/")[1] for x in self.repo.db.connect().execute(
            "SELECT path FROM proxy_cache WHERE repository_id=? AND path LIKE 'packages/%/%'", (r["id"],))})

    # --- metadata -----------------------------------------------------------------------------

    async def get(self, url: str, params: dict | None = None) -> bytes:
        import httpx

        try:
            resp = await self.client().get(url, params=params)
        except (httpx.HTTPError, httpx.InvalidURL) as e:
            raise UpstreamError(f"upstream unreachable: {e.__class__.__name__}") from None
        if resp.status_code in (404, 410, 451):
            raise NotFound("the upstream has no such package or page")
        if resp.status_code != 200 or len(resp.content) > MAX_META_BYTES:
            raise UpstreamError(f"upstream answered HTTP {resp.status_code}")
        return resp.content

    async def get_json(self, url: str, params: dict | None = None):
        try:
            return json.loads(await self.get(url, params))
        except ValueError:
            raise UpstreamError("the upstream sent something that is not JSON") from None

    async def doc(self, r, key: str, load, fresh: bool = False):
        """(a JSON document made by load(), cache note): kept for the TTL, served stale if load() can't reach the
        upstream."""
        row = self.cached(r, key)
        if row is not None and not fresh and self.age(row) < self.settings(r)["ttl"]:
            self.touch(r, key, row)
            return json.loads(self.local(r, key).read_bytes()), "hit"
        try:
            made = await load()
        except UpstreamError as e:
            if row is None:
                raise
            log.warning("%s: %s; serving a stale %s", r["name"], e, key)
            return json.loads(self.local(r, key).read_bytes()), "stale"
        self.store_bytes(r, key, json.dumps(made, separators=(",", ":")).encode())
        return made, "miss"

    async def resource(self, r, *types: str) -> list[str]:
        """The URLs a V3 upstream lists for the first of these resource types that it has."""
        up = self.settings(r)["upstream"]

        async def load():
            found: dict[str, list[str]] = {}
            try:
                for x in (await self.get_json(up))["resources"]:
                    kinds = x["@type"] if isinstance(x["@type"], list) else [x["@type"]]
                    for t in kinds:
                        found.setdefault(t, []).append(urljoin(up, x["@id"]))
            except (KeyError, TypeError):
                raise UpstreamError("the upstream is not a NuGet V3 feed") from None
            except NotFound:
                raise UpstreamError("the upstream has no service index at that address") from None
            return found

        found, _ = await self.doc(r, "service.json", load)
        for t in types:
            if found.get(t):
                return found[t]
        return []

    async def base(self, r, *types: str) -> str:
        urls = await self.resource(r, *types)
        if not urls:
            raise UpstreamError(f"the upstream has no {types[0].split('/')[0]}")
        return urls[0].rstrip("/") + "/"

    def flat(self, r):
        return self.base(r, "PackageBaseAddress/3.0.0")

    def registration(self, r):
        return self.base(r, "RegistrationsBaseUrl/Versioned", "RegistrationsBaseUrl/3.6.0", "RegistrationsBaseUrl/3.4.0",
                         "RegistrationsBaseUrl/3.0.0-rc", "RegistrationsBaseUrl/3.0.0-beta", "RegistrationsBaseUrl")

    async def versions(self, r, name: str, fresh: bool = False) -> tuple[list[dict], str]:
        """(every version's entry, oldest version first; cache note)."""
        s, low = self.settings(r), check_id(name).lower()

        async def v3():
            url = f"{await self.registration(r)}{low}/index.json"
            pages = (await self.get_json(url))["items"][:MAX_PAGES]
            gate = asyncio.Semaphore(PAGES_AT_ONCE)

            async def leaves(page):
                if isinstance(page.get("items"), list):
                    return page["items"]
                async with gate:
                    return (await self.get_json(urljoin(url, page["@id"])))["items"]

            return [feed.entry_from_v3(x) for p in await asyncio.gather(*map(leaves, pages)) for x in p]

        async def v2():
            url, params, out = s["upstream"] + "/FindPackagesById()", {"id": f"'{low}'", "semVerLevel": "2.0.0"}, []
            for _ in range(MAX_PAGES):
                entries, more, _ = feed.read_v2(await self.get(url, params))
                out += entries
                if not more:
                    return out
                url, params = urljoin(url, more), None
            raise UpstreamError(f"the upstream lists too many versions of {name}")

        async def load():
            try:
                entries = await (v3() if s["v3"] else v2())
            except (FeedError, KeyError, TypeError, AttributeError) as e:
                raise UpstreamError(f"unreadable answer from the upstream ({e.__class__.__name__})") from None
            entries = {feed.normalize(e["version"]).lower(): e for e in entries if e["id"].lower() == low}
            if not entries:
                raise NotFound(f"upstream has no {name}")
            return sorted(entries.values(), key=lambda e: version_key(e["version"]))

        return await self.doc(r, f"meta/{low}.json", load, fresh)

    async def version_list(self, r, name: str) -> tuple[list[str], str]:
        """Normalized, lower-case versions, all that `dotnet restore` needs. Far smaller than versions() on V3."""
        low = check_id(name).lower()
        if not self.settings(r)["v3"]:
            entries, note = await self.versions(r, name)
            return [feed.normalize(e["version"]).lower() for e in entries], note

        async def load():
            d = await self.get_json(f"{await self.flat(r)}{low}/index.json")
            found = d.get("versions") if isinstance(d, dict) else None
            if not isinstance(found, list) or not all(feed.normalize(v) for v in found):
                raise UpstreamError("unreadable version list from the upstream")
            return found

        return await self.doc(r, f"flat/{low}.json", load)

    # --- packages -----------------------------------------------------------------------------

    @staticmethod
    def package_key(name: str, version: str) -> str:
        return f"packages/{name.lower()}/{name.lower()}.{version.lower()}.nupkg"

    async def source(self, r, name: str, version: str) -> tuple[str, tuple[str, str] | None]:
        """(download URL, (hash algorithm, hex digest) or None if the upstream publishes none)."""
        low, v = name.lower(), version.lower()
        if self.settings(r)["v3"]:
            url = f"{await self.flat(r)}{low}/{v}/{low}.{v}.nupkg"
            try:  # the hash is in the version's catalog entry, one step from its registration
                e = (await self.get_json(f"{await self.registration(r)}{low}/{quote(v)}.json")).get("catalogEntry")
                if isinstance(e, dict) and "packageHash" not in e:
                    e = e.get("@id")
                if isinstance(e, str):
                    e = await self.get_json(e)
            except (NotFound, AttributeError):
                e = None
            e = e if isinstance(e, dict) else {}
            h, algo = e.get("packageHash"), e.get("packageHashAlgorithm")
        else:
            entries, note = await self.versions(r, name)
            e = self.pick(entries, v)
            if e is None and note == "hit":  # published since our copy of the list
                e = self.pick((await self.versions(r, name, fresh=True))[0], v)
            if e is None or not e.get("src"):
                raise NotFound(f"upstream has no {name} {version}")
            url, h, algo = e["src"], e.get("hash"), e.get("algo")
        if not h:
            return url, None
        algo = str(algo or "SHA512").lower().replace("-", "")
        try:
            digest = base64.b64decode(str(h), validate=True).hex()
            if algo not in ("sha256", "sha512") or len(digest) != hashlib.new(algo).digest_size * 2:
                raise ValueError
        except (binascii.Error, ValueError):
            raise UpstreamError(f"the upstream's hash for {name} {version} is unreadable") from None
        return url, (algo, digest)

    @staticmethod
    def pick(entries: list[dict], version: str) -> dict | None:
        return next((e for e in entries if feed.normalize(e["version"]).lower() == version.lower()), None)

    async def package(self, r, name: str, version: str, cache_control: str):
        from fastapi.responses import FileResponse, Response, StreamingResponse
        import httpx

        s, key = self.settings(r), self.package_key(name, version)
        row = self.cached(r, key)
        if row is not None:
            self.touch(r, key, row)
            return FileResponse(self.local(r, key), media_type="application/octet-stream",
                                headers={"X-Alloy-Cache": "hit", "Cache-Control": cache_control})
        url, want = await self.source(r, name, version)
        client = self.client()
        try:
            resp = await client.send(client.build_request("GET", url), stream=True)
        except (httpx.HTTPError, httpx.InvalidURL) as e:
            raise UpstreamError(f"upstream unreachable: {e.__class__.__name__}") from None
        if resp.status_code != 200:
            await resp.aclose()
            if resp.status_code in (404, 410, 451):
                raise NotFound(f"upstream has no file for {name} {version}")
            raise UpstreamError(f"upstream answered HTTP {resp.status_code}")
        length = resp.headers.get("content-length")
        if length and length.isdigit() and int(length) > s["max_file"]:
            await resp.aclose()
            return Response(status_code=302, headers={"Location": url, "X-Alloy-Cache": "redirect"})
        h = {"X-Alloy-Cache": "miss", "Cache-Control": cache_control}
        if length and length.isdigit():
            h["Content-Length"] = length
        return StreamingResponse(self.tee(r, key, resp, "application/octet-stream", s["max_file"], want_digest=want),
                                 media_type="application/octet-stream", headers=h)

    async def nuspec(self, r, name: str, version: str) -> bytes:
        low, v = name.lower(), version.lower()
        key = f"nuspec/{low}/{v}.nuspec"
        row = self.cached(r, key)
        if row is not None:
            self.touch(r, key, row)
            return self.local(r, key).read_bytes()
        pkg = self.package_key(name, version)
        if self.cached(r, pkg) is None and self.settings(r)["v3"]:
            body = await self.get(f"{await self.flat(r)}{low}/{v}/{low}.nuspec")
        else:  # a V2 feed has no .nuspec of its own: take it out of the package
            if self.cached(r, pkg) is None:
                resp = await self.package(r, name, version, "")
                if hasattr(resp, "body_iterator"):
                    async for _ in resp.body_iterator:
                        pass
            if self.cached(r, pkg) is None:
                raise UpstreamError(f"{name} {version} is too large to read its .nuspec here")
            try:
                body = await asyncio.to_thread(read_nuspec, self.local(r, pkg))
            except PushError as e:
                raise UpstreamError(f"bad package from the upstream: {e}") from None
        self.store_bytes(r, key, body, ctype="application/xml")
        return body

    # --- search (nothing is cached) -----------------------------------------------------------

    async def search_v3(self, r, text: str, prerelease: bool, skip: int, take: int, ptype: str = "",
                        semver2: bool = True) -> tuple[list[dict], int]:
        """(hits, total) from a V3 upstream; a hit is its latest version's entry plus `all`, its versions."""
        params = {"q": text, "skip": str(skip), "take": str(take), "prerelease": str(prerelease).lower()}
        if semver2:
            params["semVerLevel"] = "2.0.0"
        if ptype:
            params["packageType"] = ptype
        last = UpstreamError("the upstream has no search")
        for url in await self.resource(r, "SearchQueryService/3.5.0", "SearchQueryService/3.0.0-rc",
                                       "SearchQueryService/3.0.0-beta", "SearchQueryService"):
            try:
                d = await self.get_json(url, params)
                return [feed.hit_from_v3(x) for x in d["data"]], int(d.get("totalHits") or 0)
            except (UpstreamError, NotFound) as e:  # nuget.org lists a second search service for when one is down
                last = UpstreamError(str(e))
            except (FeedError, KeyError, TypeError, ValueError, AttributeError):
                last = UpstreamError("unreadable search results from the upstream")
        raise last

    async def query_v2(self, r, kind: str, params: dict) -> tuple[list[dict], bool, int | None]:
        """(entries, is there more, total if asked for) from a V2 upstream's Packages() or Search()."""
        try:
            entries, more, count = feed.read_v2(await self.get(f"{self.settings(r)['upstream']}/{kind}()", params))
        except FeedError as e:
            raise UpstreamError(f"unreadable feed from the upstream: {e}") from None
        except NotFound:
            return [], False, 0
        seen = _number(params.get("$skip")) + len(entries)
        if "$inlinecount" in params and more and (count is None or count <= seen):
            # chocolatey.org gives the page's size as the total. Its $count is right.
            rest = {k: v for k, v in params.items() if k not in ("$skip", "$top", "$inlinecount", "$orderby")}
            try:
                count = _number((await self.get(f"{self.settings(r)['upstream']}/{kind}()/$count", rest)).decode("utf-8-sig"))
            except (UpstreamError, NotFound, UnicodeDecodeError):
                pass
            count = max(count or 0, seen + 1)
        return entries, bool(more), count

    # --- known vulnerabilities (`dotnet restore` warns about them) ------------------------------

    async def vulnerabilities(self, r) -> list[dict]:
        """The upstream's list of vulnerability files, [] if it has none."""
        if not self.settings(r)["v3"]:
            return []
        urls = await self.resource(r, "VulnerabilityInfo/6.7.0")
        if not urls:
            return []

        async def load():
            d = await self.get_json(urls[0])
            if not isinstance(d, list) or not all(isinstance(x, dict) and isinstance(x.get("@id"), str) for x in d):
                raise UpstreamError("unreadable vulnerability index from the upstream")
            return [{**x, "@id": urljoin(urls[0], x["@id"])} for x in d]

        return (await self.doc(r, "vulnerabilities/index.json", load))[0]

    async def vulnerability_file(self, r, number: int):
        files = await self.vulnerabilities(r)
        if number >= len(files):
            raise NotFound(f"no vulnerability file {number}")
        url = files[number]["@id"]
        key = f"vulnerabilities/{hashlib.sha256(url.encode()).hexdigest()[:32]}.json"
        return (await self.doc(r, key, lambda: self.get_json(url)))[0]


def browse_href(r, path: str) -> str:
    base = f"/nuget/{quote(r['name'])}/"
    parts = path.split("/")
    if parts[0] == "packages" and len(parts) == 3:
        version = parts[2][len(parts[1]) + 1:-len(".nupkg")]
        return f"{base}v3/flat/{parts[1]}/{quote(version)}/{quote(parts[2])}"
    if parts[0] == "nuspec" and len(parts) == 3:
        return f"{base}v3/flat/{parts[1]}/{quote(parts[2][:-len('.nuspec')])}/{parts[1]}.nuspec"
    if parts[0] == "meta":
        return f"{base}v3/registration/{parts[1][:-len('.json')]}/index.json"
    if parts[0] == "flat":
        return f"{base}v3/flat/{parts[1][:-len('.json')]}/index.json"
    return base + ("v3/index.json" if parts[0] == "service.json" else "v3/vulnerabilities/index.json")
