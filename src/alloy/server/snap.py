"""Snap packages: a caching proxy in front of the Snap Store (api.snapcraft.io).

snapd itself can only talk to Canonical's store (or a store proxy that Canonical has signed a `store`
assertion for), so Alloy does not pretend to be a store. Instead it does what `snap download` does and
caches the result:

    /snap/<repo>/info/<name>                      the store's channel map for a snap (JSON, cached 5 min)
    /snap/<repo>/resolve/<name>?channel=&arch=    one revision: version, sha3-384, size, and the two URLs below
    /snap/<repo>/download/<snap-id>_<rev>.snap    the snap file (never changes, cached until pruned)
    /snap/<repo>/assertions/<sha3-384 hex>.assert the signed assertions snapd needs to install that file

Then, on the machine: `sudo snap ack X.assert && sudo snap install X.snap` (or `alloyctl snap-download`).
snapd checks every assertion against Canonical's root key, built into snapd, and the file against the
sha3-384 in the snap-revision assertion, so neither Alloy nor its cache can change what gets installed.
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import logging
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import quote

from .. import metadata as md
from .apt import UpstreamError, cached_path, keep_within_limit
from .service import AlloyError, NotFound

log = logging.getLogger("alloy.snap")

DEFAULT_UPSTREAM = "https://api.snapcraft.io"
SERIES = "16"
NAME_RE = re.compile(r"^(?=.*[a-z])[a-z0-9](?:-?[a-z0-9]){0,39}$")
SNAP_ID_RE = re.compile(r"^[A-Za-z0-9]{32}$")
FILE_RE = re.compile(r"^([A-Za-z0-9]{32})_([0-9]{1,10})\.snap$")
DIGEST_HEX_RE = re.compile(r"^[0-9a-f]{96}$")
KEY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{64}$")
ACCOUNT_RE = re.compile(r"^[A-Za-z0-9-]{1,64}$")
RISKS = ("stable", "candidate", "beta", "edge")
ARCHES = ("amd64", "arm64", "armhf", "i386", "ppc64el", "s390x", "riscv64")
INFO_FIELDS = "base,confinement,download,revision,summary,type,version"
MAX_SMALL = 16 * 1024**2
ASSERTION_TYPE = "application/x.ubuntu.assertion"

# Built into snapd: never sent, and `snap ack` doesn't need them.
TRUSTED = {("account", ("canonical",)),
           ("account-key", ("-CvQKAwRQ5h3Ffn10FILJoEZUXOv6km9FwA80-Rcj-f-6jadQ89VRswHNiEB9Lxk",))}


class BadRequest(AlloyError):
    status = 400


def check_name(name: str) -> str:
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise NotFound(f"not a valid snap name: {name!r}")
    return name


def parse_channel(channel: str) -> tuple[str, str]:
    """'stable' -> ('latest', 'stable'); '8.x/beta' -> ('8.x', 'beta'); '8.x' -> ('8.x', 'stable')."""
    parts = [p for p in (channel or "stable").split("/") if p]
    if not parts or len(parts) > 3:
        raise BadRequest(f"bad channel {channel!r}")
    if len(parts) == 1:
        return ("latest", parts[0]) if parts[0] in RISKS else (parts[0], "stable")
    if parts[0] in RISKS:  # risk/branch
        raise BadRequest(f"branches are not supported: {channel!r}")
    if parts[1] not in RISKS:
        raise BadRequest(f"bad risk in channel {channel!r} (want one of {', '.join(RISKS)})")
    if len(parts) == 3:
        raise BadRequest(f"branches are not supported: {channel!r}")
    return parts[0], parts[1]


def pick(info: dict, channel: str, arch: str) -> dict:
    """The channel-map entry snapd would install. A closed risk follows the next more stable one."""
    track, risk = parse_channel(channel)
    entries = [e for e in info.get("channel-map") or []
               if e.get("channel", {}).get("architecture") == arch and e.get("channel", {}).get("track") == track]
    for want in reversed(RISKS[:RISKS.index(risk) + 1]):
        for e in entries:
            if e["channel"].get("risk") == want:
                return e
    tracks = sorted({e.get("channel", {}).get("track") for e in info.get("channel-map") or []
                     if e.get("channel", {}).get("architecture") == arch} - {None})
    archs = sorted({e.get("channel", {}).get("architecture") for e in info.get("channel-map") or []} - {None})
    if not tracks:
        raise NotFound(f"{info.get('name')} has no {arch} build (has: {', '.join(archs) or 'none'})")
    raise NotFound(f"{info.get('name')} has nothing in {track}/{risk} for {arch} (tracks: {', '.join(tracks)})")


def digest_to_store(hexdigest: str) -> str:
    """The store names a file's sha3-384 in unpadded URL-safe base64; Alloy's URLs use hex."""
    return base64.urlsafe_b64encode(bytes.fromhex(hexdigest)).decode().rstrip("=")


# --- assertions ------------------------------------------------------------------------------

def split_assertions(data: bytes) -> list[bytes]:
    """Split an assertion stream into single assertions (headers, optional body, signature)."""
    out, i = [], 0
    data = data.lstrip(b"\n")
    while i < len(data):
        end = data.find(b"\n\n", i)
        if end < 0:
            raise BadRequest("truncated assertion")
        headers = parse_headers(data[i:end])
        j = end + 2
        n = int(headers.get("body-length") or 0)
        if n:
            j += n
            if data[j:j + 2] != b"\n\n":
                raise BadRequest("bad assertion body")
            j += 2
        k = data.find(b"\n\n", j)
        k = len(data) if k < 0 else k
        out.append(data[i:k].rstrip(b"\n"))
        i = k
        while data[i:i + 1] == b"\n":
            i += 1
    return out


def parse_headers(block: bytes) -> dict[str, str]:
    """Top-level `name: value` headers. Multi-line values (lists, maps) are skipped: nothing here needs them."""
    out: dict[str, str] = {}
    for line in block.decode("utf-8", "replace").split("\n"):
        if not line or line[0] in " \t":
            continue
        name, sep, value = line.partition(":")
        if sep:
            out[name] = value.strip()
    return out


def prerequisites(headers: dict[str, str]) -> list[tuple[str, tuple[str, ...]]]:
    """What snapd must already hold before it accepts this assertion: its signing key and the
    assertions it refers to (asserts/*.go Prerequisites())."""
    t = headers.get("type")
    out: list[tuple[str, tuple[str, ...]]] = []
    if t == "snap-revision":
        out += [("snap-declaration", (headers.get("series") or SERIES, headers.get("snap-id", ""))),
                ("account", (headers.get("developer-id", ""),))]
    elif t == "snap-declaration":
        out.append(("account", (headers.get("publisher-id", ""),)))
    elif t == "account-key":
        out.append(("account", (headers.get("account-id", ""),)))
    if headers.get("sign-key-sha3-384"):
        out.append(("account-key", (headers["sign-key-sha3-384"],)))
    return out


def _check_key(t: str, key: tuple[str, ...]) -> None:
    ok = {
        "account": lambda k: len(k) == 1 and ACCOUNT_RE.match(k[0]),
        "account-key": lambda k: len(k) == 1 and KEY_ID_RE.match(k[0]),
        "snap-declaration": lambda k: len(k) == 2 and k[0] == SERIES and SNAP_ID_RE.match(k[1]),
        "snap-revision": lambda k: len(k) == 1 and KEY_ID_RE.match(k[0]),
    }.get(t)
    if not ok or not ok(key):
        raise UpstreamError(f"unexpected assertion reference {t} {'/'.join(key)}")


# --- proxy -----------------------------------------------------------------------------------

class SnapProxy:
    def __init__(self, repo, files, transport=None):
        """`files` is the AptProxy whose streaming cache also holds .snap files."""
        self.repo = repo
        self.cfg = repo.cfg
        self.files = files
        self._transport = transport
        self._client = None

    def client(self):
        if self._client is None:
            import httpx

            from .. import __version__
            from .netguard import upstream_client

            self._client = upstream_client(
                self.cfg, self._transport, follow_redirects=True,
                timeout=httpx.Timeout(30.0, read=120.0),
                headers={"User-Agent": f"Alloy/{__version__} (snap proxy)", "Snap-Device-Series": SERIES},
            )
        return self._client

    async def close(self):
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    @staticmethod
    def upstream(r) -> str:
        return json.loads(r["config"] or "{}").get("upstream") or DEFAULT_UPSTREAM

    def _local(self, r, path: str) -> Path:
        return cached_path(self.cfg, "snap", r["name"], path)

    def _row(self, r, path: str):
        return self.repo.db.connect().execute(
            "SELECT * FROM proxy_cache WHERE repository_id=? AND path=?", (r["id"], path)).fetchone()

    def _store(self, r, path: str, body: bytes, ctype: str) -> None:
        local = self._local(r, path)
        local.parent.mkdir(parents=True, exist_ok=True)
        tmpdir = self.cfg.cache_dir / "snap" / ".tmp"
        tmpdir.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=tmpdir)
        with os.fdopen(fd, "wb") as f:
            f.write(body)
        os.chmod(tmp, 0o640)
        os.replace(tmp, local)
        now = md.iso(md.utcnow())
        with self.repo.db.connect() as conn:
            conn.execute(
                "INSERT INTO proxy_cache (repository_id, path, size, fetched, last_access, content_type)"
                " VALUES (?,?,?,?,?,?) ON CONFLICT(repository_id, path) DO UPDATE SET size=excluded.size,"
                " fetched=excluded.fetched, last_access=excluded.last_access, content_type=excluded.content_type",
                (r["id"], path, len(body), now, now, ctype))
        keep_within_limit(self.repo)

    async def _small(self, r, path: str, url: str, ttl: float, accept: str) -> tuple[bytes, str]:
        """A small upstream document through the cache: (body, 'hit'|'miss'|'stale')."""
        import httpx

        local = self._local(r, path)
        row = self._row(r, path)
        have = row is not None and local.is_file()
        if have and (md.utcnow() - md.parse_iso(row["fetched"])).total_seconds() < ttl:
            return local.read_bytes(), "hit"
        try:
            resp = await self.client().get(url, headers={"Accept": accept})
        except httpx.HTTPError as e:
            if have:
                log.warning("snap store %s failed (%s); serving stale copy", url, e)
                return local.read_bytes(), "stale"
            raise UpstreamError(f"snap store unreachable: {e.__class__.__name__}") from None
        if resp.status_code == 404:
            raise NotFound(f"the snap store has no {path}")
        if resp.status_code != 200 or len(resp.content) > MAX_SMALL:
            if have:
                log.warning("snap store %s answered %s; serving stale copy", url, resp.status_code)
                return local.read_bytes(), "stale"
            raise UpstreamError(f"snap store answered HTTP {resp.status_code}")
        self._store(r, path, resp.content, accept)
        return resp.content, "miss"

    # info and resolve
    async def info(self, r, name: str) -> tuple[dict, str]:
        check_name(name)
        ttl = float(json.loads(r["config"] or "{}").get("metadata_ttl", self.cfg.proxy_metadata_ttl))
        url = f"{self.upstream(r)}/v2/snaps/info/{quote(name)}?fields={INFO_FIELDS}"
        body, note = await self._small(r, f"info/{name}.json", url, ttl, "application/json")
        try:
            data = json.loads(body)
        except ValueError:
            raise UpstreamError("the snap store sent bad JSON") from None
        if not SNAP_ID_RE.match(str(data.get("snap-id", ""))):
            raise UpstreamError("the snap store sent no snap-id")
        return data, note

    async def resolve(self, r, name: str, channel: str, arch: str, base_url: str) -> dict:
        if arch not in ARCHES:
            raise BadRequest(f"unknown architecture {arch!r} (want one of {', '.join(ARCHES)})")
        info, note = await self.info(r, name)
        e = pick(info, channel, arch)
        rev = int(e["revision"])
        dl = e.get("download") or {}
        digest = str(dl.get("sha3-384", "")).lower()
        if not DIGEST_HEX_RE.match(digest):
            raise UpstreamError("the snap store sent no sha3-384 for this revision")
        snap_id = info["snap-id"]
        base = f"{base_url}/snap/{quote(r['name'])}"
        ch = e["channel"]
        return {
            "name": info.get("name", name), "snap_id": snap_id, "revision": rev, "version": e.get("version"),
            "channel": f"{ch.get('track')}/{ch.get('risk')}", "architecture": arch,
            "base": e.get("base"), "confinement": e.get("confinement"), "type": e.get("type"),
            "summary": (info.get("snap") or {}).get("summary") or e.get("summary"),
            "size": dl.get("size"), "sha3_384": digest,
            "file": f"{info.get('name', name)}_{rev}.snap", "assert_file": f"{info.get('name', name)}_{rev}.assert",
            "snap_url": f"{base}/download/{snap_id}_{rev}.snap",
            "assert_url": f"{base}/assertions/{digest}.assert",
            "cache": note,
        }

    def name_of(self, r, filename: str) -> str | None:
        """Which snap a download/ file name belongs to, going by the info documents seen so far (a client asks for
        info or resolve first, which is where it learns the file name)."""
        for name in self.cached_names(r):
            try:
                if json.loads(self._local(r, f"info/{name}.json").read_bytes()).get("snap-id") == filename.partition("_")[0]:
                    return name
            except (OSError, ValueError):
                continue
        return None

    # files
    async def download(self, r, filename: str):
        m = FILE_RE.match(filename)
        if not m:
            raise NotFound(f"not a snap file name: {filename!r} (want <snap-id>_<revision>.snap)")
        url = f"{self.upstream(r)}/api/v1/snaps/download/{filename}"
        return await self.files.get(r, f"download/{filename}", url=url, kind="immutable",
                                    media_type="application/vnd.snap")

    # assertions
    async def _assertion(self, r, t: str, key: tuple[str, ...]) -> bytes:
        _check_key(t, key)
        path = f"assertions/{t}/{'/'.join(key)}"
        url = f"{self.upstream(r)}/v2/assertions/{t}/{'/'.join(quote(k, safe='') for k in key)}"
        # Assertions can gain new revisions (a snap's declaration, a revoked key), so re-check daily.
        body, _ = await self._small(r, path, url, 86400, ASSERTION_TYPE)
        parts = split_assertions(body)
        if len(parts) != 1:
            raise UpstreamError(f"expected one {t} assertion, got {len(parts)}")
        if parse_headers(parts[0].split(b"\n\n", 1)[0]).get("type") != t:
            raise UpstreamError(f"asked for a {t} assertion, got something else")
        return parts[0]

    async def assertions(self, r, hexdigest: str) -> bytes:
        """snap-revision for the file plus everything it depends on, prerequisites first, like the
        .assert file `snap download` writes."""
        if not DIGEST_HEX_RE.match(hexdigest):
            raise NotFound("not a sha3-384 digest")
        out: list[bytes] = []
        seen: set = set()

        async def add(t: str, key: tuple[str, ...]):
            if (t, key) in seen or (t, key) in TRUSTED:
                return
            seen.add((t, key))
            a = await self._assertion(r, t, key)
            for pt, pk in prerequisites(parse_headers(a.split(b"\n\n", 1)[0])):
                await add(pt, pk)
            out.append(a)

        await add("snap-revision", (digest_to_store(hexdigest),))
        return b"\n\n".join(out) + b"\n"

    def cached_names(self, r) -> list[str]:
        rows = self.repo.db.connect().execute(
            "SELECT path FROM proxy_cache WHERE repository_id=? AND path LIKE 'info/%' ORDER BY path", (r["id"],))
        return [x["path"][5:-5] for x in rows]
