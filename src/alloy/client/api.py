"""alloyctl as a library: the MISERY installer and Forge scripts import this.

    from alloy.client.api import Client
    c = Client("https://alloy.tg11.org")
    files = c.pull("misery-loader", "stable", "C:/Games/MISERY/loader")
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Iterable

from .. import __version__, crypto, formats
from .trust import TrustError, TrustStore

DEFAULT_SERVER = "https://alloy.tg11.org"
# Above this many bytes in one release, publish uploads in chunks (Cloudflare drops requests over 100 MB).
CHUNKED_ABOVE = 64 * 1024 * 1024

# The server's naming rules, checked before anything is uploaded (service.NAME_RE and friends).
PACKAGE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
VERSION_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_-]{0,63}$")
ASSET_RE = re.compile(r"^[0-9A-Za-z][0-9A-Za-z.+_ ()-]{0,199}$")
CHANNEL_RE = re.compile(r"^[a-z][a-z0-9_-]{0,31}$")


def check_publish_names(package: str, version: str, names: list[str], channel: str | None = None) -> None:
    if not PACKAGE_RE.match(package):
        hint = f" (try {re.sub(r'[^a-z0-9._-]+', '-', package.lower()).strip('-._')!r})" if package else ""
        raise ValueError(f"package name {package!r}: lowercase letters, digits, '.', '_' and '-' only{hint}")
    if not VERSION_RE.match(version):
        raise ValueError(f"version {version!r}: letters, digits, '.', '+', '_' and '-', starting with a letter or digit")
    for n in names:
        if not ASSET_RE.match(n):
            raise ValueError(f"file name {n!r}: letters, digits, spaces and . + _ - ( ), starting with a letter or digit")
    if len(set(names)) != len(names):
        raise ValueError("two files have the same name")
    if channel is not None and not CHANNEL_RE.match(channel):
        raise ValueError(f"channel {channel!r}: lowercase letters, digits, '_' and '-', starting with a letter")
USER_AGENT = f"alloyctl/{__version__}"


def config_dir() -> Path:
    if os.environ.get("ALLOY_HOME"):
        return Path(os.environ["ALLOY_HOME"])
    if sys.platform == "win32":
        return Path(os.environ.get("APPDATA", Path.home())) / "Alloy"
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "alloy"



class _SameOriginAuthRedirect(urllib.request.HTTPRedirectHandler):
    """Follow redirects, but never carry the Authorization header to another host. urllib would forward it as
    is: that would hand an Alloy token to the object store a download redirects to (and S3/R2 refuse a request
    that is both presigned and carries Authorization)."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            a, b = urllib.parse.urlsplit(req.full_url), urllib.parse.urlsplit(new.full_url)
            if (a.scheme, a.netloc) != (b.scheme, b.netloc):
                new.remove_header("Authorization")
        return new


_opener = urllib.request.build_opener(_SameOriginAuthRedirect)

class HTTPError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(f"HTTP {status}: {message}")
        self.status = status


class UrllibTransport:
    def __init__(self, base: str, timeout: float = 60):
        self.base = base.rstrip("/")
        self.timeout = timeout

    def request(self, method: str, path: str, body=None, headers: dict | None = None) -> tuple[int, bytes]:
        req = urllib.request.Request(self.base + path, data=body, method=method,
                                     headers={"User-Agent": USER_AGENT, **(headers or {})})
        try:
            with _opener.open(req, timeout=self.timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def download(self, path: str, out: BinaryIO, headers: dict | None = None) -> int:
        req = urllib.request.Request(self.base + path, headers={"User-Agent": USER_AGENT, **(headers or {})})
        try:
            with _opener.open(req, timeout=self.timeout) as r:
                shutil.copyfileobj(r, out, 1 << 20)
                return r.status
        except urllib.error.HTTPError as e:
            return e.code


@dataclass
class PulledFile:
    name: str
    path: Path
    size: int
    sha256: str
    downloaded: int = -1  # bytes fetched for it: less than `size` when it was patched from an older copy


class _Multipart:
    """Streaming multipart/form-data body with a known length (no whole-file buffering)."""

    def __init__(self, fields: dict[str, str], files: list[Path]):
        self.boundary = "alloy-" + uuid.uuid4().hex
        b = self.boundary.encode()
        self.parts: list[bytes | Path] = []
        for k, v in fields.items():
            self.parts.append(b"--" + b + b"\r\nContent-Disposition: form-data; name=\"" + k.encode()
                              + b"\"\r\n\r\n" + v.encode() + b"\r\n")
        for f in files:
            name = f.name.replace('"', "")
            self.parts.append(b"--" + b + b"\r\nContent-Disposition: form-data; name=\"files\"; filename=\""
                              + name.encode() + b"\"\r\nContent-Type: application/octet-stream\r\n\r\n")
            self.parts.append(f)
            self.parts.append(b"\r\n")
        self.parts.append(b"--" + b + b"--\r\n")
        self.length = sum(p.stat().st_size if isinstance(p, Path) else len(p) for p in self.parts)

    def __iter__(self):
        for p in self.parts:
            if isinstance(p, Path):
                with open(p, "rb") as f:
                    while chunk := f.read(1 << 20):
                        yield chunk
            else:
                yield p


def token_dir() -> Path:
    """Where .altoken files live: ~/.alloy (a plain home folder, so sandboxed apps such as the
    Store build of a desktop app do not redirect it the way they redirect AppData)."""
    return Path(os.environ.get("ALLOY_TOKEN_DIR") or Path.home() / ".alloy")


def find_token(server: str, token_file: str | os.PathLike | None = None) -> str | None:
    """Token lookup order: explicit file, ALLOY_TOKEN, ALLOY_TOKEN_FILE, then the one
    ``~/.alloy/*.altoken`` whose server matches (or the only one that names no server)."""
    if token_file:
        return formats.TokenFile.load(token_file).token
    if os.environ.get("ALLOY_TOKEN"):
        return os.environ["ALLOY_TOKEN"].strip()
    if os.environ.get("ALLOY_TOKEN_FILE"):
        return formats.TokenFile.load(os.environ["ALLOY_TOKEN_FILE"]).token
    d = token_dir()
    if not d.is_dir():
        return None
    matches, unnamed = [], []
    for p in sorted(d.glob("*" + formats.EXT_TOKEN)):
        try:
            tf = formats.TokenFile.load(p)
        except (OSError, formats.FormatError):
            continue
        if tf.server and tf.server.rstrip("/") == server:
            matches.append(tf)
        elif not tf.server:
            unnamed.append(tf)
    if len(matches) == 1:
        return matches[0].token
    if len(matches) > 1:
        raise TrustError(f"several .altoken files in {d} match {server}; pick one with --token-file")
    return unnamed[0].token if len(unnamed) == 1 else None


class Client:
    def __init__(self, server: str = DEFAULT_SERVER, state_dir: Path | None = None, transport=None,
                 token: str | None = None, token_file: str | os.PathLike | None = None):
        self.server = server.rstrip("/")
        self.t = transport or UrllibTransport(self.server)
        slug = hashlib.sha256(self.server.encode()).hexdigest()[:12]
        self.trust = TrustStore(state_dir or config_dir() / "trust" / slug)
        self._token = token
        self._token_file = token_file
        self.retry_delay = 1.0  # seconds scale for chunk-upload back-off (tests set 0)

    @property
    def token(self) -> str | None:
        if self._token is None:
            self._token = find_token(self.server, self._token_file)
        return self._token

    @token.setter
    def token(self, value: str | None) -> None:
        self._token = value

    # --- trust -----------------------------------------------------------------------------
    def _read_auth(self) -> dict:
        """Authorization for reads of package manifests and files, so private packages work when the
        token may read them. Reads never fail for want of a token: public packages need none."""
        try:
            token = self.token
        except (TrustError, OSError, formats.FormatError):
            return {}
        return {"Authorization": f"Bearer {token}"} if token else {}

    def download_file(self, path: str, out: BinaryIO) -> int:
        h = self._read_auth()
        return self.t.download(path, out, headers=h) if h else self.t.download(path, out)

    def _get(self, path: str, auth: bool = False) -> bytes | None:
        status, body = self.t.request("GET", path, None, self._read_auth() if auth else None)
        if status == 404:
            return None
        if status != 200:
            raise HTTPError(status, body[:200].decode(errors="replace"))
        return body

    def bootstrap(self, root_file: Path | None = None, fingerprint: str | None = None) -> dict:
        if root_file is not None:
            env = formats.load_root(root_file)
        elif fingerprint:
            body = self._get("/v1/metadata/1.root.json")
            if body is None:
                raise TrustError("server has no root v1")
            env = json.loads(body)
        else:
            raise TrustError("give a .alroot file or the root fingerprint")
        self.trust.bootstrap(env, fingerprint)
        return self.refresh()

    def refresh(self) -> dict:
        """Update root, then verify the timestamp. Returns {"root":..., "timestamp":...}."""
        root = self.trust.update_root(lambda v: self._get(f"/v1/metadata/{v}.root.json"))
        body = self._get("/v1/metadata/timestamp.json", auth=True)  # private packages are listed for their readers only
        if body is None:
            raise TrustError("server has no timestamp yet")
        ts = self.trust.verify_timestamp(root, body)
        return {"root": root, "timestamp": ts}

    def manifest(self, package: str, refreshed: dict | None = None) -> dict:
        return self._manifest_with_body(package, refreshed)[0]

    def _manifest_with_body(self, package: str, refreshed: dict | None = None) -> tuple[dict, bytes]:
        r = refreshed or self.refresh()
        entry = r["timestamp"]["manifests"].get(package)
        if entry is None:
            raise TrustError(f"no package {package} on {self.server}")
        body = self._get(f"/v1/metadata/packages/{package}/{entry['version']}.json", auth=True)
        if body is None:
            raise TrustError(f"manifest for {package} missing")
        return self.trust.verify_manifest(r["root"], r["timestamp"], package, body), body

    @staticmethod
    def resolve(manifest: dict, ref: str) -> str:
        if ref in manifest["channels"]:
            return manifest["channels"][ref]
        if ref in manifest["versions"]:
            return ref
        raise TrustError(f"{manifest['name']} has no channel or version {ref!r}")

    # --- pull ------------------------------------------------------------------------------
    def pull(self, package: str, ref: str = "stable", dest: Path | str = ".",
             only: Iterable[str] | None = None, bases: Iterable[Path | str] = (), delta: bool = True) -> list[PulledFile]:
        """Download a release's files into `dest`, each checked against the signed manifest. If the server offers
        patches and an older version's file is in `dest` or in `bases` (files or folders), only the difference is
        downloaded; `delta=False` always downloads whole files."""
        from .deltas import DeltaSource

        m = self.manifest(package)
        version = self.resolve(m, ref)
        assets = m["versions"][version]["assets"]
        if only:
            wanted = set(only)
            assets = [a for a in assets if a["name"] in wanted]
        dest = Path(dest)
        dest.mkdir(parents=True, exist_ok=True)
        source = DeltaSource(self, package, version, [dest, *bases]) if delta else None
        out = []
        for a in assets:
            name = Path(a["name"]).name  # no path components from the server
            target = dest / name
            fd, tmp = tempfile.mkstemp(dir=dest, prefix=".alloy-")
            try:
                os.close(fd)
                got = source.fetch(a, Path(tmp)) if source else None
                if got is None:
                    with open(tmp, "wb") as f:
                        status = self.download_file(f"/files/{package}/{urllib.parse.quote(version)}/{urllib.parse.quote(a['name'])}", f)
                    if status != 200:
                        raise HTTPError(status, f"download of {a['name']} failed")
                    got = a["size"]
                h = hashlib.sha256()
                size = 0
                with open(tmp, "rb") as f:
                    while chunk := f.read(1 << 20):
                        h.update(chunk)
                        size += len(chunk)
                if size != a["size"] or h.hexdigest() != a["sha256"]:
                    raise TrustError(f"{a['name']}: size or SHA-256 does not match the signed manifest")
                os.replace(tmp, target)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            out.append(PulledFile(name, target, a["size"], a["sha256"], got))
        return out

    def latest(self, package: str, channel: str = "stable") -> str:
        """Verified update check: the version a channel points at."""
        return self.resolve(self.manifest(package), channel)

    # --- write -----------------------------------------------------------------------------
    def _auth(self) -> dict:
        if not self.token:
            raise TrustError(f"no token: put a .altoken file in {token_dir()}, set ALLOY_TOKEN, or pass --token-file")
        return {"Authorization": f"Bearer {self.token}"}

    def _check(self, status: int, body: bytes) -> dict:
        try:
            data = json.loads(body) if body else {}
        except ValueError:
            data = {"error": body[:200].decode(errors="replace")}
        if status >= 400:
            raise HTTPError(status, data.get("error") or data.get("detail") or str(data))
        return data

    def publish(self, package: str, version: str, files: list[Path], *, repository: str | None = None,
                description: str | None = None, changelog: str = "", readme: str = "",
                channel: str | None = None, chunked: bool | None = None, on_progress=None) -> dict:
        """Publish a new version. Releases over CHUNKED_ABOVE bytes go up in resumable chunks (one request
        per chunk) so proxies that cap a request's size, like Cloudflare's 100 MB, let them through."""
        files = [Path(f) for f in files]
        check_publish_names(package, version, [f.name for f in files], channel)
        for f in files:
            if not f.is_file():
                raise FileNotFoundError(f"no such file: {f}")
        total = sum(f.stat().st_size for f in files)
        if chunked is None:
            chunked = total > CHUNKED_ABOVE
        if chunked:
            return self._publish_chunked(package, version, files, repository=repository, description=description,
                                         changelog=changelog, readme=readme, channel=channel, on_progress=on_progress)
        fields = {"changelog": changelog, "readme": readme}
        for k, v in (("repository", repository), ("description", description), ("channel", channel)):
            if v is not None:
                fields[k] = v
        mp = _Multipart(fields, files)
        headers = {**self._auth(), "Content-Type": f"multipart/form-data; boundary={mp.boundary}",
                   "Content-Length": str(mp.length)}
        body = mp if isinstance(self.t, UrllibTransport) else b"".join(mp)
        try:
            status, resp = self.t.request("POST", f"/v1/packages/{package}/versions/{urllib.parse.quote(version)}",
                                          body, headers)
        except OSError as e:
            raise HTTPError(0, f"connection dropped while uploading {total} bytes ({e}); retry with --chunked") from None
        return self._check(status, resp)

    def _upload_one(self, path: Path, on_progress=None, retries: int = 5) -> dict:
        import time

        status, resp = self.t.request("POST", "/v1/uploads", b"", self._auth())
        if status == 404:
            raise HTTPError(404, "this server has no chunked uploads (Alloy < 0.13); upgrade it, or publish "
                                 "files under 100 MB each without a proxy in between")
        info = self._check(status, resp)
        uid, step = info["id"], min(int(info.get("chunk_bytes", 32 << 20)), int(info.get("max_chunk_bytes", 64 << 20)))
        size = path.stat().st_size
        h = hashlib.sha256()
        with open(path, "rb") as f:
            while chunk := f.read(1 << 20):
                h.update(chunk)
        # Loop until the server holds every byte. `known` turns true once the server has told us its size,
        # so an empty file still gets exactly one (empty) PUT.
        offset, failures, known = 0, 0, False
        with open(path, "rb") as f:
            while not known or offset < size:
                f.seek(offset)
                chunk = f.read(step)
                try:
                    status, resp = self.t.request("PUT", f"/v1/uploads/{uid}?offset={offset}", chunk,
                                                  {**self._auth(), "Content-Type": "application/octet-stream"})
                except OSError as e:
                    status, resp = 0, str(e).encode()
                if status in (200, 409):  # 409: the server holds a different amount, carry on from there
                    try:
                        offset, known = int(json.loads(resp)["size"]), True
                        if status == 200:
                            failures = 0
                            if on_progress:
                                on_progress(path.name, offset, size)
                        continue
                    except (ValueError, KeyError, TypeError):
                        pass
                if 400 <= status < 500 and status not in (408, 409, 429):
                    self._check(status, resp)
                failures += 1
                if failures > retries:
                    raise HTTPError(status, f"upload of {path.name} kept failing at byte {offset}: "
                                            f"{resp[:200].decode(errors='replace')}")
                time.sleep(min(30, 2 ** failures) * self.retry_delay)
                try:  # ask how much really arrived before resending
                    st, r = self.t.request("GET", f"/v1/uploads/{uid}", None, self._auth())
                    if st == 200:
                        offset, known = int(json.loads(r)["size"]), True
                except (OSError, ValueError, KeyError):
                    pass
        if offset != size:
            raise HTTPError(0, f"upload of {path.name}: server holds {offset} of {size} bytes")
        return {"upload": uid, "name": path.name, "size": size, "sha256": h.hexdigest()}

    def _publish_chunked(self, package: str, version: str, files: list[Path], *, repository=None, description=None,
                         changelog: str = "", readme: str = "", channel=None, on_progress=None) -> dict:
        parts = [self._upload_one(f, on_progress) for f in files]
        body = {"files": parts, "changelog": changelog, "readme": readme}
        for k, v in (("repository", repository), ("description", description), ("channel", channel)):
            if v is not None:
                body[k] = v
        status, resp = self.t.request(
            "POST", f"/v1/packages/{package}/versions/{urllib.parse.quote(version)}/from-uploads",
            json.dumps(body).encode(), {**self._auth(), "Content-Type": "application/json"})
        return self._check(status, resp)

    def promote(self, package: str, version: str, channel: str) -> dict:
        status, resp = self.t.request("PUT", f"/v1/packages/{package}/channels/{channel}",
                                      json.dumps({"version": version}).encode(),
                                      {**self._auth(), "Content-Type": "application/json"})
        return self._check(status, resp)

    def delete(self, package: str, version: str) -> dict:
        status, resp = self.t.request("DELETE", f"/v1/packages/{package}/versions/{urllib.parse.quote(version)}",
                                      None, self._auth())
        return self._check(status, resp)

    # --- SSH keys for the read-only rsync service ----------------------------------------------
    def ssh_keys(self) -> dict:
        status, resp = self.t.request("GET", "/v1/ssh-keys", None, self._auth())
        return self._check(status, resp)

    def ssh_key_add(self, public_key: str, name: str = "", days: int = 365) -> dict:
        status, resp = self.t.request("POST", "/v1/ssh-keys",
                                      json.dumps({"public_key": public_key, "name": name, "days": days}).encode(),
                                      {**self._auth(), "Content-Type": "application/json"})
        return self._check(status, resp)

    def ssh_key_revoke(self, key_id: int) -> dict:
        status, resp = self.t.request("DELETE", f"/v1/ssh-keys/{int(key_id)}", None, self._auth())
        return self._check(status, resp)

    # --- sign-in (alloyctl login) -----------------------------------------------------------
    def login_start(self, client_name: str) -> dict:
        """Start a device login: returns device_code (keep secret), user_code, verification_uri, interval."""
        status, resp = self.t.request("POST", "/v1/cli/login", json.dumps({"client_name": client_name}).encode(),
                                      {"Content-Type": "application/json"})
        if status == 404:
            raise HTTPError(404, "this server has no sign-in set up; ask its admin for a token instead")
        return self._check(status, resp)

    def login_poll(self, device_code: str) -> tuple[str | None, dict]:
        """One poll. Returns (None, token info) once approved, else (error code, details)."""
        status, resp = self.t.request("POST", "/v1/cli/login/token", json.dumps({"device_code": device_code}).encode(),
                                      {"Content-Type": "application/json"})
        try:
            data = json.loads(resp) if resp else {}
        except ValueError:
            data = {}
        if status == 200 and data.get("token"):
            return None, data
        if status == 400 and data.get("error"):
            return data["error"], data
        raise HTTPError(status, data.get("error_description") or data.get("error") or resp[:200].decode(errors="replace"))

    def login(self, client_name: str, on_code=None, sleep=None, clock=None) -> dict:
        """Run the whole device login. `on_code(start_info)` shows the code to the person."""
        import time

        sleep = sleep or time.sleep
        clock = clock or time.monotonic
        start = self.login_start(client_name)
        if on_code:
            on_code(start)
        interval = max(1, int(start.get("interval", 3)))
        deadline = clock() + int(start.get("expires_in", 600))
        while clock() < deadline:
            sleep(interval)
            err, data = self.login_poll(start["device_code"])
            if err is None:
                return data
            if err == "slow_down":
                interval += 2
            elif err != "authorization_pending":
                raise HTTPError(400, data.get("error_description") or err)
        raise HTTPError(400, "the code expired before it was approved; run alloyctl login again")

    def whoami(self) -> dict:
        status, resp = self.t.request("GET", "/v1/tokens/current", None, self._auth())
        return self._check(status, resp)

    def revoke_current(self) -> dict:
        status, resp = self.t.request("DELETE", "/v1/tokens/current", None, self._auth())
        return self._check(status, resp)

    # --- apt -------------------------------------------------------------------------------
    def apt_key(self) -> tuple[list[str], bytes]:
        """The server's apt signing keys, keeping only those the verified root certifies.

        During a key rollover the server publishes the old and the new key together; both go into the
        keyring written here, so this machine keeps verifying whichever one the indexes are signed with.
        """
        from ..openpgp import OpenPGPError, armor, split_certificates

        root = self.refresh()["root"]
        allowed = (root.get("openpgp") or {}).get("apt") or []
        if not allowed:
            raise TrustError("this server's root does not certify an apt signing key yet")
        status, body = self.t.request("GET", "/apt/keys/alloy.asc")
        if status != 200:
            raise HTTPError(status, "could not fetch the apt key")
        try:
            certs = split_certificates(body)
        except (OpenPGPError, ValueError, IndexError) as e:
            raise TrustError(f"apt key is not a valid OpenPGP certificate: {e}") from None
        good = [(f, c) for f, c in certs if f in allowed]
        if not good:
            raise TrustError(f"apt key {', '.join(f for f, _ in certs)} is not certified by root "
                             f"v{root['version']}; refusing it")
        return [f for f, _ in good], armor("PUBLIC KEY BLOCK", b"".join(c for _, c in good)).encode()

    def apt_upload(self, repository: str, dist: str, files: list[Path], component: str = "main") -> dict:
        mp = _Multipart({"dist": dist, "component": component}, [Path(f) for f in files])
        headers = {**self._auth(), "Content-Type": f"multipart/form-data; boundary={mp.boundary}",
                   "Content-Length": str(mp.length)}
        body = mp if isinstance(self.t, UrllibTransport) else b"".join(mp)
        status, resp = self.t.request("POST", f"/v1/apt/{repository}/upload", body, headers)
        return self._check(status, resp)

    def apt_copy(self, repository: str, package: str, version: str, src: str, dest: str) -> dict:
        status, resp = self.t.request("POST", f"/v1/apt/{repository}/dists/{dest}/copy",
                                      json.dumps({"package": package, "version": version, "from": src}).encode(),
                                      {**self._auth(), "Content-Type": "application/json"})
        return self._check(status, resp)

    # --- snap ------------------------------------------------------------------------------
    def snap_download(self, name: str, repository: str = "snapcraft", channel: str = "stable",
                      arch: str | None = None, dest: Path | str = ".") -> dict:
        """What `snap download` does, through an Alloy snap proxy: the .snap and its .assert file.

        The file is checked against the sha3-384 the store published for it; snapd checks that digest
        again against the signed snap-revision assertion when it installs the file."""
        arch = arch or snap_arch()
        q = urllib.parse.urlencode({"channel": channel, "arch": arch})
        status, body = self.t.request("GET", f"/snap/{urllib.parse.quote(repository)}/resolve/"
                                             f"{urllib.parse.quote(name)}?{q}", None, self._read_auth())
        info = self._check(status, body)
        for k in ("file", "assert_file"):  # they become file names in dest: plain names only
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,200}", str(info.get(k, ""))):
                raise TrustError(f"the server sent an unusable file name: {info.get(k)!r}")
        for k in ("snap_id", "revision"):
            if not re.fullmatch(r"[A-Za-z0-9]{1,64}", str(info.get(k, ""))):
                raise TrustError(f"the server sent an unusable {k}: {info.get(k)!r}")
        if not re.fullmatch(r"[0-9a-f]{96}", str(info.get("sha3_384", ""))):
            raise TrustError("the server sent no usable sha3-384")
        dest = Path(dest)
        dest.mkdir(parents=True, exist_ok=True)
        base = f"/snap/{urllib.parse.quote(repository)}"
        snap_path = f"{base}/download/{info['snap_id']}_{info['revision']}.snap"
        fd, tmp = tempfile.mkstemp(dir=dest, prefix=".alloy-")
        try:
            with os.fdopen(fd, "wb") as f:
                status = self.download_file(snap_path, f)
            if status != 200:
                raise HTTPError(status, f"download of {info['file']} failed")
            h = hashlib.sha3_384()
            with open(tmp, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            if h.hexdigest() != info["sha3_384"]:
                raise TrustError(f"{info['file']}: sha3-384 {h.hexdigest()} is not the store's {info['sha3_384']}")
            os.replace(tmp, dest / info["file"])
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
        status, body = self.t.request("GET", f"{base}/assertions/{info['sha3_384']}.assert", None, self._read_auth())
        if status != 200:
            raise HTTPError(status, f"assertions for {info['file']}: {body[:200].decode(errors='replace')}")
        if b"type: snap-revision" not in body:
            raise TrustError(f"assertions for {info['file']} have no snap-revision")
        (dest / info["assert_file"]).write_bytes(body)
        return {**info, "snap_path": dest / info["file"], "assert_path": dest / info["assert_file"]}


def snap_arch() -> str:
    """This machine's architecture, as snapd and Debian name it."""
    import platform

    m = platform.machine().lower()
    return {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64", "armv7l": "armhf",
            "armv8l": "armhf", "i686": "i386", "i386": "i386", "ppc64le": "ppc64el", "s390x": "s390x",
            "riscv64": "riscv64"}.get(m, m)


# --- .alloy offline bundles -----------------------------------------------------------------

def _download_to(client: "Client", package: str, version: str, asset: dict, dest_dir: Path) -> Path:
    fd, tmp = tempfile.mkstemp(dir=dest_dir, prefix=".alloy-")
    with os.fdopen(fd, "wb") as f:
        status = client.download_file(
            f"/files/{package}/{urllib.parse.quote(version)}/{urllib.parse.quote(asset['name'])}", f)
    if status != 200:
        os.unlink(tmp)
        raise HTTPError(status, f"download of {asset['name']} failed")
    return Path(tmp)


def export_bundle(client: "Client", package: str, ref: str, out: Path | str) -> dict:
    """Verify a release online, then write it with its whole trust chain to one .alloy file."""
    from . import bundle

    refreshed = client.refresh()
    manifest, body = client._manifest_with_body(package, refreshed)
    version = client.resolve(manifest, ref)
    roots = []
    for v in range(1, refreshed["root"]["version"] + 1):
        rb = client._get(f"/v1/metadata/{v}.root.json")
        if rb is None:
            raise TrustError(f"server is missing root v{v}")
        roots.append(rb)
    ts = client._get("/v1/metadata/timestamp.json", auth=True) or b""
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(dir=out.parent, prefix=".alloy-export-"))
    try:
        files = []
        for a in manifest["versions"][version]["assets"]:
            p = _download_to(client, package, version, a, work)
            if p.stat().st_size != a["size"] or bundle.sha256_file(p) != a["sha256"]:
                raise TrustError(f"{a['name']}: size or SHA-256 does not match the signed manifest")
            files.append((a["name"], p))
        info = bundle.write(out, client.server, package, version, ref, roots, body, ts, files)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    return info
