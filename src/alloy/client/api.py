"""alloyctl as a library: the MISERY installer and Forge scripts import this.

    from alloy.client.api import Client
    c = Client("https://alloy.tg11.org")
    files = c.pull("misery-loader", "stable", "C:/Games/MISERY/loader")
"""

from __future__ import annotations

import hashlib
import json
import os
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

from .. import __version__, crypto
from .trust import TrustError, TrustStore

DEFAULT_SERVER = "https://alloy.tg11.org"
USER_AGENT = f"alloyctl/{__version__}"


def config_dir() -> Path:
    if os.environ.get("ALLOY_HOME"):
        return Path(os.environ["ALLOY_HOME"])
    if sys.platform == "win32":
        return Path(os.environ.get("APPDATA", Path.home())) / "Alloy"
    return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "alloy"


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
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            return e.code, e.read()

    def download(self, path: str, out: BinaryIO) -> int:
        req = urllib.request.Request(self.base + path, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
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


class Client:
    def __init__(self, server: str = DEFAULT_SERVER, state_dir: Path | None = None, transport=None,
                 token: str | None = None):
        self.server = server.rstrip("/")
        self.t = transport or UrllibTransport(self.server)
        slug = hashlib.sha256(self.server.encode()).hexdigest()[:12]
        self.trust = TrustStore(state_dir or config_dir() / "trust" / slug)
        self.token = token or os.environ.get("ALLOY_TOKEN")

    # --- trust -----------------------------------------------------------------------------
    def _get(self, path: str) -> bytes | None:
        status, body = self.t.request("GET", path)
        if status == 404:
            return None
        if status != 200:
            raise HTTPError(status, body[:200].decode(errors="replace"))
        return body

    def bootstrap(self, root_file: Path | None = None, fingerprint: str | None = None) -> dict:
        if root_file is not None:
            env = json.loads(Path(root_file).read_text())
        elif fingerprint:
            body = self._get("/v1/metadata/1.root.json")
            if body is None:
                raise TrustError("server has no root v1")
            env = json.loads(body)
        else:
            raise TrustError("give a root.json file or the root fingerprint")
        self.trust.bootstrap(env, fingerprint)
        return self.refresh()

    def refresh(self) -> dict:
        """Update root, then verify the timestamp. Returns {"root":..., "timestamp":...}."""
        root = self.trust.update_root(lambda v: self._get(f"/v1/metadata/{v}.root.json"))
        body = self._get("/v1/metadata/timestamp.json")
        if body is None:
            raise TrustError("server has no timestamp yet")
        ts = self.trust.verify_timestamp(root, body)
        return {"root": root, "timestamp": ts}

    def manifest(self, package: str, refreshed: dict | None = None) -> dict:
        r = refreshed or self.refresh()
        entry = r["timestamp"]["manifests"].get(package)
        if entry is None:
            raise TrustError(f"no package {package} on {self.server}")
        body = self._get(f"/v1/metadata/packages/{package}/{entry['version']}.json")
        if body is None:
            raise TrustError(f"manifest for {package} missing")
        return self.trust.verify_manifest(r["root"], r["timestamp"], package, body)

    @staticmethod
    def resolve(manifest: dict, ref: str) -> str:
        if ref in manifest["channels"]:
            return manifest["channels"][ref]
        if ref in manifest["versions"]:
            return ref
        raise TrustError(f"{manifest['name']} has no channel or version {ref!r}")

    # --- pull ------------------------------------------------------------------------------
    def pull(self, package: str, ref: str = "stable", dest: Path | str = ".",
             only: Iterable[str] | None = None) -> list[PulledFile]:
        m = self.manifest(package)
        version = self.resolve(m, ref)
        assets = m["versions"][version]["assets"]
        if only:
            wanted = set(only)
            assets = [a for a in assets if a["name"] in wanted]
        dest = Path(dest)
        dest.mkdir(parents=True, exist_ok=True)
        out = []
        for a in assets:
            name = Path(a["name"]).name  # no path components from the server
            target = dest / name
            fd, tmp = tempfile.mkstemp(dir=dest, prefix=".alloy-")
            try:
                with os.fdopen(fd, "wb") as f:
                    status = self.t.download(f"/files/{package}/{urllib.parse.quote(version)}/{urllib.parse.quote(a['name'])}", f)
                if status != 200:
                    raise HTTPError(status, f"download of {a['name']} failed")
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
            out.append(PulledFile(name, target, a["size"], a["sha256"]))
        return out

    def latest(self, package: str, channel: str = "stable") -> str:
        """Verified update check: the version a channel points at."""
        return self.resolve(self.manifest(package), channel)

    # --- write -----------------------------------------------------------------------------
    def _auth(self) -> dict:
        if not self.token:
            raise TrustError("no token: set ALLOY_TOKEN or pass --token")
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
                channel: str | None = None) -> dict:
        fields = {"changelog": changelog, "readme": readme}
        for k, v in (("repository", repository), ("description", description), ("channel", channel)):
            if v is not None:
                fields[k] = v
        mp = _Multipart(fields, [Path(f) for f in files])
        headers = {**self._auth(), "Content-Type": f"multipart/form-data; boundary={mp.boundary}",
                   "Content-Length": str(mp.length)}
        body = mp if isinstance(self.t, UrllibTransport) else b"".join(mp)
        status, resp = self.t.request("POST", f"/v1/packages/{package}/versions/{urllib.parse.quote(version)}",
                                      body, headers)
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

    # --- apt -------------------------------------------------------------------------------
    def apt_key(self) -> tuple[str, bytes]:
        """The server's apt signing key, accepted only if the verified root certifies its fingerprint."""
        from ..openpgp import OpenPGPError, certificate_fingerprint

        root = self.refresh()["root"]
        allowed = (root.get("openpgp") or {}).get("apt") or []
        if not allowed:
            raise TrustError("this server's root does not certify an apt signing key yet")
        status, body = self.t.request("GET", "/apt/keys/alloy.asc")
        if status != 200:
            raise HTTPError(status, "could not fetch the apt key")
        try:
            fpr = certificate_fingerprint(body)
        except (OpenPGPError, ValueError, IndexError) as e:
            raise TrustError(f"apt key is not a valid OpenPGP certificate: {e}") from None
        if fpr not in allowed:
            raise TrustError(f"apt key {fpr} is not certified by root v{root['version']}; refusing it")
        return fpr, body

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
