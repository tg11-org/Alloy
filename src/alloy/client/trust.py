"""Client-side trust state: the TUF update workflow.

State lives in one directory per server:
  root.json   the newest root this client has verified
  state.json  highest timestamp version and manifest versions seen (rollback protection)
"""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Callable

from .. import crypto, metadata as md

MAX_ROOT_STEPS = 64


class TrustError(md.MetadataError):
    pass


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


class TrustStore:
    def __init__(self, state_dir: Path, required_families=crypto.DEFAULT_REQUIRED_FAMILIES):
        self.dir = Path(state_dir)
        self.required = tuple(required_families)

    @property
    def root_path(self) -> Path:
        return self.dir / "root.json"

    def initialised(self) -> bool:
        return self.root_path.exists()

    def root(self) -> dict:
        if not self.initialised():
            raise TrustError("no trusted root yet; run `alloyctl trust` first")
        return json.loads(self.root_path.read_text())

    def state(self) -> dict:
        p = self.dir / "state.json"
        return json.loads(p.read_text()) if p.exists() else {"timestamp": 0, "manifests": {}}

    def save_state(self, st: dict) -> None:
        _atomic_write(self.dir / "state.json", json.dumps(st, indent=1).encode())

    def bootstrap(self, envelope: dict, fingerprint: str | None = None) -> None:
        """Pin a first root, either supplied out of band or matched against a known fingerprint."""
        signed = md.check_type(envelope, "root")
        if fingerprint is not None and md.root_fingerprint(envelope) != fingerprint.lower():
            raise TrustError("root fingerprint does not match; refusing to trust it")
        md.verify_role(envelope, "root", signed, self.required)
        _atomic_write(self.root_path, md.dumps(envelope))
        self.save_state({"timestamp": 0, "manifests": {}})

    def update_root(self, fetch_root_version: Callable[[int], bytes | None]) -> dict:
        """Walk root N+1, N+2 ... each signed by its predecessor and itself."""
        env = self.root()
        trusted = env["signed"]
        old_ts_keys = set(trusted["roles"]["timestamp"]["keyids"])
        for _ in range(MAX_ROOT_STEPS):
            body = fetch_root_version(trusted["version"] + 1)
            if body is None:
                break
            new_env = json.loads(body)
            trusted = md.verify_root_update(trusted, new_env, self.required)
            env = new_env
            _atomic_write(self.root_path, md.dumps(env))
        md.check_expiry(trusted)
        if set(trusted["roles"]["timestamp"]["keyids"]) != old_ts_keys:
            # Online keys rotated (possibly after a compromise): forget versions they signed.
            self.save_state({"timestamp": 0, "manifests": {}})
        return trusted

    def verify_timestamp(self, root: dict, body: bytes) -> dict:
        env = json.loads(body)
        signed = md.check_type(env, "timestamp")
        md.verify_role(env, "timestamp", root, self.required)
        md.check_expiry(signed)
        st = self.state()
        if signed["version"] < st["timestamp"]:
            raise md.RollbackError(f"timestamp version {signed['version']} is older than {st['timestamp']}")
        st["timestamp"] = signed["version"]
        self.save_state(st)
        return signed

    def verify_manifest(self, root: dict, timestamp: dict, name: str, body: bytes) -> dict:
        entry = timestamp["manifests"].get(name)
        if entry is None:
            raise TrustError(f"timestamp does not list package {name}")
        if len(body) != entry["length"] or crypto.sha256_hex(body) != entry["sha256"]:
            raise TrustError(f"manifest for {name} does not match the timestamp (stale or tampered mirror)")
        env = json.loads(body)
        signed = md.check_type(env, "package")
        if signed.get("name") != name:
            raise TrustError("manifest is for a different package")
        md.verify_role(env, "release", root, self.required)
        md.check_expiry(signed)
        if signed["version"] != entry["version"]:
            raise TrustError("manifest version differs from timestamp")
        st = self.state()
        if signed["version"] < st["manifests"].get(name, 0):
            raise md.RollbackError(f"{name} manifest rolled back")
        st["manifests"][name] = signed["version"]
        self.save_state(st)
        return signed
