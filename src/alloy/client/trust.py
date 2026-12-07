"""Client-side trust state: the TUF update workflow.

State lives in one directory per server:
  root.json               the newest root this client has verified
  roots/<n>.root.json     every root version it has verified, old ones included (key history)
  state.json              highest timestamp version and manifest versions seen (rollback protection)

Expiry only matters for the newest root. A client that pinned root 1 years ago walks 1 -> 2 -> ... -> N
even though 1 .. N-1 have long expired, because each step is checked by signature, not by date.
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

    # --- key history ---------------------------------------------------------------------------
    @property
    def history_dir(self) -> Path:
        return self.dir / "roots"

    def _remember(self, envelope: dict) -> None:
        env = md.own_signatures(envelope)
        _atomic_write(self.history_dir / f"{env['signed']['version']}.root.json", md.dumps(env))

    def history(self) -> dict[int, dict]:
        """Every root envelope this machine has verified, by version (the current one included)."""
        out: dict[int, dict] = {}
        if self.history_dir.is_dir():
            for p in self.history_dir.glob("*.root.json"):
                try:
                    env = json.loads(p.read_text())
                    out[int(env["signed"]["version"])] = env
                except (ValueError, KeyError, OSError):
                    continue
        if self.initialised():
            cur = self.root()
            out[cur["signed"]["version"]] = cur
        return out

    def chain(self) -> list[dict]:
        """Signed bodies of the unbroken run of known roots ending at the current one, newest first."""
        hist = self.history()
        if not hist:
            return []
        v = max(hist)
        out = []
        while v in hist:
            out.append(hist[v]["signed"])
            v -= 1
        return out

    def backfill(self, fetch_root_version: Callable[[int], bytes | None]) -> int:
        """Fetch and verify older roots this machine never saw (it was pinned at root N, not 1).

        Each step back is accepted only through verify_root_predecessor. Best effort: stops at the
        first gap or failure. Returns how many roots were added.
        """
        hist = self.history()
        if not hist:
            return 0
        v = max(hist)
        while v - 1 in hist:
            v -= 1
        added = 0
        newer = md.own_signatures(hist[v])
        revoked = md.revoked_keyids(e["signed"] for e in hist.values())
        while v > 1 and added < MAX_ROOT_STEPS:
            try:
                body = fetch_root_version(v - 1)
                if body is None:
                    break
                env = json.loads(body)
                md.verify_root_predecessor(newer, env, self.required, revoked)
            except Exception:
                break
            self._remember(env)
            newer = md.own_signatures(env)
            v -= 1
            added += 1
        return added

    def bootstrap(self, envelope: dict, fingerprint: str | None = None) -> None:
        """Pin a first root, either supplied out of band or matched against a known fingerprint.

        The root does not have to be current: pinning an expired root 1 and walking forward is fine.
        """
        signed = md.check_type(envelope, "root")
        if fingerprint is not None and md.root_fingerprint(envelope) != fingerprint.lower():
            raise TrustError("root fingerprint does not match; refusing to trust it")
        md.verify_role(envelope, "root", signed, self.required)
        _atomic_write(self.root_path, md.dumps(envelope))
        self._remember(envelope)
        self.save_state({"timestamp": 0, "manifests": {}})

    def update_root(self, fetch_root_version: Callable[[int], bytes | None]) -> dict:
        """Walk root N+1, N+2 ... each signed by its predecessor and itself.

        Intermediate roots may have expired long ago; only the newest one must be current.
        """
        env = self.root()
        trusted = env["signed"]
        if not (self.history_dir / f"{trusted['version']}.root.json").exists():
            self._remember(env)  # state written by alloyctl < 0.3
        old_ts_keys = set(trusted["roles"]["timestamp"]["keyids"])
        for _ in range(MAX_ROOT_STEPS):
            body = fetch_root_version(trusted["version"] + 1)
            if body is None:
                break
            new_env = json.loads(body)
            trusted = md.verify_root_update(trusted, new_env, self.required)
            env = new_env
            self._remember(env)
            _atomic_write(self.root_path, md.dumps(env))
        marker = self.history_dir / "backfill.json"
        if min(self.history(), default=1) > 1 and not (
                marker.exists() and json.loads(marker.read_text()).get("version") == trusted["version"]):
            self.backfill(fetch_root_version)
            _atomic_write(marker, json.dumps({"version": trusted["version"]}).encode())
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
