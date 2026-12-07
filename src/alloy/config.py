"""alloy.toml for the server."""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

DEFAULT_PATHS = ("./alloy.toml", "/etc/alloy/alloy.toml")


@dataclass
class Config:
    data_dir: Path = Path("/var/lib/alloy")
    public_url: str = "http://127.0.0.1:8000"
    host: str = "127.0.0.1"
    port: int = 8000
    site_name: str = "Alloy"
    # Signed metadata lifetimes, in seconds.
    timestamp_lifetime: int = 24 * 3600
    manifest_lifetime: int = 30 * 24 * 3600
    # Retention: keep at most this many versions per package that no channel points at.
    keep_versions: int = 10
    max_upload_bytes: int = 2 * 1024**3
    trusted_proxies: list[str] = field(default_factory=lambda: ["127.0.0.1"])

    @property
    def db_path(self) -> Path:
        return self.data_dir / "alloy.db"

    @property
    def blob_dir(self) -> Path:
        return self.data_dir / "blobs"

    @property
    def key_dir(self) -> Path:
        return self.data_dir / "keys"


def load(path: str | os.PathLike | None = None) -> Config:
    candidates = [path] if path else [os.environ.get("ALLOY_CONFIG")] + list(DEFAULT_PATHS)
    for p in candidates:
        if p and Path(p).is_file():
            with open(p, "rb") as f:
                raw = tomllib.load(f)
            return from_dict(raw)
        if path:
            raise FileNotFoundError(path)
    return Config()


def from_dict(raw: dict) -> Config:
    cfg = Config()
    server = raw.get("server", {})
    storage = raw.get("storage", {})
    signing = raw.get("signing", {})
    retention = raw.get("retention", {})
    if "data_dir" in storage:
        cfg.data_dir = Path(storage["data_dir"])
    for k in ("public_url", "host", "port", "site_name", "max_upload_bytes", "trusted_proxies"):
        if k in server:
            setattr(cfg, k, server[k])
    cfg.public_url = cfg.public_url.rstrip("/")
    for k in ("timestamp_lifetime", "manifest_lifetime"):
        if k in signing:
            setattr(cfg, k, int(signing[k]))
    if "keep_versions" in retention:
        cfg.keep_versions = int(retention["keep_versions"])
    return cfg
