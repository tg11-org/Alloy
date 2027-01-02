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
class AccountsConfig:
    """Sign-in through an OpenID Connect provider (TG11-Accounts). Off until issuer and client_id are set."""
    issuer: str = ""
    client_id: str = ""
    client_secret: str = ""
    client_secret_file: str = ""
    scopes: list[str] = field(default_factory=lambda: ["openid", "profile", "email"])
    provider_name: str = "TG11 Account"
    # Who becomes a site admin on sign-in: listed subjects, or members of admin_group in groups_claim.
    admin_subjects: list[str] = field(default_factory=list)
    admin_group: str = ""
    groups_claim: str = "groups"
    session_days: int = 14

    @property
    def enabled(self) -> bool:
        return bool(self.issuer and self.client_id)

    def secret(self) -> str:
        if self.client_secret_file:
            return Path(self.client_secret_file).read_text().strip()
        return self.client_secret


@dataclass
class StorageConfig:
    """[storage]: where blobs live. "local" (default) or "s3" (Cloudflare R2, Backblaze B2, AWS S3; needs boto3)."""
    backend: str = "local"
    s3_bucket: str = ""
    s3_endpoint: str = ""                 # R2: https://<account id>.r2.cloudflarestorage.com
    s3_region: str = "auto"
    s3_prefix: str = ""
    s3_access_key_id: str = ""
    s3_secret_access_key: str = ""
    s3_secret_access_key_file: str = ""
    s3_public_url: str = ""               # public bucket / custom domain: redirect there instead of presigning
    s3_redirect: bool = True              # downloads not on local disk: redirect to the bucket (else fetch + send)
    s3_presign_seconds: int = 3600
    local_cache_bytes: int = 10 * 1024**3  # local copies kept in front of the bucket; 0 = keep all (full mirror)
    s3_fallback: bool = True              # bucket unreachable: publish anyway, keep the file locally, upload later


@dataclass
class RateLimitConfig:
    """[ratelimit]: token buckets per client IP and per token (alloy.server.ratelimit). Off by default."""
    enabled: bool = False
    requests_per_minute: float = 1200       # reads per client IP
    burst: int = 600
    token_requests_per_minute: float = 3000  # reads per valid API token
    writes_per_minute: float = 60           # POST/PUT/PATCH/DELETE per IP or token
    signin_per_minute: float = 10           # sign-in, CLI login start and the support form, per IP
    exempt_ips: list[str] = field(default_factory=list)


@dataclass
class WebhooksConfig:
    """[webhooks]: repository webhooks (alloy.server.webhooks). On by default; repository admins add them."""
    enabled: bool = True                  # false: nothing is sent (queued deliveries wait)
    allow_private: bool = False           # allow http:// and private/loopback targets (testing only)
    coalesce_seconds: int = 10            # merge uploads of one version that arrive this close together
    avatar_url: str = ""                  # PNG/JPEG shown as the Discord sender's picture


@dataclass
class DeltasConfig:
    """[deltas]: patches between versions, so alloyctl downloads only what changed (alloy.server.deltas). Off by
    default; `alloy delta build` makes them."""
    enabled: bool = False
    from_versions: int = 3                # each current version gets patches from this many versions before it
    min_file_bytes: int = 64 * 1024
    max_file_bytes: int = 128 * 1024**2
    max_unpacked_bytes: int = 128 * 1024**2  # building takes about 6 times this in memory
    max_ratio: float = 0.7                # keep a patch only if it is at most this fraction of the whole file
    level: int = 19                       # zstd level, 1-22


@dataclass
class IsoConfig:
    """[iso]: how much disk space the ISO proxies may use (alloy.server.iso). Shared by all of them, and separate from
    [proxy] max_cache_bytes, so an ISO never pushes out packages."""
    max_cache_bytes: int = 20 * 1024**3   # least recently used images go first
    max_file_bytes: int = 8 * 1024**3     # bigger images are a redirect to the distribution
    min_free_bytes: int = 10 * 1024**3    # never fill the disk beyond this
    max_downloads: int = 2                # images fetched at once; clients of further ones are redirected
    require_signatures: bool = True       # no image without a valid signature by its distribution


@dataclass
class PackingConfig:
    """[packing]: keep files of old raw-package versions as patches instead of whole (alloy.server.packing). Off by
    default; `alloy storage pack` does it. With a bucket, only for the local copies of a full mirror."""
    enabled: bool = False
    after_days: int = 7                   # versions younger than this stay whole
    keep_rebuilt_hours: int = 24          # how long a file rebuilt for a download is kept after it was last used
    min_file_bytes: int = 64 * 1024
    max_file_bytes: int = 128 * 1024**2
    max_unpacked_bytes: int = 128 * 1024**2  # packing takes about 6 times this in memory, rebuilding 2 times
    max_ratio: float = 0.5                # pack only if the patch is at most this fraction of the whole file
    level: int = 19                       # zstd level, 1-22


@dataclass
class Config:
    data_dir: Path = Path("/var/lib/alloy")
    public_url: str = "http://127.0.0.1:8000"
    host: str = "127.0.0.1"
    port: int = 8000
    site_name: str = "Alloy"
    # Shown on the About, Terms, Privacy, Guidelines and Support pages.
    operator: str = "TG11 LLC, doing business as VulpFin"
    support_email: str = "support@tg11.org"
    security_email: str = "support@tg11.org"
    source_url: str = "https://github.com/tg11-org/alloy"
    # Where the Sphinx documentation (docs/) is published; linked as "Docs" in the header.
    docs_url: str = "https://tg11-alloy.readthedocs.io/"
    # Signed metadata lifetimes, in seconds.
    timestamp_lifetime: int = 24 * 3600
    manifest_lifetime: int = 30 * 24 * 3600
    # Retention: keep at most this many versions per package that no channel points at.
    keep_versions: int = 10
    max_upload_bytes: int = 2 * 1024**3
    trusted_proxies: list[str] = field(default_factory=lambda: ["127.0.0.1"])
    # apt hosted repositories: Release files carry Valid-Until this far ahead (re-signed at half-life).
    apt_release_lifetime: int = 7 * 24 * 3600
    # Proxy repositories.
    proxy_metadata_ttl: int = 300           # how long a cached Release/index is served before revalidating
    proxy_max_cache_bytes: int = 40 * 1024**3
    proxy_max_files: int = 200_000          # ISO images apart, like max_cache_bytes
    proxy_min_free_bytes: int = 15 * 1024**3  # keep no more copies while less is free (at most a tenth of the disk)
    proxy_max_file_bytes: int = 2 * 1024**3   # apt and snap: bigger files are passed on without keeping a copy
    proxy_unused_days: int = 90             # drop cached files nobody asked for in this long
    # Internal upstreams the proxies may connect to: addresses, CIDR ranges or host names (alloy.server.netguard).
    proxy_allow_private: list[str] = field(default_factory=list)
    # Hugging Face proxy: files up to this size are cached on the server; bigger ones (weights) are
    # handed to the client as a redirect to the Hub's CDN, so they never fill the server's disk.
    hf_max_file_bytes: int = 512 * 1024**2
    # Python (PyPI) proxy: same idea; bigger wheels are a redirect to files.pythonhosted.org.
    pypi_max_file_bytes: int = 512 * 1024**2
    # GitHub Releases proxy: release assets up to this size are cached; bigger ones redirect to GitHub.
    github_max_file_bytes: int = 512 * 1024**2
    # npm proxy: tarballs up to this size are cached; bigger ones redirect to the upstream registry.
    npm_max_file_bytes: int = 512 * 1024**2
    # Cargo proxy: .crate files up to this size are cached; bigger ones redirect to the upstream registry.
    cargo_max_file_bytes: int = 512 * 1024**2
    # NuGet proxy: .nupkg files up to this size are cached; bigger ones redirect to the upstream feed.
    nuget_max_file_bytes: int = 512 * 1024**2
    # Go proxy: module zips up to this size are cached; bigger ones redirect to the upstream proxy.
    go_max_file_bytes: int = 512 * 1024**2
    # Maven proxy: files up to this size are cached; bigger ones redirect to the upstream repository.
    maven_max_file_bytes: int = 512 * 1024**2
    # Conda proxy: packages up to this size are cached; bigger ones redirect to the upstream channel.
    conda_max_file_bytes: int = 512 * 1024**2
    # Docker proxy: layers up to this size are cached; bigger ones redirect to the upstream registry's download host.
    docker_max_file_bytes: int = 512 * 1024**2
    docker_max_cache_bytes: int = 20 * 1024**3   # all Docker repositories together, within proxy_max_cache_bytes
    docker_min_free_bytes: int = 5 * 1024**3     # hosted: refuse pushes when less than this is free on the disk
    # Read-only export tree of public releases for rsync/SFTP (off while export_dir is unset).
    export_dir: Path | None = None
    export_repositories: list[str] = field(default_factory=list)
    export_keep_hours: float = 6
    # The restricted rsync SSH service that serves the export tree. Published to clients in the signed
    # timestamp (host key included) once ssh_host and ssh_host_key_file are set.
    ssh_host: str = ""                      # e.g. rs-ssh.tg11.org
    ssh_user: str = "alloy-sync"
    ssh_port: int = 22
    ssh_proxy: str = "cloudflared"          # "cloudflared" (Cloudflare Access) or "" (direct)
    ssh_host_key_file: Path | None = None   # the service's host public key, e.g. /etc/ssh/alloy_sync_host_ed25519_key.pub
    ssh_authorized_keys: Path | None = None  # written by Alloy from enrolled keys, read by the service's sshd
    ssh_command: str = "/usr/bin/rrsync -ro /srv/alloy-export/current"
    accounts: AccountsConfig = field(default_factory=AccountsConfig)
    ratelimit: RateLimitConfig = field(default_factory=RateLimitConfig)
    storage: StorageConfig = field(default_factory=StorageConfig)
    webhooks: WebhooksConfig = field(default_factory=WebhooksConfig)
    deltas: DeltasConfig = field(default_factory=DeltasConfig)
    packing: PackingConfig = field(default_factory=PackingConfig)
    iso: IsoConfig = field(default_factory=IsoConfig)

    @property
    def db_path(self) -> Path:
        return self.data_dir / "alloy.db"

    @property
    def blob_dir(self) -> Path:
        return self.data_dir / "blobs"

    @property
    def key_dir(self) -> Path:
        return self.data_dir / "keys"

    @property
    def cache_dir(self) -> Path:
        return self.data_dir / "cache"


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
    for k, f in StorageConfig.__dataclass_fields__.items():
        if k in storage:
            v = storage[k]
            setattr(cfg.storage, k, bool(v) if k in ("s3_redirect", "s3_fallback") else int(v) if f.type in ("int", int) else str(v))
    for k in ("public_url", "host", "port", "site_name", "max_upload_bytes", "trusted_proxies",
              "operator", "support_email", "security_email", "source_url", "docs_url"):
        if k in server:
            setattr(cfg, k, server[k])
    cfg.public_url = cfg.public_url.rstrip("/")
    for k in ("timestamp_lifetime", "manifest_lifetime"):
        if k in signing:
            setattr(cfg, k, int(signing[k]))
    if "keep_versions" in retention:
        cfg.keep_versions = int(retention["keep_versions"])
    apt = raw.get("apt", {})
    if "release_lifetime" in apt:
        cfg.apt_release_lifetime = int(apt["release_lifetime"])
    proxy = raw.get("proxy", {})
    for k in ("metadata_ttl", "max_cache_bytes", "max_files", "min_free_bytes", "max_file_bytes", "unused_days"):
        if k in proxy:
            setattr(cfg, "proxy_" + k, int(proxy[k]))
    if "allow_private" in proxy:
        from .server.netguard import AllowList

        AllowList(proxy["allow_private"])   # a typo should stop the server, not show up as a failing proxy
        cfg.proxy_allow_private = [str(x) for x in proxy["allow_private"]]
    hf = raw.get("huggingface", {})
    if "max_file_bytes" in hf:
        cfg.hf_max_file_bytes = int(hf["max_file_bytes"])
    pypi = raw.get("pypi", {})
    if "max_file_bytes" in pypi:
        cfg.pypi_max_file_bytes = int(pypi["max_file_bytes"])
    gh = raw.get("github", {})
    if "max_file_bytes" in gh:
        cfg.github_max_file_bytes = int(gh["max_file_bytes"])
    npm = raw.get("npm", {})
    if "max_file_bytes" in npm:
        cfg.npm_max_file_bytes = int(npm["max_file_bytes"])
    cargo = raw.get("cargo", {})
    if "max_file_bytes" in cargo:
        cfg.cargo_max_file_bytes = int(cargo["max_file_bytes"])
    nuget = raw.get("nuget", {})
    if "max_file_bytes" in nuget:
        cfg.nuget_max_file_bytes = int(nuget["max_file_bytes"])
    go = raw.get("go", {})
    if "max_file_bytes" in go:
        cfg.go_max_file_bytes = int(go["max_file_bytes"])
    maven = raw.get("maven", {})
    if "max_file_bytes" in maven:
        cfg.maven_max_file_bytes = int(maven["max_file_bytes"])
    conda = raw.get("conda", {})
    if "max_file_bytes" in conda:
        cfg.conda_max_file_bytes = int(conda["max_file_bytes"])
    docker = raw.get("docker", {})
    for k in ("max_file_bytes", "max_cache_bytes", "min_free_bytes"):
        if k in docker:
            setattr(cfg, "docker_" + k, int(docker[k]))
    for k in IsoConfig.__dataclass_fields__:
        if k in raw.get("iso", {}):
            setattr(cfg.iso, k, type(getattr(cfg.iso, k))(raw["iso"][k]))
    export = raw.get("export", {})
    if export.get("dir"):
        cfg.export_dir = Path(export["dir"])
    if "repositories" in export:
        cfg.export_repositories = [str(r) for r in export["repositories"]]
    if "keep_hours" in export:
        cfg.export_keep_hours = float(export["keep_hours"])
    for k in ("ssh_host", "ssh_user", "ssh_proxy", "ssh_command"):
        if k in export:
            setattr(cfg, k, str(export[k]))
    if "ssh_port" in export:
        cfg.ssh_port = int(export["ssh_port"])
    for k in ("ssh_host_key_file", "ssh_authorized_keys"):
        if export.get(k):
            setattr(cfg, k, Path(export[k]))
    rl = raw.get("ratelimit", {})
    for k, f in RateLimitConfig.__dataclass_fields__.items():
        if k in rl:
            v = rl[k]
            setattr(cfg.ratelimit, k, bool(v) if k == "enabled" else [str(x) for x in v] if k == "exempt_ips"
                    else int(v) if k == "burst" else float(v))
    for name, part in (("deltas", cfg.deltas), ("packing", cfg.packing)):
        d = raw.get(name, {})
        for k in part.__dataclass_fields__:
            if k in d:
                setattr(part, k, bool(d[k]) if k == "enabled" else float(d[k]) if k == "max_ratio" else int(d[k]))
        if not 1 <= part.level <= 22:
            raise ValueError(f"[{name}] level must be between 1 and 22")
    if cfg.packing.enabled and cfg.storage.backend != "local" and cfg.storage.local_cache_bytes > 0:
        raise ValueError("[packing] with a bucket needs [storage] local_cache_bytes = 0 (every file on local disk too); "
                         "otherwise old files already leave the local disk by themselves")
    wh = raw.get("webhooks", {})
    for k in ("enabled", "allow_private"):
        if k in wh:
            setattr(cfg.webhooks, k, bool(wh[k]))
    if "coalesce_seconds" in wh:
        cfg.webhooks.coalesce_seconds = int(wh["coalesce_seconds"])
    if "avatar_url" in wh:
        cfg.webhooks.avatar_url = str(wh["avatar_url"])
    accounts = raw.get("accounts", {})
    for k in AccountsConfig.__dataclass_fields__:
        if k in accounts:
            setattr(cfg.accounts, k, accounts[k])
    cfg.accounts.issuer = str(cfg.accounts.issuer).rstrip("/")
    return cfg
