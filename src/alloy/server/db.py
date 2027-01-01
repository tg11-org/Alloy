"""SQLite schema and connection helper."""

from __future__ import annotations

import sqlite3
import threading
from pathlib import Path

SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS schema_version (version INTEGER NOT NULL);

CREATE TABLE IF NOT EXISTS repositories (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  type TEXT NOT NULL CHECK (type IN ('hosted', 'proxy', 'group')),
  format TEXT NOT NULL DEFAULT 'raw',
  config TEXT NOT NULL DEFAULT '{}',
  created TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS packages (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  repository_id INTEGER NOT NULL REFERENCES repositories(id),
  description TEXT NOT NULL DEFAULT '',
  created TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS versions (
  id INTEGER PRIMARY KEY,
  package_id INTEGER NOT NULL REFERENCES packages(id),
  version TEXT NOT NULL,
  created TEXT NOT NULL,
  published_by TEXT NOT NULL,
  changelog TEXT NOT NULL DEFAULT '',
  readme TEXT NOT NULL DEFAULT '',
  UNIQUE (package_id, version)
);

CREATE TABLE IF NOT EXISTS assets (
  id INTEGER PRIMARY KEY,
  version_id INTEGER NOT NULL REFERENCES versions(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  size INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  uploaded TEXT NOT NULL,
  UNIQUE (version_id, name)
);

CREATE TABLE IF NOT EXISTS channels (
  package_id INTEGER NOT NULL REFERENCES packages(id),
  name TEXT NOT NULL,
  version_id INTEGER NOT NULL REFERENCES versions(id),
  updated TEXT NOT NULL,
  PRIMARY KEY (package_id, name)
);

CREATE TABLE IF NOT EXISTS tokens (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  hash TEXT NOT NULL UNIQUE,
  scopes TEXT NOT NULL,
  created TEXT NOT NULL,
  last_used TEXT,
  revoked INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS audit (
  id INTEGER PRIMARY KEY,
  ts TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  detail TEXT NOT NULL DEFAULT '{}',
  ip TEXT
);

-- Every signed document ever served, so clients can walk root versions.
CREATE TABLE IF NOT EXISTS metadata (
  kind TEXT NOT NULL,          -- root | timestamp | package
  name TEXT NOT NULL,          -- package name, or '' for root/timestamp
  version INTEGER NOT NULL,
  body BLOB NOT NULL,
  expires TEXT NOT NULL,
  created TEXT NOT NULL,
  PRIMARY KEY (kind, name, version)
);

CREATE TABLE IF NOT EXISTS downloads (
  package_id INTEGER NOT NULL,
  version_id INTEGER NOT NULL,
  day TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (package_id, version_id, day)
);

-- apt hosted repositories: one row per .deb in a distribution/component.
CREATE TABLE IF NOT EXISTS apt_packages (
  id INTEGER PRIMARY KEY,
  repository_id INTEGER NOT NULL REFERENCES repositories(id),
  dist TEXT NOT NULL,
  component TEXT NOT NULL,
  package TEXT NOT NULL,
  version TEXT NOT NULL,
  architecture TEXT NOT NULL,
  filename TEXT NOT NULL,      -- pool/... path, shared across dists
  size INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  md5 TEXT NOT NULL,
  control TEXT NOT NULL,
  uploaded TEXT NOT NULL,
  uploaded_by TEXT NOT NULL,
  UNIQUE (repository_id, dist, component, package, version, architecture)
);
CREATE INDEX IF NOT EXISTS apt_packages_file ON apt_packages (repository_id, filename);
CREATE INDEX IF NOT EXISTS apt_packages_sha ON apt_packages (sha256);

-- Generated, signed index files per distribution (Release, InRelease, Packages ...).
CREATE TABLE IF NOT EXISTS apt_dists (
  repository_id INTEGER NOT NULL REFERENCES repositories(id),
  dist TEXT NOT NULL,
  valid_until TEXT NOT NULL,
  generated TEXT NOT NULL,
  PRIMARY KEY (repository_id, dist)
);
CREATE TABLE IF NOT EXISTS apt_files (
  repository_id INTEGER NOT NULL,
  dist TEXT NOT NULL,
  path TEXT NOT NULL,          -- relative to dists/<dist>/
  body BLOB NOT NULL,
  PRIMARY KEY (repository_id, dist, path)
);

-- Proxy repositories: what is in the on-disk cache and when it was last checked upstream.
CREATE TABLE IF NOT EXISTS proxy_cache (
  repository_id INTEGER NOT NULL,
  path TEXT NOT NULL,
  size INTEGER NOT NULL,
  fetched TEXT NOT NULL,
  last_access TEXT NOT NULL,
  etag TEXT,
  last_modified TEXT,
  content_type TEXT,
  PRIMARY KEY (repository_id, path)
);

-- People who signed in through the OpenID Connect provider (TG11-Accounts).
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY,
  issuer TEXT NOT NULL,
  subject TEXT NOT NULL,
  username TEXT NOT NULL,
  email TEXT NOT NULL DEFAULT '',
  display_name TEXT NOT NULL DEFAULT '',
  is_admin INTEGER NOT NULL DEFAULT 0,
  disabled INTEGER NOT NULL DEFAULT 0,
  created TEXT NOT NULL,
  last_login TEXT,
  UNIQUE (issuer, subject)
);
-- Browser sessions; only the SHA-256 of the cookie value is stored.
CREATE TABLE IF NOT EXISTS sessions (
  hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created TEXT NOT NULL,
  expires TEXT NOT NULL,
  ip TEXT
);
-- Sign-ins in flight: state -> nonce and PKCE verifier, kept a few minutes.
CREATE TABLE IF NOT EXISTS login_states (
  state TEXT PRIMARY KEY,
  nonce TEXT NOT NULL,
  verifier TEXT NOT NULL,
  next TEXT NOT NULL,
  created TEXT NOT NULL
);
-- Who besides the owner may see (read) or publish to (write) a repository.
CREATE TABLE IF NOT EXISTS repository_members (
  repository_id INTEGER NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('read', 'write', 'admin')),
  PRIMARY KEY (repository_id, user_id)
);
-- `alloyctl login` in flight (device authorization, RFC 8628 style). The CLI holds device_code
-- (only its hash is stored); the person types user_code on /cli/activate while signed in.
CREATE TABLE IF NOT EXISTS cli_logins (
  device_hash TEXT PRIMARY KEY,
  user_code TEXT NOT NULL UNIQUE,
  client_name TEXT NOT NULL,
  created TEXT NOT NULL,
  expires TEXT NOT NULL,
  ip TEXT,
  status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied')),
  user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
  token_name TEXT,
  scopes TEXT,
  repositories TEXT,
  token_expires TEXT,
  last_poll TEXT
);
-- Messages sent through the /support form (anyone, signed in or not).
CREATE TABLE IF NOT EXISTS support_messages (
  id INTEGER PRIMARY KEY,
  created TEXT NOT NULL,
  category TEXT NOT NULL,
  email TEXT NOT NULL,
  message TEXT NOT NULL,
  from_page TEXT NOT NULL DEFAULT '',
  user_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
  ip TEXT,
  user_agent TEXT NOT NULL DEFAULT '',
  alloy_version TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'closed'))
);
-- Organizations: a small group of people that owns repositories together, like a GitHub/GitLab org.
-- owner = manage the org and admin on all its repositories; maintainer = write; member = read.
CREATE TABLE IF NOT EXISTS organizations (
  id INTEGER PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL DEFAULT '',
  description TEXT NOT NULL DEFAULT '',
  created TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS organization_members (
  org_id INTEGER NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('owner', 'maintainer', 'member')),
  added TEXT NOT NULL,
  PRIMARY KEY (org_id, user_id)
);
-- Python (PyPI-format) hosted repositories: one row per uploaded wheel or sdist.
CREATE TABLE IF NOT EXISTS pypi_files (
  id INTEGER PRIMARY KEY,
  repository_id INTEGER NOT NULL REFERENCES repositories(id),
  project TEXT NOT NULL,       -- PEP 503 normalized name
  name TEXT NOT NULL,          -- as uploaded
  version TEXT NOT NULL,
  filename TEXT NOT NULL,
  packagetype TEXT NOT NULL,   -- bdist_wheel | sdist
  size INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  requires_python TEXT NOT NULL DEFAULT '',
  summary TEXT NOT NULL DEFAULT '',
  core_metadata BLOB,          -- a wheel's METADATA, served as PEP 658 metadata
  metadata_sha256 TEXT,
  yanked TEXT,                 -- NULL, or the reason ('' = no reason given), PEP 592
  uploaded TEXT NOT NULL,
  uploaded_by TEXT NOT NULL,
  UNIQUE (repository_id, filename)
);
CREATE INDEX IF NOT EXISTS pypi_files_project ON pypi_files (repository_id, project);
CREATE INDEX IF NOT EXISTS pypi_files_sha ON pypi_files (sha256);
-- SSH public keys people enrolled for the read-only rsync service.
CREATE TABLE IF NOT EXISTS ssh_keys (
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id),
  name TEXT NOT NULL,
  key_type TEXT NOT NULL,
  key_data TEXT NOT NULL,      -- base64 blob, no options or comment
  fingerprint TEXT NOT NULL UNIQUE,  -- SHA256:... as ssh-keygen -l prints it
  created TEXT NOT NULL,
  expires TEXT,
  revoked INTEGER NOT NULL DEFAULT 0
);
-- npm hosted repositories: one row per published version, its tarball in the blob store.
CREATE TABLE IF NOT EXISTS npm_versions (
  id INTEGER PRIMARY KEY,
  repository_id INTEGER NOT NULL REFERENCES repositories(id),
  package TEXT NOT NULL,       -- e.g. left-pad or @scope/name
  version TEXT NOT NULL,
  manifest TEXT NOT NULL,      -- the version's package.json as published (JSON), dist.tarball rewritten on serve
  readme TEXT NOT NULL DEFAULT '',
  filename TEXT NOT NULL,      -- name-1.0.0.tgz
  size INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  integrity TEXT NOT NULL,     -- sha512-<base64>, what npm checks
  shasum TEXT NOT NULL,        -- sha1 hex, for old clients
  deprecated TEXT,
  published TEXT NOT NULL,
  published_by TEXT NOT NULL,
  UNIQUE (repository_id, package, version)
);
CREATE INDEX IF NOT EXISTS npm_versions_sha ON npm_versions (sha256);
CREATE TABLE IF NOT EXISTS npm_tags (
  repository_id INTEGER NOT NULL REFERENCES repositories(id),
  package TEXT NOT NULL,
  tag TEXT NOT NULL,
  version TEXT NOT NULL,
  PRIMARY KEY (repository_id, package, tag)
);
-- Cargo hosted repositories: one row per published version, its .crate file in the blob store.
CREATE TABLE IF NOT EXISTS cargo_versions (
  id INTEGER PRIMARY KEY,
  repository_id INTEGER NOT NULL REFERENCES repositories(id),
  name TEXT NOT NULL,
  norm TEXT NOT NULL,          -- lower case, '-' as '_': names equal here are the same crate
  version TEXT NOT NULL,
  entry TEXT NOT NULL,         -- the version's index line (JSON); yanked is filled in on serve
  description TEXT NOT NULL DEFAULT '',
  size INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  yanked INTEGER NOT NULL DEFAULT 0,
  published TEXT NOT NULL,
  published_by TEXT NOT NULL,
  UNIQUE (repository_id, norm, version)
);
CREATE INDEX IF NOT EXISTS cargo_versions_sha ON cargo_versions (sha256);
-- NuGet hosted repositories (also Chocolatey packages): one row per version, its .nupkg file in the blob store.
CREATE TABLE IF NOT EXISTS nuget_versions (
  id INTEGER PRIMARY KEY,
  repository_id INTEGER NOT NULL REFERENCES repositories(id),
  name TEXT NOT NULL,          -- the package id as published
  lower_id TEXT NOT NULL,      -- ids are the same package whatever their case
  version TEXT NOT NULL,       -- as published
  norm_version TEXT NOT NULL,  -- normalized and in lower case, without build metadata: 1.0 -> 1.0.0
  entry TEXT NOT NULL,         -- what the feeds say about it (JSON)
  nuspec BLOB NOT NULL,        -- the .nuspec file, as it is in the package
  size INTEGER NOT NULL,
  sha256 TEXT NOT NULL,
  sha512 TEXT NOT NULL,        -- base64, as the feeds give it
  listed INTEGER NOT NULL DEFAULT 1,
  published TEXT NOT NULL,
  published_by TEXT NOT NULL,
  UNIQUE (repository_id, lower_id, norm_version)
);
CREATE INDEX IF NOT EXISTS nuget_versions_sha ON nuget_versions (sha256);
-- Docker hosted repositories. Layers and configs are in the blob store; a row here says that an image has one.
CREATE TABLE IF NOT EXISTS docker_blobs (
  id INTEGER PRIMARY KEY,
  repository_id INTEGER NOT NULL REFERENCES repositories(id),
  image TEXT NOT NULL,         -- without the repository: team/app
  sha256 TEXT NOT NULL,
  size INTEGER NOT NULL,
  seen TEXT NOT NULL,          -- uploaded, or last asked for by a push; unused ones go a day later
  UNIQUE (repository_id, image, sha256)
);
CREATE INDEX IF NOT EXISTS docker_blobs_sha ON docker_blobs (sha256);
CREATE TABLE IF NOT EXISTS docker_manifests (
  id INTEGER PRIMARY KEY,
  repository_id INTEGER NOT NULL REFERENCES repositories(id),
  image TEXT NOT NULL,
  digest TEXT NOT NULL,        -- sha256:<hex> of body
  media_type TEXT NOT NULL,
  body BLOB NOT NULL,          -- byte for byte as pushed
  size INTEGER NOT NULL,
  subject TEXT,                -- digest of the manifest this one is about (signatures, SBOMs)
  artifact_type TEXT,
  annotations TEXT,            -- JSON
  pushed TEXT NOT NULL,
  pushed_by TEXT NOT NULL,
  changed TEXT NOT NULL,       -- last pushed, or last lost a tag
  UNIQUE (repository_id, image, digest)
);
CREATE INDEX IF NOT EXISTS docker_manifests_subject ON docker_manifests (repository_id, image, subject);
-- What a manifest needs: its config and layers, or the manifests of a multi-platform image.
CREATE TABLE IF NOT EXISTS docker_refs (
  manifest_id INTEGER NOT NULL REFERENCES docker_manifests(id) ON DELETE CASCADE,
  digest TEXT NOT NULL,
  PRIMARY KEY (manifest_id, digest)
);
CREATE INDEX IF NOT EXISTS docker_refs_digest ON docker_refs (digest);
CREATE TABLE IF NOT EXISTS docker_tags (
  repository_id INTEGER NOT NULL REFERENCES repositories(id),
  image TEXT NOT NULL,
  tag TEXT NOT NULL,
  digest TEXT NOT NULL,
  updated TEXT NOT NULL,
  updated_by TEXT NOT NULL,
  PRIMARY KEY (repository_id, image, tag)
);
-- Webhooks: POST to a URL (Discord, Slack or your own) when something happens in a repository.
CREATE TABLE IF NOT EXISTS webhooks (
  id INTEGER PRIMARY KEY,
  repository_id INTEGER NOT NULL REFERENCES repositories(id) ON DELETE CASCADE,
  name TEXT NOT NULL DEFAULT '',
  url TEXT NOT NULL,           -- Discord/Slack URLs hold their own secret: never shown in full after creation
  kind TEXT NOT NULL CHECK (kind IN ('discord', 'slack', 'json')),
  secret TEXT NOT NULL DEFAULT '',  -- HMAC key for X-Alloy-Signature-256 ('' = unsigned)
  events TEXT NOT NULL,        -- JSON list: publish, promote, delete, yank
  packages TEXT NOT NULL DEFAULT '',  -- package glob, '' = every package
  active INTEGER NOT NULL DEFAULT 1,
  disabled_reason TEXT,
  failures INTEGER NOT NULL DEFAULT 0,  -- failed attempts since the last success
  last_delivery TEXT,
  last_status INTEGER,
  created TEXT NOT NULL,
  created_by TEXT NOT NULL
);
-- Outbox: written in the same transaction as the change, sent by the server's webhook thread.
CREATE TABLE IF NOT EXISTS webhook_deliveries (
  id INTEGER PRIMARY KEY,
  webhook_id INTEGER NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
  event TEXT NOT NULL,
  coalesce_key TEXT,           -- publish:<package>@<version>; later uploads of it merge into a pending row
  payload TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending', 'delivered', 'failed')),
  attempts INTEGER NOT NULL DEFAULT 0,
  next_attempt TEXT NOT NULL,
  created TEXT NOT NULL,
  delivered TEXT,
  response_status INTEGER,
  error TEXT
);
CREATE INDEX IF NOT EXISTS webhook_deliveries_due ON webhook_deliveries (status, next_attempt);
CREATE INDEX IF NOT EXISTS webhook_deliveries_hook ON webhook_deliveries (webhook_id, id);
-- What each repository served per day (alloy.server.traffic). Nothing about who asked.
CREATE TABLE IF NOT EXISTS repository_traffic (
  day TEXT NOT NULL,           -- UTC
  repository_id INTEGER NOT NULL,
  requests INTEGER NOT NULL DEFAULT 0,
  downloads INTEGER NOT NULL DEFAULT 0,  -- package files, without indexes and metadata
  bytes INTEGER NOT NULL DEFAULT 0,      -- sent by this server
  hits INTEGER NOT NULL DEFAULT 0,       -- answered from the proxy cache
  misses INTEGER NOT NULL DEFAULT 0,     -- fetched from the upstream
  redirects INTEGER NOT NULL DEFAULT 0,  -- too big or not cacheable: left to the upstream
  stale INTEGER NOT NULL DEFAULT 0,      -- an old copy, because the upstream didn't answer
  errors INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, repository_id)
);
-- The last different error messages, for site admins. repository_id 0: none in particular.
CREATE TABLE IF NOT EXISTS recent_errors (
  id INTEGER PRIMARY KEY,
  repository_id INTEGER NOT NULL,
  message TEXT NOT NULL,
  count INTEGER NOT NULL,
  first TEXT NOT NULL,
  last TEXT NOT NULL,
  UNIQUE (repository_id, message)
);
"""

# Columns added to existing tables, by schema version.
MIGRATIONS = {
    3: [
        ("repositories", "owner_id", "INTEGER REFERENCES users(id)"),
        ("repositories", "visibility", "TEXT NOT NULL DEFAULT 'public'"),
    ],
    4: [
        ("proxy_cache", "headers", "TEXT"),   # Hugging Face proxy: upstream headers replayed on a cache hit
    ],
    5: [
        ("tokens", "user_id", "INTEGER REFERENCES users(id)"),   # personal token of this user
        ("tokens", "repositories", "TEXT"),                       # JSON list of repository ids it may use
        ("tokens", "expires", "TEXT"),
    ],
    7: [
        ("repositories", "org_id", "INTEGER REFERENCES organizations(id)"),  # owned by an organization
    ],
}

SCHEMA_VERSION = 15  # 8: pypi_files, 9: ssh_keys, 10: npm_versions + npm_tags, 11: webhooks + webhook_deliveries
# 12: cargo_versions, 13: nuget_versions, 14: docker_blobs/_manifests/_refs/_tags (new tables, no column changes)
# 15: repository_traffic + recent_errors (new tables; raw repositories start with their download counts)


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        c = self.connect()
        c.executescript(SCHEMA)
        with c:
            for version in sorted(MIGRATIONS):
                for table, column, decl in MIGRATIONS[version]:
                    have = {r["name"] for r in c.execute(f"PRAGMA table_info({table})")}
                    if column not in have:
                        c.execute(f"ALTER TABLE {table} ADD COLUMN {column} {decl}")
            if c.execute("SELECT count(*) FROM schema_version").fetchone()[0] == 0:
                c.execute("INSERT INTO schema_version VALUES (?)", (SCHEMA_VERSION,))
            else:
                if c.execute("SELECT max(version) FROM schema_version").fetchone()[0] < 15:
                    c.execute("INSERT OR IGNORE INTO repository_traffic (day, repository_id, requests, downloads)"
                              " SELECT d.day, p.repository_id, sum(d.count), sum(d.count) FROM downloads d"
                              " JOIN packages p ON p.id=d.package_id GROUP BY d.day, p.repository_id")
                # new tables come from the script above, new columns from MIGRATIONS
                c.execute("UPDATE schema_version SET version = max(version, ?)", (SCHEMA_VERSION,))

    def connect(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA foreign_keys = ON")
            conn.execute("PRAGMA busy_timeout = 30000")
            self._local.conn = _Tx(conn)
            conn = self._local.conn
        return conn


class _Tx:
    """Connection wrapper: `with db.connect() as c:` runs one IMMEDIATE transaction (re-entrant)."""

    def __init__(self, conn: sqlite3.Connection):
        self.conn = conn
        self.depth = 0

    def __getattr__(self, name):
        return getattr(self.conn, name)

    def __enter__(self):
        if self.depth == 0:
            self.conn.execute("BEGIN IMMEDIATE")
        self.depth += 1
        return self.conn

    def __exit__(self, exc_type, exc, tb):
        self.depth -= 1
        if self.depth == 0:
            self.conn.execute("ROLLBACK" if exc_type else "COMMIT")
        return False
