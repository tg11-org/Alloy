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
"""

SCHEMA_VERSION = 1


class Database:
    def __init__(self, path: Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._local = threading.local()
        c = self.connect()
        c.executescript(SCHEMA)
        with c:
            if c.execute("SELECT count(*) FROM schema_version").fetchone()[0] == 0:
                c.execute("INSERT INTO schema_version VALUES (?)", (SCHEMA_VERSION,))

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
