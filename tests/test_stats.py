"""What is counted (alloy.server.traffic) and who sees it (/stats)."""

import datetime as dt
import sqlite3

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy import metadata as md
from alloy.config import Config
from alloy.server import orgs, stats
from alloy.server.accounts import SESSION_COOKIE, Accounts
from alloy.server.app import create_app
from alloy.server.db import Database
from alloy.server.traffic import COUNTS, KEEP_ERRORS, Traffic

from conftest import upload
from test_cachecontrol import CONTENT, every  # noqa: F401 (every is a fixture)
from test_go import MOD, ZIP, expire, go  # noqa: F401 (go is a fixture)

TODAY = lambda: md.utcnow().strftime("%Y-%m-%d")  # noqa: E731


def counts(env, name):
    """Today's numbers of a repository, without the zeros and the bytes."""
    env.app.state.traffic.flush()
    x = env.repo.db.connect().execute(
        "SELECT t.* FROM repository_traffic t JOIN repositories r ON r.id=t.repository_id WHERE r.name=? AND day=?",
        (name, TODAY())).fetchone()
    return {k: x[k] for k in COUNTS if x[k] and k != "bytes"} if x else {}


def errors(env):
    env.app.state.traffic.flush()
    return {x["message"]: (x["name"], x["count"]) for x in env.repo.db.connect().execute(
        "SELECT e.*, r.name FROM recent_errors e LEFT JOIN repositories r ON r.id=e.repository_id")}


@pytest.fixture
def web(env):
    """env.as_(name) is a browser signed in as that person; None is a guest."""
    a = env.cfg.accounts
    a.issuer, a.client_id, a.client_secret = "https://accounts.example", "alloy", "x"
    env.app = create_app(env.cfg, env.repo, resign_interval=0)
    acc, users = Accounts(env.cfg, env.repo.db), {}

    def as_(name):
        tc = TestClient(env.app)
        if name:
            if name not in users:
                users[name] = acc.upsert_user({"sub": name, "preferred_username": name}, None)
            tc.cookies.set(SESSION_COOKIE, acc.start_session(users[name], None))
        return tc
    env.as_ = as_
    return env


# --- counting ------------------------------------------------------------------------------------

def test_a_proxys_cache_and_errors(go):  # noqa: F811
    for _ in range(3):
        go.get(f"{MOD}/@v/v1.1.0.zip")
    go.get(f"{MOD}/@latest")
    assert counts(go, "golang") == {"requests": 4, "downloads": 3, "hits": 2, "misses": 2}
    assert go.repo.db.connect().execute("SELECT bytes FROM repository_traffic").fetchone()[0] > 3 * len(ZIP)
    go.get("example.com/nope/@v/list")
    go.tc.head(f"/go/golang/{MOD}/@v/v1.1.0.zip")
    go.tc.get("/go/golang/")  # its page
    assert counts(go, "golang") == {"requests": 4, "downloads": 3, "hits": 2, "misses": 2} and not errors(go)
    expire(go)
    go.up.down = True
    go.get(f"{MOD}/@latest")
    go.get("example.com/nope/@v/list")
    go.get("example.com/nope/@v/list")
    assert counts(go, "golang") == {"requests": 5, "downloads": 3, "hits": 2, "misses": 2, "stale": 1, "errors": 3}
    assert errors(go)["upstream unreachable: ConnectError"] == ("golang", 2)


def test_partial_downloads(env):
    env.app = env.tc.app
    upload(env.tc, env.admin, "tool", "1.0", {"a.bin": b"0123456789"})
    for asked, n in (("bytes=0-", 1), ("bytes=0-3", 2), ("bytes=4-", 2), ("bytes=0-1,4-5", 2)):  # a resumed one counts once
        assert env.tc.get("/files/tool/1.0/a.bin", headers={"Range": asked}).status_code == 206
        assert counts(env, "raw")["downloads"] == n


# What a package manager installs from, as opposed to indexes, metadata and answers that only point elsewhere.
FILES = ("/files/", "/packages/demo-pkg/demo_pkg-1.0.tar.gz", ".tgz", "/download", ".nupkg", "/v2/package/", "/resolve/main/",
         ".snap", ".deb", "huge.bin", ".zip", ".jar", ".conda", "/blobs/")


def test_every_format(every):  # noqa: F811
    """Each request counts once, for its repository, and only package files are downloads."""
    every.app = every.guest.app
    for name, path, _ in CONTENT:
        before = counts(every, name)
        r = every.guest.get(path)
        after = counts(every, name)
        assert r.status_code < 400 and after["requests"] == before.get("requests", 0) + 1, path
        is_file = any(f in path for f in FILES) and "releases/latest/" not in path and "/snap/snapcraft/resolve" not in path
        assert after.get("downloads", 0) - before.get("downloads", 0) == is_file, path
    assert not errors(every)


def test_a_groups_requests_are_its_members(env):
    def handler(request):
        if request.url.host == "down.example":
            raise httpx.ConnectError("down")
        return httpx.Response(404)

    for name, host in (("one", "down"), ("two", "up")):
        env.repo.create_repository(name, "proxy", "npm", config={"upstream": f"https://{host}.example"})
    env.repo.create_repository("all", "group", "npm", config={"members": ["one", "two"]})
    env.app = create_app(env.cfg, env.repo, resign_interval=0, upstream_transport=httpx.MockTransport(handler))
    assert TestClient(env.app).get("/npm/all/left-pad").status_code == 502
    # "two" was asked last, but it is the upstream of "one" that is down
    assert counts(env, "one") == {"errors": 1} and counts(env, "two") == counts(env, "all") == {}
    assert errors(env) == {"upstream unreachable: ConnectError": ("one", 1)}


def test_a_crash_is_counted_without_details(env):
    env.app = env.tc.app

    @env.app.get("/boom")
    def boom():
        raise KeyError("something private")
    assert TestClient(env.app, raise_server_exceptions=False).get("/boom").status_code == 500
    assert errors(env) == {"internal error (KeyError)": (None, 1)}


def test_counts_survive_a_failed_write(env):
    t = Traffic(env.repo.db)
    write, t._write = t._write, lambda *a: (_ for _ in ()).throw(sqlite3.OperationalError("locked"))
    t.add(1, downloads=2)
    t.error(1, "x")
    with pytest.raises(sqlite3.OperationalError):
        t.flush()
    t.add(1, downloads=3)
    t._write = write
    t.flush()
    row = env.repo.db.connect().execute("SELECT downloads, errors FROM repository_traffic").fetchone()
    assert tuple(row) == (5, 1)


def test_old_rows_and_errors_go(env):
    db, t = env.repo.db, Traffic(env.repo.db)
    with db.connect() as c:
        c.execute("INSERT INTO repository_traffic (day, repository_id) VALUES ('2020-01-01', 1)")
    for n in range(2):
        for i in range(KEEP_ERRORS + 20):
            t.error(1, f"{n} {i}")
        t.flush()
    assert db.connect().execute("SELECT count(*) FROM recent_errors").fetchone()[0] == KEEP_ERRORS
    assert [x[0] for x in db.connect().execute("SELECT day FROM repository_traffic")] == [TODAY()]


def test_nothing_about_visitors_is_stored(env):
    columns = {x["name"] for t in ("repository_traffic", "recent_errors")
               for x in env.repo.db.connect().execute(f"PRAGMA table_info({t})")}
    assert columns == {"day", "repository_id", *COUNTS, "id", "message", "count", "first", "last"}


def test_upgrade_takes_over_the_download_counts_once(env):
    upload(env.tc, env.admin, "tool", "1.0", {"a.bin": b"x"})
    with env.repo.db.connect() as c:
        c.execute("INSERT INTO downloads SELECT package_id, id, '2026-12-01', 7 FROM versions")
        c.execute("UPDATE schema_version SET version=14")
        c.execute("DELETE FROM repository_traffic")
    for _ in range(2):
        c = Database(env.cfg.db_path).connect()
        assert [tuple(x) for x in c.execute("SELECT day, downloads FROM repository_traffic")] == [("2026-12-01", 7)]


# --- who sees what -------------------------------------------------------------------------------

def test_private_repositories_and_server_figures(web):
    web.repo.create_repository("hush")
    web.as_("owner"), web.as_("other"), web.as_("boss")
    upload(web.as_(None), web.admin, "secret-tool", "9.9.9", {"a.bin": b"x" * 5000}, repository="hush")
    upload(web.as_(None), web.admin, "open-tool", "1.0", {"a.bin": b"y"})
    with web.repo.db.connect() as c:
        row = c.execute("SELECT * FROM repositories WHERE name='hush'").fetchone()
        orgs.set_repo_owner(c, row, "user:owner", "test")
        orgs.set_repo_visibility(c, c.execute("SELECT * FROM repositories WHERE name='hush'").fetchone(), "private", "test")
        c.execute("UPDATE users SET is_admin=1 WHERE username='boss'")
    web.app.state.traffic.add(row["id"], downloads=54321, requests=54321)
    web.app.state.traffic.error(row["id"], "upstream of hush failed")
    pages = {}
    for who in ("boss", "owner", "other", None):  # an admin first: what is remembered must not carry over
        r = web.as_(who).get("/stats")
        assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
        pages[who] = r.text
    for who in ("other", None):
        for hidden in ("hush", "secret-tool", "54,321", "54.3k", "9.9.9", ">2 files<"):
            assert hidden not in pages[who], (who, hidden)
        assert "open-tool" in pages[who] and ">1 file<" in pages[who]
    for who in ("owner", "boss"):
        assert "hush" in pages[who] and "secret-tool" in pages[who] and "54,321" in pages[who]
    for what in ("disk free", "Recent errors", "Memory", "upstream of hush failed", "Disk and caches"):
        assert [who for who in pages if what in pages[who]] == ["boss"], what


def test_sizes_are_shared_for_a_minute(web, monkeypatch):
    now = [1000.0]
    monkeypatch.setattr(stats.time, "monotonic", lambda: now[0])
    guest = web.as_(None)
    assert "0 files" in guest.get("/stats").text
    upload(guest, web.admin, "tool", "1.0", {"a.bin": b"y", "b.bin": b"y"})
    assert "0 files" in guest.get("/stats").text
    now[0] += 61
    assert ">1 file<" in guest.get("/stats").text  # the same content twice is one file


@pytest.mark.parametrize("days, shown", [("7", 7), ("90", 90), ("30", 30), ("1000000", 30), ("x", 30), ("", 30)])
def test_period(web, days, shown):
    web.app.state.traffic.add(1, downloads=1)
    page = web.as_(None).get("/stats", params={"days": days}).text
    first = (md.utcnow() - dt.timedelta(days=shown - 1)).strftime("%Y-%m-%d")
    assert page.count(f"<td>{first}</td>") == 1 and page.count('<div class="day') == shown


@pytest.mark.parametrize("n, top", [(0, 4), (1, 4), (5, 8), (9, 20), (37, 40), (41, 80), (95, 100), (1001, 2000), (870_000, 1_000_000)])
def test_axis(n, top):
    assert stats.nice_max(n) == top


def test_empty_server(tmp_path):
    from alloy.server.service import Repository

    cfg = Config(data_dir=tmp_path / "d")
    page = TestClient(create_app(cfg, Repository(cfg), resign_interval=0)).get("/stats")
    assert page.status_code == 200 and "No repositories you can read" in page.text
