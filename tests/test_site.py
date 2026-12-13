"""About, Terms, Privacy, Guidelines, FAQ, Support, Status, Changelog and Third-Party Services pages."""

import html as _html
import json
import re as _re

import pytest

from alloy import metadata as md
from alloy.server import cli as server_cli


def _text(page: str) -> str:
    """Page text with tags stripped, so highlighted code reads as plain text."""
    return _html.unescape(_re.sub(r"<[^>]+>", "", page))

PAGES = ["/install", "/about", "/terms", "/privacy", "/guidelines", "/faq", "/status", "/changelog",
         "/third-party-services", "/support"]


@pytest.mark.parametrize("path", PAGES)
def test_pages_render_with_footer_links(env, path):
    r = env.tc.get(path)
    assert r.status_code == 200, r.text
    for link in PAGES[:-1]:
        assert f'href="{link}"' in r.text
    assert "support?from_page=" in r.text


def test_policy_pages_carry_version_and_contact(env):
    for path in ("/terms", "/privacy", "/guidelines"):
        r = env.tc.get(path)
        assert "Version 1.0" in r.text and "support@tg11.org" in r.text


def test_faq_shows_root_v1_fingerprint(env):
    fp = md.root_fingerprint(env.root)
    assert f"alloyctl trust --fingerprint {fp}" in _text(env.tc.get("/faq").text)


def test_changelog_lists_current_version(env):
    from alloy import __version__
    r = env.tc.get("/changelog")
    assert f"<h2>{__version__}" in r.text


def test_status_ok_and_degraded(env):
    r = env.tc.get("/status")
    assert "Signing root" in r.text and "<strong>OK</strong>" in r.text
    with env.repo.db.connect() as conn:  # a timestamp that has run out
        row = conn.execute("SELECT version, body FROM metadata WHERE kind='timestamp' ORDER BY version DESC LIMIT 1").fetchone()
        if row is None:
            body = {"signed": {"version": 1, "expires": "2000-01-01T00:00:00Z"}}
            conn.execute("INSERT INTO metadata VALUES ('timestamp', '', 1, ?, '2000-01-01T00:00:00Z', '2000-01-01T00:00:00Z')",
                         (json.dumps(body),))
        else:
            body = json.loads(row["body"])
            body["signed"]["expires"] = "2000-01-01T00:00:00Z"
            conn.execute("UPDATE metadata SET body=? WHERE kind='timestamp' AND version=?", (json.dumps(body), row["version"]))
    r = env.tc.get("/status")
    assert "<strong>Degraded</strong>" in r.text and "Stale since" in r.text


def test_third_party_lists_proxy_upstreams(env):
    env.repo.create_repository("ubuntu", "proxy", "apt", config={"upstream": "http://archive.ubuntu.com/ubuntu"})
    r = env.tc.get("/third-party-services")
    assert r.status_code == 200 and "Cloudflare" in r.text and "Hugging Face" in r.text
    assert "<code>ubuntu</code>" in r.text and "archive.ubuntu.com" in r.text


def _send(env, **over):
    data = {"category": "bug", "email": "someone@example.com", "message": "alloyctl pull fails",
            "from_page": "http://testserver/packages/misery-tg11", "website": "", "company": ""}
    data.update(over)
    return env.tc.post("/support", data=data, follow_redirects=False)


def test_support_message_is_stored(env):
    r = _send(env)
    assert r.status_code == 303 and r.headers["location"] == "/support?sent=1"
    row = env.repo.db.connect().execute("SELECT * FROM support_messages").fetchone()
    assert row["email"] == "someone@example.com" and row["message"] == "alloyctl pull fails"
    assert row["from_page"] == "/packages/misery-tg11" and row["category"] == "bug" and row["status"] == "open"
    assert "your message is in" in env.tc.get("/support?sent=1").text


def test_support_from_page_prefilled_and_offsite_dropped(env):
    assert 'value="/browse/"' in env.tc.get("/support?from_page=/browse/").text
    _send(env, from_page="https://evil.example/x?token=secret")
    assert env.repo.db.connect().execute("SELECT from_page FROM support_messages").fetchone()[0] == ""


def test_support_honeypot_drops_silently(env):
    r = _send(env, website="http://spam.example")
    assert r.status_code == 303
    assert env.repo.db.connect().execute("SELECT count(*) FROM support_messages").fetchone()[0] == 0


@pytest.mark.parametrize("over,status", [({"email": "nope"}, 400), ({"message": "  "}, 400),
                                         ({"message": "x" * 5001}, 400)])
def test_support_validation_keeps_input(env, over, status):
    r = _send(env, **over)
    assert r.status_code == status
    assert env.repo.db.connect().execute("SELECT count(*) FROM support_messages").fetchone()[0] == 0


def test_support_rejects_cross_site_post(env):
    r = env.tc.post("/support", data={"email": "a@example.com", "message": "hi"},
                    headers={"Origin": "https://evil.example"}, follow_redirects=False)
    assert r.status_code == 403


def test_support_rate_limit(env):
    for _ in range(5):
        assert _send(env).status_code == 303
    r = _send(env)
    assert r.status_code == 429 and "support@tg11.org" in r.text


def test_support_cli_list_and_close(env, capsys, tmp_path):
    _send(env, message="first line\nsecond line")
    cfg_file = tmp_path / "alloy.toml"
    cfg_file.write_text(f'[storage]\ndata_dir = "{env.cfg.data_dir.as_posix()}"\n')
    server_cli.main(["--config", str(cfg_file), "support", "list"])
    out = capsys.readouterr().out
    assert "someone@example.com" in out and "    second line" in out
    server_cli.main(["--config", str(cfg_file), "support", "close", "1"])
    server_cli.main(["--config", str(cfg_file), "support", "list"])
    assert "no open support messages" in capsys.readouterr().out


def test_install_page_lists_every_way(env):
    r = env.tc.get("/install")
    assert r.status_code == 200
    t = _text(r.text)
    assert 'pip install "git+https://github.com/tg11-org/alloy.git"' in t
    assert "pipx install" in t and "uv tool install" in t and "archive/refs/heads/main.zip" in t
    assert "pip install tg11-alloy" in t and 'tg11-alloy[server]' in t
    assert f"alloyctl trust --fingerprint {md.root_fingerprint(env.root)}" in t


def test_header_links_install_and_docs(env):
    page = env.tc.get("/").text
    assert 'href="/install"' in page and 'href="https://tg11-alloy.readthedocs.io/"' in page
    assert "pip install tg11-alloy" in _text(page)


def test_stylesheet_url_changes_with_the_file(env):
    import hashlib
    from pathlib import Path

    import alloy.server.app as app_mod

    css = (Path(app_mod.__file__).parent / "static" / "alloy.css").read_bytes()
    v = hashlib.sha256(css).hexdigest()[:12]
    assert f'href="/static/alloy.css?v={v}"' in env.tc.get("/").text
    assert env.tc.get(f"/static/alloy.css?v={v}").content == css
