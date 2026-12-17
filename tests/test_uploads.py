"""Resumable chunked uploads (big releases behind Cloudflare's 100 MB request cap)."""

import hashlib

import pytest

from alloy.client import api
from alloy.client.api import Client, HTTPError, check_publish_names
from alloy.server import uploads as uploads_mod


def H(token):
    return {"Authorization": f"Bearer {token}"}


def client(env, sub="c1", token=None):
    c = Client("http://testserver", state_dir=env.tmp / sub, transport=env.transport, token=token)
    c.trust.bootstrap(env.root)
    c.retry_delay = 0
    return c


def start(env, token):
    r = env.tc.post("/v1/uploads", headers=H(token))
    assert r.status_code == 201, r.text
    return r.json()["id"]


def put(env, token, uid, offset, data):
    return env.tc.put(f"/v1/uploads/{uid}?offset={offset}", content=data, headers=H(token))


def test_start_append_resume_and_commit(env):
    uid = start(env, env.promoter)
    assert put(env, env.promoter, uid, 0, b"hello ").json()["size"] == 6
    # a resend of the same chunk at the old offset is refused and says where to carry on
    r = put(env, env.promoter, uid, 0, b"hello ")
    assert r.status_code == 409 and r.json()["size"] == 6
    assert put(env, env.promoter, uid, 6, b"world").json()["size"] == 11
    assert env.tc.get(f"/v1/uploads/{uid}", headers=H(env.promoter)).json()["size"] == 11
    body = {"files": [{"upload": uid, "name": "big.bin", "size": 11,
                       "sha256": hashlib.sha256(b"hello world").hexdigest()}], "channel": "test"}
    r = env.tc.post("/v1/packages/misery-big/versions/1.0/from-uploads", json=body, headers=H(env.promoter))
    assert r.status_code == 201, r.text
    assert env.tc.get("/files/misery-big/1.0/big.bin").content == b"hello world"
    assert env.tc.get(f"/v1/uploads/{uid}", headers=H(env.promoter)).status_code == 404  # consumed


def test_commit_checks_size_and_hash(env):
    uid = start(env, env.build)
    put(env, env.build, uid, 0, b"abc")
    url = "/v1/packages/misery-big/versions/1.0/from-uploads"
    good = hashlib.sha256(b"abc").hexdigest()
    for f, word in (({"size": 4, "sha256": good}, "expected 4"), ({"size": 3, "sha256": "0" * 64}, "SHA-256"),
                    ({"size": "x", "sha256": good}, "number")):
        r = env.tc.post(url, json={"files": [{"upload": uid, "name": "a", **f}]}, headers=H(env.build))
        assert r.status_code == 400 and word in r.text, r.text
    assert env.tc.get(f"/v1/uploads/{uid}", headers=H(env.build)).json()["size"] == 3  # still there
    # the token's own scope still applies at commit time
    r = env.tc.post("/v1/packages/other-pkg/versions/1.0/from-uploads",
                    json={"files": [{"upload": uid, "name": "a", "size": 3, "sha256": good}]}, headers=H(env.build))
    assert r.status_code == 403


def test_uploads_belong_to_their_token(env):
    uid = start(env, env.build)
    put(env, env.build, uid, 0, b"x")
    assert env.tc.get(f"/v1/uploads/{uid}", headers=H(env.promoter)).status_code == 404
    assert put(env, env.promoter, uid, 1, b"y").status_code == 404
    assert env.tc.delete(f"/v1/uploads/{uid}", headers=H(env.promoter)).status_code == 404
    assert env.tc.get("/v1/uploads/../../etc", headers=H(env.build)).status_code == 404
    assert env.tc.post("/v1/uploads").status_code in (401, 403)
    assert env.tc.delete(f"/v1/uploads/{uid}", headers=H(env.build)).status_code == 200
    assert env.tc.get(f"/v1/uploads/{uid}", headers=H(env.build)).status_code == 404


def test_chunk_size_and_total_caps(env, monkeypatch):
    monkeypatch.setattr(uploads_mod, "MAX_CHUNK", 8)
    uid = start(env, env.build)
    r = put(env, env.build, uid, 0, b"123456789")
    assert r.status_code == 400 and "at most 8" in r.text
    assert env.tc.get(f"/v1/uploads/{uid}", headers=H(env.build)).json()["size"] == 0
    env.tc.app.state.uploads.max_bytes = 10
    assert put(env, env.build, uid, 0, b"12345678").status_code == 200
    r = put(env, env.build, uid, 8, b"123")
    assert r.status_code == 400 and "larger than" in r.text
    assert env.tc.get(f"/v1/uploads/{uid}", headers=H(env.build)).json()["size"] == 8  # rolled back


def test_failed_chunk_is_rolled_back(env):
    upl = env.tc.app.state.uploads
    uid = start(env, env.build)
    tid = env.repo.db.connect().execute("SELECT id FROM tokens WHERE name='build'").fetchone()[0]

    def broken():
        yield b"part"
        raise ConnectionError("client went away")

    with pytest.raises(ConnectionError):
        upl.append(uid, tid, 0, broken())
    assert upl.size(uid, tid) == 0


def test_cleanup_and_open_limit(env, monkeypatch):
    upl = env.tc.app.state.uploads
    uid = start(env, env.build)
    assert upl.cleanup() == 0
    assert upl.cleanup(now=__import__("time").time() + uploads_mod.TTL_SECONDS + 1) == 1
    assert env.tc.get(f"/v1/uploads/{uid}", headers=H(env.build)).status_code == 404
    monkeypatch.setattr(uploads_mod, "MAX_OPEN_PER_TOKEN", 2)
    start(env, env.build), start(env, env.build)
    r = env.tc.post("/v1/uploads", headers=H(env.build))
    assert r.status_code == 400 and "too many" in r.text
    start(env, env.promoter)  # other tokens are not affected


def test_read_only_token_cannot_start(env):
    from alloy.server import auth
    with env.repo.db.connect() as conn:
        reader = auth.create_token(conn, "deleter", ["delete:misery-*"])
    assert env.tc.post("/v1/uploads", headers=H(reader)).status_code == 403


def test_client_chunked_publish(env, monkeypatch):
    monkeypatch.setattr(uploads_mod, "SUGGESTED_CHUNK", 1000)  # many chunks for a small file
    c = client(env, token=env.promoter)
    files = {"app.AppImage": bytes(range(256)) * 20, "app.flatpak": b"F" * 2500, "empty.txt": b""}
    paths = []
    for n, b in files.items():
        (env.tmp / n).write_bytes(b)
        paths.append(env.tmp / n)
    seen = []
    r = c.publish("misery-app", "0.1.0", paths, channel="release", chunked=True,
                  on_progress=lambda name, done, total: seen.append((name, done, total)))
    assert {a["name"] for a in r["assets"]} == set(files)
    for n, b in files.items():
        assert env.tc.get(f"/files/misery-app/0.1.0/{n}").content == b
    assert ("app.AppImage", 5120, 5120) in seen and ("app.AppImage", 1000, 5120) in seen
    assert ("empty.txt", 0, 0) in seen
    assert c.manifest("misery-app")["channels"]["release"] == "0.1.0"
    assert not any((env.cfg.data_dir / "uploads").iterdir())


def test_client_chunked_is_automatic_above_threshold(env, monkeypatch):
    monkeypatch.setattr(api, "CHUNKED_ABOVE", 10)
    calls = []
    orig = Client._publish_chunked
    monkeypatch.setattr(Client, "_publish_chunked", lambda self, *a, **k: calls.append(1) or orig(self, *a, **k))
    c = client(env, token=env.build)
    (env.tmp / "small").write_bytes(b"1234")
    (env.tmp / "big").write_bytes(b"x" * 11)
    c.publish("misery-a", "1", [env.tmp / "small"])
    assert calls == []
    c.publish("misery-a", "2", [env.tmp / "big"])
    assert calls == [1]


def test_client_resumes_after_dropped_chunks(env, monkeypatch):
    monkeypatch.setattr(uploads_mod, "SUGGESTED_CHUNK", 100)
    c = client(env, token=env.build)
    real = env.transport.request
    state = {"n": 0}

    def flaky(method, path, body=None, headers=None):
        if method == "PUT" and path.startswith("/v1/uploads/"):
            state["n"] += 1
            if state["n"] == 2:  # dropped before reaching the server
                raise ConnectionResetError("EOF occurred in violation of protocol")
            if state["n"] == 4:  # reached the server, but the answer was lost
                real(method, path, body, headers)
                raise ConnectionResetError("reset")
        return real(method, path, body, headers)

    monkeypatch.setattr(env.transport, "request", flaky)
    data = bytes(range(256)) * 2
    (env.tmp / "f.bin").write_bytes(data)
    c.publish("misery-f", "1", [env.tmp / "f.bin"], chunked=True)
    assert env.tc.get("/files/misery-f/1/f.bin").content == data


def test_client_gives_up_and_old_server_message(env, monkeypatch):
    c = client(env, token=env.build)
    (env.tmp / "f").write_bytes(b"abc")
    real = env.transport.request

    def dead(method, path, body=None, headers=None):
        if method == "PUT":
            raise ConnectionResetError("EOF")
        return real(method, path, body, headers)

    monkeypatch.setattr(env.transport, "request", dead)
    with pytest.raises(HTTPError, match="kept failing at byte 0"):
        c.publish("misery-f", "1", [env.tmp / "f"], chunked=True)

    monkeypatch.setattr(env.transport, "request", lambda *a, **k: (404, b'{"detail":"Not Found"}'))
    with pytest.raises(HTTPError, match="no chunked uploads"):
        c.publish("misery-f", "1", [env.tmp / "f"], chunked=True)


def test_names_checked_before_upload(env, monkeypatch):
    with pytest.raises(ValueError, match="'windowsappforlinux'"):
        check_publish_names("WindowsAppForLinux", "0.1.0", ["a.AppImage"])
    with pytest.raises(ValueError, match="channel"):
        check_publish_names("pkg", "1", ["a"], channel="Release")
    with pytest.raises(ValueError, match="same name"):
        check_publish_names("pkg", "1", ["a", "a"])
    check_publish_names("windows-app-for-linux", "0.1.0", ["App-1.0.AppImage", "app_1.0.snap"], channel="release")
    c = client(env, token=env.build)
    monkeypatch.setattr(env.transport, "request", lambda *a, **k: pytest.fail("nothing may be sent"))
    with pytest.raises(ValueError):
        c.publish("Bad", "1", [env.tmp])
    with pytest.raises(FileNotFoundError):
        c.publish("good", "1", [env.tmp / "missing"])
