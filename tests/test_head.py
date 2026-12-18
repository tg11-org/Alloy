import hashlib

from conftest import upload


def test_head_answers_like_get(env):
    tc = env.tc
    for path in ("/", "/healthz", "/v1/metadata/timestamp.json", "/install", "/browse/"):
        r = tc.head(path)
        assert r.status_code == 200, path
        assert r.content == b""
    assert tc.head("/packages/nope").status_code == 404
    body = b"payload" * 50
    assert upload(env.tc, env.build, "misery-pack", "1.0.0", {"a.zip": body}).status_code == 201
    r = tc.head("/files/misery-pack/1.0.0/a.zip")
    assert r.status_code == 200 and r.content == b""
    assert r.headers["content-length"] == str(len(body))
    assert r.headers["x-alloy-sha256"] == hashlib.sha256(body).hexdigest()
    # still not a write method
    assert tc.request("PATCH", "/").status_code == 405
