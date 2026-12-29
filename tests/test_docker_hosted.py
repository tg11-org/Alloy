"""Images pushed to hosted Docker repositories. Tried by hand with docker, podman, skopeo, crane and regctl too."""

import asyncio
import hashlib
import json
import re

import pytest

from alloy.config import from_dict
from alloy.server import auth
from alloy.server.cli import main
from alloy.server.docker_hosted import PIECE
from alloy.server.storage import S3Storage
from test_docker import INDEX, MANIFEST, basic, sha
from test_s3 import FakeS3

LAYER, CONFIG = b"layer" * 1000, b'{"architecture":"amd64"}'


def bearer(t):
    return {"Authorization": f"Bearer {t}"}


def token(env, *scopes):
    with env.repo.db.connect() as conn:
        return auth.create_token(conn, "t", list(scopes))


def image(*layers, config=CONFIG, **extra) -> bytes:
    return json.dumps({"schemaVersion": 2, "mediaType": MANIFEST, "config": {
        "mediaType": "application/vnd.oci.image.config.v1+json", "digest": sha(config), "size": len(config)},
        "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": sha(b), "size": len(b)}
                   for b in layers], **extra}).encode()


def index(*manifests) -> bytes:
    return json.dumps({"schemaVersion": 2, "mediaType": INDEX, "manifests": [
        {"mediaType": MANIFEST, "digest": sha(m), "size": len(m)} for m in manifests]}).encode()


def start(tc, t, name="images/app", query=""):
    r = tc.post(f"/v2/{name}/blobs/uploads/{query}", headers=bearer(t))
    assert r.status_code == 202, r.text
    assert r.headers["range"] == "0-0"
    return r.headers["location"]


def push_blob(tc, t, data, name="images/app"):
    r = tc.put(start(tc, t, name), params={"digest": sha(data)}, content=data, headers=bearer(t))
    assert r.status_code == 201 and r.headers["location"] == f"/v2/{name}/blobs/{sha(data)}", r.text


def put_manifest(tc, t, body, ref, name="images/app", ctype=MANIFEST):
    return tc.put(f"/v2/{name}/manifests/{ref}", content=body, headers={**bearer(t), "Content-Type": ctype})


def push(tc, t, ref="1.0", name="images/app", layers=(LAYER,), **extra) -> bytes:
    for b in (*layers, CONFIG):
        push_blob(tc, t, b, name)
    body = image(*layers, **extra)
    r = put_manifest(tc, t, body, ref, name)
    assert r.status_code == 201 and r.headers["docker-content-digest"] == sha(body), r.text
    return body


def make_private(env, name="images"):
    with env.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET visibility='private' WHERE name=?", (name,))


def age(env, table, column, when="2020-01-01T00:00:00Z", where="1"):
    with env.repo.db.connect() as conn:
        conn.execute(f"UPDATE {table} SET {column}=? WHERE {where}", (when,))


def code(r):
    return r.json()["errors"][0]["code"]


@pytest.fixture
def hub(env):
    env.repo.create_repository("images", "hosted", "docker")
    env.t = token(env, "publish:*")
    return env


def test_push_and_pull(hub):
    tc = hub.tc
    body = push(tc, hub.t)
    url = "/v2/images/app"
    for ref in ("1.0", sha(body)):
        r = tc.get(f"{url}/manifests/{ref}")
        assert r.content == body and r.headers["content-type"] == MANIFEST
        assert r.headers["docker-content-digest"] == sha(body)
        h = tc.head(f"{url}/manifests/{ref}")
        assert h.content == b"" and h.headers["content-length"] == str(len(body))
    r = tc.get(f"{url}/blobs/{sha(LAYER)}")
    assert r.content == LAYER and r.headers["cache-control"] == "public, max-age=31536000, immutable"
    assert tc.get(f"{url}/blobs/{sha(LAYER)}", headers={"Range": "bytes=10-19"}).content == LAYER[10:20]
    assert tc.head(f"{url}/blobs/{sha(LAYER)}").headers["content-length"] == str(len(LAYER))
    assert code(tc.get(f"{url}/manifests/nope")) == "MANIFEST_UNKNOWN"
    assert code(tc.get(f"{url}/blobs/{sha(b'x')}")) == "BLOB_UNKNOWN"
    assert tc.get("/v2/images/other/tags/list").status_code == 404
    page = re.sub(r"<[^>]+>", "", tc.get("/docker/images/").text)
    assert "docker push testserver/images/my-app:1.0" in page and "docker pull testserver/images/app:1.0" in page
    assert tc.get("/browse/images/app/1.0").headers["content-type"] == MANIFEST  # leads to the manifest
    assert "/docker/images/" in tc.get("/").text
    assert not list((hub.cfg.data_dir / "docker-uploads").iterdir())


def test_tags_move_and_page(hub):
    tc = hub.tc
    first = push(tc, hub.t, "latest")
    second = push(tc, hub.t, "latest", layers=(LAYER, b"more"))
    assert tc.get("/v2/images/app/manifests/latest").content == second
    assert tc.get(f"/v2/images/app/manifests/{sha(first)}").content == first
    for t in ("a", "b", "c"):
        assert put_manifest(tc, hub.t, second, t).status_code == 201
    r = tc.get("/v2/images/app/tags/list?n=2")
    assert r.json() == {"name": "images/app", "tags": ["a", "b"]}
    link = r.headers["link"].partition(">")[0][1:]
    assert tc.get(link).json()["tags"] == ["c", "latest"] and "link" not in tc.get(link).headers
    pushes = [r["target"] for r in hub.repo.db.connect().execute("SELECT target FROM audit WHERE action='docker.push'")]
    assert pushes == ["images/app:latest"] * 2 + ["images/app:a", "images/app:b", "images/app:c"]


def test_layers_in_pieces(hub):
    tc, data = hub.tc, bytes(range(256)) * 20_000
    assert len(data) > 2 * PIECE
    url, h = start(tc, hub.t), bearer(hub.t)
    cut = 3_000_000
    r = tc.patch(url, content=data[:cut], headers={**h, "Content-Range": f"0-{cut - 1}"})
    assert r.status_code == 202 and r.headers["range"] == f"0-{cut - 1}" and r.headers["location"] == url
    for bad in ("0-9", f"{cut + 1}-{cut + 10}"):  # sent twice, or one piece missing
        r = tc.patch(url, content=b"0123456789", headers={**h, "Content-Range": bad})
        assert r.status_code == 416 and r.headers["range"] == f"0-{cut - 1}"
    assert tc.patch(url, content=b"abc", headers={**h, "Content-Range": f"{cut}-{cut + 9}"}).status_code == 400
    r = tc.get(url, headers=h)
    assert r.status_code == 204 and r.headers["range"] == f"0-{cut - 1}"
    hub.repo.docker.uploads._live.clear()  # the server was restarted
    r = tc.put(url, params={"digest": sha(data)}, content=data[cut:], headers=h)
    assert r.status_code == 201, r.text
    assert tc.get(f"/v2/images/app/blobs/{sha(data)}").content == data
    # the answer got lost and the client asks again
    assert tc.put(url, params={"digest": sha(data)}, headers=h).status_code == 201
    assert code(tc.put(url, params={"digest": sha(b"other")}, headers=h)) == "BLOB_UPLOAD_UNKNOWN"


def test_one_request_and_no_length(hub):
    r = hub.tc.post("/v2/images/app/blobs/uploads/", params={"digest": sha(LAYER)}, content=LAYER, headers=bearer(hub.t))
    assert r.status_code == 201
    url = start(hub.tc, hub.t)
    assert hub.tc.patch(url, content=iter([b"ab", b"cd"]), headers=bearer(hub.t)).status_code == 202
    assert hub.tc.put(url, params={"digest": sha(b"abcd")}, headers=bearer(hub.t)).status_code == 201


def test_broken_connection(hub):
    up, r = hub.repo.docker.uploads, hub.repo.repository("images")
    who = auth.lookup(hub.repo.db.connect(), hub.t)

    async def broken():
        yield b"x" * (PIECE + 5)
        raise ConnectionError

    async def run():
        a = up.start(who, r, "app")
        await up.receive(a, _pieces(b"start"), True)
        with pytest.raises(ConnectionError):
            await up.receive(a, broken(), True)
        assert a.size == 5 and a.path.read_bytes() == b"start" and a.sha256() == hashlib.sha256(b"start").hexdigest()
        with pytest.raises(ConnectionError):
            await up.receive(a, broken(), False)  # the client can't resume, so nothing stays
        assert not a.path.exists()

    asyncio.run(run())


async def _pieces(*data):
    for d in data:
        yield d


def test_wrong_content_is_refused(hub):
    tc, h = hub.tc, bearer(hub.t)
    url = start(tc, hub.t)
    assert code(tc.put(url, params={"digest": sha(b"y")}, content=b"x", headers=h)) == "DIGEST_INVALID"
    assert tc.get(url, headers=h).status_code == 404
    assert code(tc.put(start(tc, hub.t), params={"digest": "sha512:" + "0" * 128}, content=b"x", headers=h)) == "DIGEST_INVALID"
    push_blob(tc, hub.t, CONFIG)
    body = image(LAYER)
    r = put_manifest(tc, hub.t, body, "1.0")
    assert r.status_code == 400 and code(r) == "MANIFEST_BLOB_UNKNOWN" and sha(LAYER) in r.text
    push_blob(tc, hub.t, LAYER, "images/other")  # that another image has it doesn't count
    assert code(put_manifest(tc, hub.t, body, "1.0")) == "MANIFEST_BLOB_UNKNOWN"
    push_blob(tc, hub.t, LAYER)
    assert code(put_manifest(tc, hub.t, body, sha(b"z"))) == "DIGEST_INVALID"
    assert code(put_manifest(tc, hub.t, body, "1.0", ctype=INDEX)) == "MANIFEST_INVALID"
    assert put_manifest(tc, hub.t, b" " * (4 * 1024**2 + 1), "1.0").status_code == 413
    for bad in (b"[", b"[]", b"{}", b'{"schemaVersion":1}', b'{"schemaVersion":2,"layers":[]}',
                b'{"schemaVersion":2,"config":{},"layers":[]}', b'{"schemaVersion":2,"config":{"digest":"x"}}',
                b"[" * 100_000):
        assert code(put_manifest(tc, hub.t, bad, "1.0")) in ("MANIFEST_INVALID", "DIGEST_INVALID"), bad[:50]
    assert put_manifest(tc, hub.t, body, "-bad").status_code == 400
    for bad in ("images/App", "images/a//b", "images/_x"):
        assert tc.post(f"/v2/{bad}/blobs/uploads/", headers=h).status_code == 404
    assert put_manifest(tc, hub.t, body, "1.0").status_code == 201


def test_limits(hub):
    tc, h, ups = hub.tc, bearer(hub.t), hub.repo.docker.uploads
    ups.max_bytes = 10
    r = tc.put(start(tc, hub.t), params={"digest": sha(b"x" * 11)}, content=b"x" * 11, headers=h)
    assert r.status_code == 413 and code(r) == "SIZE_INVALID"
    ups.min_free = 1 << 62
    r = tc.post("/v2/images/app/blobs/uploads/", headers=h)
    assert r.status_code == 413 and "disk space" in r.text
    assert from_dict({"docker": {"min_free_bytes": 7}}).docker_min_free_bytes == 7


def test_multi_platform_and_deleting(hub):
    tc, h = hub.tc, bearer(token(hub, "delete:app"))
    amd, arm = push(tc, hub.t, "amd"), push(tc, hub.t, "arm", layers=(b"arm layer",))
    top = index(amd, arm)
    assert code(put_manifest(tc, hub.t, index(amd, image()), "1.0", ctype=INDEX)) == "MANIFEST_BLOB_UNKNOWN"
    assert put_manifest(tc, hub.t, top, "1.0", ctype=INDEX).status_code == 201
    size = next(t["size"] for t in hub.repo.docker.images(hub.repo.repository("images")["id"])[0]["tags"] if t["tag"] == "1.0")
    assert size == len(LAYER) + len(CONFIG) + len(b"arm layer")
    url = "/v2/images/app"
    assert tc.delete(f"{url}/manifests/1.0", headers=bearer(hub.t)).status_code == 403  # publishing isn't deleting
    assert tc.delete(f"{url}/manifests/{sha(arm)}", headers=h).status_code == 409
    assert tc.delete(f"{url}/blobs/{sha(LAYER)}", headers=h).status_code == 405
    assert tc.delete(f"{url}/manifests/1.0", headers=h).status_code == 202
    assert tc.get(f"{url}/manifests/1.0").status_code == 404 and tc.get(f"{url}/manifests/{sha(top)}").status_code == 200
    assert tc.delete(f"{url}/manifests/1.0", headers=h).status_code == 404
    assert tc.delete(f"{url}/manifests/{sha(top)}", headers=h).status_code == 202
    age(hub, "docker_blobs", "seen")
    assert tc.delete(f"{url}/manifests/{sha(arm)}", headers=h).status_code == 202
    assert tc.get(f"{url}/tags/list").json()["tags"] == ["amd"]
    assert tc.get(f"{url}/blobs/{sha(b'arm layer')}").status_code == 404
    assert not hub.repo.storage.exists(sha(b"arm layer")[7:]) and hub.repo.storage.exists(sha(LAYER)[7:])


def test_unused_layers_go_after_a_day(hub):
    tc, d = hub.tc, hub.repo.docker
    push(tc, hub.t)
    push_blob(tc, hub.t, b"never used")
    url, digest = f"/v2/images/app/blobs/{sha(b'never used')}", sha(b"never used")[7:]
    assert d.cleanup() == (0, 0)
    age(hub, "docker_blobs", "seen")
    assert tc.head(url, headers=bearer(hub.t)).status_code == 200  # a push that is told it needn't send this
    assert d.cleanup() == (0, 0)
    age(hub, "docker_blobs", "seen")
    assert d.cleanup() == (1, 10)
    assert tc.get(url).status_code == 404 and not hub.repo.storage.exists(digest)
    assert tc.get(f"/v2/images/app/blobs/{sha(LAYER)}").status_code == 200
    # a layer that a package of another format also has stays in the store
    push_blob(tc, hub.t, b"shared")
    with hub.repo.db.connect() as conn:
        conn.execute("INSERT INTO cargo_versions (repository_id,name,norm,version,entry,size,sha256,published,published_by)"
                     " VALUES (1,'a','a','1','{}',6,?,'','')", (sha(b"shared")[7:],))
    age(hub, "docker_blobs", "seen")
    assert d.cleanup() == (1, 6) and hub.repo.storage.exists(sha(b"shared")[7:])


def test_old_uploads(hub, monkeypatch):
    import alloy.server.docker_hosted as mod

    ups = hub.repo.docker.uploads
    monkeypatch.setattr(mod, "MAX_OPEN_UPLOADS", 2)
    a, _ = start(hub.tc, hub.t), start(hub.tc, hub.t)
    assert hub.tc.post("/v2/images/app/blobs/uploads/", headers=bearer(hub.t)).status_code == 400
    ups._live[a.rpartition("/")[2]].used = 0
    b = start(hub.tc, hub.t)  # took the place of the forgotten one
    assert hub.tc.get(a, headers=bearer(hub.t)).status_code == 404
    assert ups.cleanup() == 0
    ups._live[b.rpartition("/")[2]].used = 0
    assert ups.cleanup() == 1
    assert hub.tc.delete(b, headers=bearer(hub.t)).status_code == 404
    c = start(hub.tc, hub.t)
    assert hub.tc.delete(c, headers=bearer(hub.t)).status_code == 204 and hub.tc.get(c, headers=bearer(hub.t)).status_code == 404


def test_who_may_push(hub):
    tc = hub.tc
    url = "/v2/images/team/app/blobs/uploads/"
    r = tc.post(url)
    assert r.status_code == 401 and r.headers["www-authenticate"].startswith("Bearer realm=")
    assert tc.post(url, headers={"Authorization": "Bearer guest"}).status_code == 401
    for scopes in (["read:*"], ["publish:other"], ["promote:*"]):
        assert tc.post(url, headers=bearer(token(hub, *scopes))).status_code == 403
    assert tc.post(url, headers=basic(token(hub, "publish:team/*"))).status_code == 202
    loc = start(tc, hub.t)
    assert tc.put(loc, params={"digest": sha(b"")}, headers=bearer(hub.admin)).status_code == 404  # somebody else's upload
    assert tc.put(loc.replace("/app/", "/other/"), params={"digest": sha(b"")}, headers=bearer(hub.t)).status_code == 404
    assert tc.post("/v2/nope/app/blobs/uploads/", headers=bearer(hub.t)).status_code == 404
    assert put_manifest(tc, "alloy_wrong", b"{}", "1").status_code == 401
    assert tc.post("/v2/token").status_code == 405  # Docker tries this first and then GET
    hub.repo.create_repository("hub", "proxy", "docker", config={"upstream": "https://reg.example"})
    r = tc.post("/v2/hub/app/blobs/uploads/", headers=bearer(hub.t))
    assert r.status_code == 405 and "hosted" in r.text


def test_private_repository(hub):
    tc = hub.tc
    body = push(tc, hub.t)
    make_private(hub)
    paths = [f"/v2/images/app/{p}" for p in ("manifests/1.0", f"manifests/{sha(body)}", f"blobs/{sha(LAYER)}", "tags/list",
                                             f"referrers/{sha(body)}")]
    good, wrong = token(hub, "read:app"), token(hub, "read:other", "publish:other")
    for p in paths:
        for method in ("GET", "HEAD"):
            assert tc.request(method, p).status_code == 401, p
            assert tc.request(method, p, headers=bearer(wrong)).status_code == 404, p
            r = tc.request(method, p, headers=bearer(good))
            assert r.status_code == 200 and r.headers["cache-control"].startswith("private"), p
        assert tc.get(p, headers=bearer(hub.t)).status_code == 404  # like other formats: may publish, not download
    assert tc.head(paths[0], headers=bearer(hub.t)).status_code == 200  # but a push has to see what is there
    assert tc.head(paths[0], headers=bearer(hub.t)).headers["cache-control"].startswith("private")
    assert tc.head(paths[0], headers=bearer(token(hub, "publish:other"))).status_code == 404
    push(tc, hub.t, "2.0")
    assert tc.get("/docker/images/").status_code == 404
    missing = tc.post("/v2/nope/app/blobs/uploads/", headers=bearer(good)).status_code
    assert tc.post("/v2/images/app/blobs/uploads/", headers=bearer(token(hub, "promote:x"))).status_code == missing == 404


def test_layers_of_other_images(hub):
    tc = hub.tc
    hub.repo.create_repository("secret", "hosted", "docker")
    make_private(hub, "secret")
    push(tc, hub.t, name="secret/app")
    q = f"?mount={sha(LAYER)}&from=secret/app"
    r = tc.post(f"/v2/images/copy/blobs/uploads/{q}", headers=bearer(token(hub, "publish:copy", "read:app")))
    assert r.status_code == 201 and r.headers["location"] == f"/v2/images/copy/blobs/{sha(LAYER)}"
    assert tc.get(r.headers["location"]).content == LAYER
    other = token(hub, "publish:*")  # may push to secret/app but not read it, and mustn't get at the layer this way
    start(tc, other, "images/copy2", q)
    assert tc.get(f"/v2/images/copy2/blobs/{sha(LAYER)}").status_code == 404
    for src in ("secret/none", "secret", "", "nope/app", "raw/app"):
        start(tc, hub.t, "images/copy3", f"?mount={sha(LAYER)}&from={src}")
    start(tc, hub.t, "images/copy3", f"?mount={sha(LAYER)}")


def test_signatures(hub):
    tc = hub.tc
    body = push(tc, hub.t)
    sig = image(subject={"mediaType": MANIFEST, "digest": sha(body), "size": len(body)}, artifactType="app/sig",
                annotations={"k": "v"})
    r = put_manifest(tc, hub.t, sig, sha(sig))
    assert r.status_code == 201 and r.headers["oci-subject"] == sha(body)
    url = f"/v2/images/app/referrers/{sha(body)}"
    r = tc.get(url)
    assert r.headers["content-type"] == INDEX and r.json()["manifests"] == [
        {"mediaType": MANIFEST, "digest": sha(sig), "size": len(sig), "artifactType": "app/sig", "annotations": {"k": "v"}}]
    r = tc.get(url + "?artifactType=x")
    assert r.json()["manifests"] == [] and r.headers["oci-filters-applied"] == "artifactType"
    assert tc.get(f"/v2/images/app/referrers/{sha(b'none')}").json()["manifests"] == []


def test_prune_and_cli(hub, tmp_path, capsys):
    tc = hub.tc
    old = push(tc, hub.t, "latest")
    sig = image(subject={"digest": sha(old)}, artifactType="a")
    put_manifest(tc, hub.t, sig, sha(sig))
    child = image(LAYER, note="child")
    put_manifest(tc, hub.t, child, sha(child))
    top = index(child)
    put_manifest(tc, hub.t, top, "multi", ctype=INDEX)
    age(hub, "docker_manifests", "changed")
    prune = hub.repo.docker.prune
    assert prune("images", 30) == []
    new = push(tc, hub.t, "latest", layers=(b"new",))  # counted from now, though pushed long ago
    assert prune("images", 30) == []
    age(hub, "docker_manifests", "changed")
    conf = tmp_path / "alloy.toml"
    conf.write_text(f'[storage]\ndata_dir = "{hub.cfg.data_dir}"\n')

    def cli(*args):
        main(["--config", str(conf), "docker", *args])
        return capsys.readouterr().out

    assert f"would remove app@{sha(old)}" in cli("prune", "images", "--dry-run")
    out = cli("prune", "images")
    assert f"removed app@{sha(old)}" in out and f"removed app@{sha(sig)}" in out and out.count("removed ") == 2
    for m in (new, child, top):
        assert tc.get(f"/v2/images/app/manifests/{sha(m)}").content == m
    assert "app:multi" in cli("list", "images")
    cli("remove", "images", "app:multi")
    cli("remove", "images", f"app@{sha(top)}")
    assert "multi" not in cli("list", "images")


def test_bucket(hub):
    fake = FakeS3()
    hub.repo.storage = S3Storage(hub.cfg.blob_dir, fake, "alloy", local_cache_bytes=10)
    body, url = push(hub.tc, hub.t), f"/v2/images/app/blobs/{sha(LAYER)}"
    assert LAYER in fake.objects.values()
    hub.repo.storage.path(sha(LAYER)[7:]).unlink()
    r = hub.tc.get(url, follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"].startswith("https://bucket.example/")
    assert hub.tc.head(url, follow_redirects=False).headers["content-length"] == str(len(LAYER))
    hub.repo.storage.fallback, fake.down = False, True
    r = hub.tc.put(start(hub.tc, hub.t), params={"digest": sha(b"n")}, content=b"n", headers=bearer(hub.t))
    assert r.status_code == 503
    fake.down = False
    assert hub.tc.get(f"/v2/images/app/manifests/{sha(body)}").status_code == 200


def test_webhook_and_rate_limit(hub):
    with hub.repo.db.connect() as conn:
        rid = hub.repo.repository("images")["id"]
        conn.execute("INSERT INTO webhooks (repository_id,url,kind,events,created,created_by) VALUES (?,'https://x.example',"
                     "'json','[\"publish\",\"delete\"]','','')", (rid,))
    push(hub.tc, hub.t)
    push(hub.tc, hub.t)  # nothing new
    rows = [json.loads(r["payload"]) for r in hub.repo.db.connect().execute("SELECT payload FROM webhook_deliveries")]
    assert len(rows) == 1 and rows[0]["package"]["name"] == "app" and rows[0]["package"]["version"] == "1.0"
    assert rows[0]["files"][0]["size"] == len(LAYER) + len(CONFIG)

    from test_ratelimit import limited
    tc, _ = limited(hub, writes_per_minute=2)
    for _ in range(10):
        start(tc, hub.t)
    assert [tc.post("/v2/images/app/blobs/uploads/").status_code for _ in range(3)] == [401, 401, 429]
