import hashlib
import os
import urllib.request

import pytest

from alloy.client.api import _SameOriginAuthRedirect
from alloy.config import from_dict
from alloy.server.storage import S3Storage, StorageUnavailable, make_storage
from conftest import upload


class ClientError(Exception):
    def __init__(self, code, status):
        self.response = {"Error": {"Code": code}, "ResponseMetadata": {"HTTPStatusCode": status}}


class FakeS3:
    def __init__(self):
        self.objects = {}
        self.down = False
        self.calls = []

    def _check(self):
        if self.down:
            raise ClientError("ServiceUnavailable", 503)

    def head_object(self, Bucket, Key):
        self._check()
        self.calls.append(("head", Key))
        if (Bucket, Key) not in self.objects:
            raise ClientError("404", 404)
        return {"ContentLength": len(self.objects[(Bucket, Key)])}

    def upload_file(self, path, Bucket, Key, ExtraArgs=None):
        self._check()
        self.calls.append(("put", Key))
        with open(path, "rb") as f:
            self.objects[(Bucket, Key)] = f.read()

    def download_file(self, Bucket, Key, path):
        self._check()
        self.calls.append(("get", Key))
        if (Bucket, Key) not in self.objects:
            raise ClientError("404", 404)
        with open(path, "wb") as f:
            f.write(self.objects[(Bucket, Key)])

    def delete_object(self, Bucket, Key):
        self._check()
        self.objects.pop((Bucket, Key), None)

    def generate_presigned_url(self, op, Params, ExpiresIn):
        return f"https://bucket.example/{Params['Key']}?X-Amz-Expires={ExpiresIn}"


@pytest.fixture
def s3(env):
    fake = FakeS3()
    env.repo.storage = S3Storage(env.cfg.blob_dir, fake, "alloy", prefix="blobs", local_cache_bytes=10)
    env.s3 = fake
    return env


def sha(b):
    return hashlib.sha256(b).hexdigest()


def test_publish_uploads_and_redirects(s3):
    body = b"release-bytes" * 10
    r = upload(s3.tc, s3.build, "misery-pack", "1.0.0", {"a.zip": body})
    assert r.status_code == 201, r.text
    key = f"blobs/sha256/{sha(body)[:2]}/{sha(body)[2:4]}/{sha(body)}"
    assert s3.s3.objects[("alloy", key)] == body
    # served from the local copy while it's there
    r = s3.tc.get("/files/misery-pack/1.0.0/a.zip")
    assert r.status_code == 200 and r.content == body
    # local copy gone: a redirect to the bucket, still with the hash
    s3.repo.storage.path(sha(body)).unlink()
    r = s3.tc.get("/files/misery-pack/1.0.0/a.zip", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"].startswith(f"https://bucket.example/{key}")
    assert r.headers["x-alloy-sha256"] == sha(body)
    # redirects off: fetched into the cache and sent
    s3.repo.storage.redirect = False
    r = s3.tc.get("/files/misery-pack/1.0.0/a.zip")
    assert r.status_code == 200 and r.content == body
    assert s3.repo.storage.path(sha(body)).is_file()


def test_public_url_and_missing_everywhere(s3):
    st = s3.repo.storage
    st.public_url = "https://cdn.example"
    digest, _ = st.put(open(__file__, "rb"), 10**9)
    assert st.url(digest).startswith("https://cdn.example/blobs/sha256/")
    st.delete(digest)
    assert not st.exists(digest)
    with pytest.raises(FileNotFoundError):
        st.serve(digest)


def test_bucket_down_is_503_without_fallback(s3):
    s3.repo.storage.fallback = False
    s3.s3.down = True
    r = upload(s3.tc, s3.build, "misery-pack", "1.0.0", {"a.zip": b"x"})
    assert r.status_code == 503 and r.headers["retry-after"] == "30"


def test_bucket_down_publish_queues_upload(s3):
    st = s3.repo.storage
    body = b"made while R2 was down"
    s3.s3.down = True
    r = upload(s3.tc, s3.build, "misery-pack", "1.0.0", {"a.zip": body})
    assert r.status_code == 201, r.text
    assert st.pending() == [sha(body)]
    assert st.status()["pending_uploads"] == 1
    # downloads work from the server's own copy meanwhile
    r = s3.tc.get("/files/misery-pack/1.0.0/a.zip")
    assert r.status_code == 200 and r.content == body
    # still down: nothing lost, nothing pruned
    st.local_cache_bytes = 1
    assert st.flush_pending() == (0, 1)
    st.prune_local()
    assert st.path(sha(body)).is_file()
    s3.s3.down = False
    assert st.flush_pending() == (1, 0)
    assert ("alloy", st.key(sha(body))) in s3.s3.objects
    assert st.pending() == [] and not st.pending_file.exists()


def test_full_local_mirror_never_prunes(s3):
    st = s3.repo.storage
    st.local_cache_bytes = 0
    digest, _ = st.put(open(__file__, "rb"), 10**9)
    os.utime(st.path(digest), (1, 1))
    assert st.prune_local() == (0, 0)
    assert st.path(digest).is_file()
    assert "full local mirror" in str(st.status()["local_cache_bytes"])


def test_wrong_bytes_from_bucket_rejected(s3):
    st = s3.repo.storage
    digest, _ = st.put(open(__file__, "rb"), 10**9)
    st.path(digest).unlink()
    s3.s3.objects[("alloy", st.key(digest))] = b"tampered"
    assert not st.ensure_local(digest).exists()


def test_prune_local_keeps_only_copy_and_links(s3, tmp_path):
    st = s3.repo.storage
    a, _ = st.put(open(__file__, "rb"), 10**9)
    with open(tmp_path / "b", "wb") as f:
        f.write(b"bbbbbbbbbbbbbbbbbbbbbbbb")
    bdig, _ = st.put(open(tmp_path / "b", "rb"), 10**9)
    os.link(st.path(bdig), tmp_path / "export-link")  # like the export tree
    lonely = b"only here"
    lp = st.path(sha(lonely))
    lp.parent.mkdir(parents=True, exist_ok=True)
    lp.write_bytes(lonely)  # local, never uploaded
    os.utime(lp, (1, 1))
    n, freed = st.prune_local()
    assert not st.path(a).exists()          # in the bucket: dropped
    assert st.path(bdig).exists()           # hard-linked: kept
    assert lp.exists() and ("alloy", st.key(sha(lonely))) in s3.s3.objects  # uploaded first, not dropped yet
    assert n >= 1


def test_push_backfills(s3):
    st = s3.repo.storage
    p = st.path(sha(b"old blob"))
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(b"old blob")
    up, checked = st.push()
    assert up == 1 and checked == 1
    assert st.push() == (0, 1)


def test_pypi_and_apt_files_redirect(s3):
    from test_pypi import twine, wheel

    s3.repo.create_repository("python", "hosted", "pypi")
    body = wheel()
    assert twine(s3.tc, s3.admin, "python", "demo_pkg-1.0-py3-none-any.whl", body).status_code == 200
    s3.repo.storage.path(sha(body)).unlink()
    r = s3.tc.get("/pypi/python/packages/demo-pkg/demo_pkg-1.0-py3-none-any.whl", follow_redirects=False)
    assert r.status_code == 302 and "bucket.example" in r.headers["location"]


def test_config_and_factory(tmp_path):
    cfg = from_dict({"storage": {"data_dir": str(tmp_path), "backend": "s3", "s3_bucket": "b",
                                 "s3_endpoint": "https://acct.r2.cloudflarestorage.com", "s3_redirect": False,
                                 "local_cache_bytes": 1024, "s3_fallback": False}})
    assert cfg.storage.backend == "s3" and cfg.storage.s3_redirect is False and cfg.storage.local_cache_bytes == 1024
    assert cfg.storage.s3_fallback is False and from_dict({}).storage.s3_fallback is True
    assert make_storage(from_dict({"storage": {"data_dir": str(tmp_path)}})).kind == "local"
    with pytest.raises(ValueError):
        make_storage(from_dict({"storage": {"data_dir": str(tmp_path), "backend": "s3"}}))
    with pytest.raises(ValueError):
        make_storage(from_dict({"storage": {"data_dir": str(tmp_path), "backend": "ftp"}}))


def test_client_drops_token_on_cross_host_redirect():
    h = _SameOriginAuthRedirect()
    req = urllib.request.Request("https://alloy.example/files/p/1/a", headers={"Authorization": "Bearer alloy_x"})
    new = h.redirect_request(req, None, 302, "Found", {}, "https://bucket.example/obj?sig=1")
    assert new.get_header("Authorization") is None
    same = h.redirect_request(req, None, 302, "Found", {}, "https://alloy.example/files/p/1/b")
    assert same.get_header("Authorization") == "Bearer alloy_x"


def test_storage_unavailable_type():
    assert issubclass(StorageUnavailable, Exception)


def test_real_boto3_client_presigns(tmp_path):
    pytest.importorskip("boto3")
    cfg = from_dict({"storage": {"data_dir": str(tmp_path), "backend": "s3", "s3_bucket": "alloy-blobs",
                                 "s3_endpoint": "https://acct.r2.cloudflarestorage.com", "s3_access_key_id": "AKID",
                                 "s3_secret_access_key": "secret"}})
    st = make_storage(cfg)
    url = st.url("a" * 64, "x y.zip")
    assert url.startswith("https://acct.r2.cloudflarestorage.com/alloy-blobs/sha256/aa/aa/")
    assert "X-Amz-Signature=" in url and "response-content-disposition" in url
