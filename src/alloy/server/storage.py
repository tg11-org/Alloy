"""Content-addressed blob store: local disk, or an S3-compatible bucket (Cloudflare R2, Backblaze B2, AWS S3).

Blobs are named by SHA-256. Both backends keep files on local disk under <data_dir>/blobs/sha256/ab/cd/<sha256>:
for "local" that is the store itself; for "s3" it is a cache in front of the bucket, trimmed to
`local_cache_bytes` (least recently served first, only blobs the bucket is confirmed to hold, never a file that
the export tree hard-links). `local_cache_bytes = 0` keeps every blob on local disk too: a full mirror, so
downloads keep working from the server while the bucket is unreachable.

With `s3_fallback` (the default), a publish still succeeds while the bucket is unreachable: the blob stays on local
disk, is listed in blobs/pending-upload, and is uploaded on the next background pass (or `alloy storage push`).

Downloads go through serve(): a file on local disk is sent from there. With S3 and `s3_redirect` on, a blob that
isn't on local disk is a redirect to the bucket (a presigned URL, or `s3_public_url` for a public bucket), so the
server's disk and bandwidth stay out of it; the client still checks the hash it got from the signed manifest or
index. With `s3_redirect` off, Alloy fetches the blob into its cache and sends it.
"""

from __future__ import annotations

import hashlib
import logging
import os
import tempfile
from pathlib import Path
from typing import BinaryIO
from urllib.parse import quote

log = logging.getLogger("alloy.storage")


def attachment(filename: str) -> str:
    """Content-Disposition for a download. A plain name goes into filename=, the only form `curl -OJ` understands."""
    plain = quote(filename)
    return f'attachment; filename="{filename}"' if plain == filename else f"attachment; filename*=UTF-8''{plain}"


class TooLarge(Exception):
    pass


class StorageUnavailable(Exception):
    pass


def _check(sha256: str) -> str:
    if len(sha256) != 64 or any(c not in "0123456789abcdef" for c in sha256):
        raise ValueError("bad sha256")
    return sha256


class LocalStorage:
    kind = "local"

    def __init__(self, root: Path):
        self.root = Path(root)
        (self.root / "tmp").mkdir(parents=True, exist_ok=True)
        from .packing import PackedFiles

        self.packed = PackedFiles(self)  # old versions kept as patches

    def path(self, sha256: str) -> Path:
        """Where the blob is (or would be) on local disk. No network access."""
        _check(sha256)
        return self.root / "sha256" / sha256[:2] / sha256[2:4] / sha256

    def put(self, stream: BinaryIO, max_bytes: int) -> tuple[str, int]:
        h = hashlib.sha256()
        size = 0
        fd, tmp = tempfile.mkstemp(dir=self.root / "tmp")
        try:
            with os.fdopen(fd, "wb") as out:
                while True:
                    chunk = stream.read(1 << 20)
                    if not chunk:
                        break
                    size += len(chunk)
                    if size > max_bytes:
                        raise TooLarge(f"file is larger than {max_bytes} bytes")
                    h.update(chunk)
                    out.write(chunk)
                out.flush()
                os.fsync(out.fileno())
            digest = h.hexdigest()
            dest = self.path(digest)
            dest.parent.mkdir(parents=True, exist_ok=True)
            if dest.exists():
                os.unlink(tmp)
            else:
                os.chmod(tmp, 0o644)
                os.replace(tmp, dest)
            self._after_put(digest, dest)
            return digest, size
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise

    def adopt(self, path: Path, sha256: str) -> None:
        """Like put(), for a file already on local disk whose hash the caller has checked. The file is moved, not copied."""
        dest = self.path(sha256)
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            os.unlink(path)
        else:
            with open(path, "rb") as f:
                os.fsync(f.fileno())
            os.chmod(path, 0o644)
            os.replace(path, dest)  # both are under data_dir
        self._after_put(sha256, dest)

    def _after_put(self, digest: str, local: Path) -> None:
        pass

    def exists(self, sha256: str) -> bool:
        return self.path(sha256).is_file() or bool(self.packed.find(sha256))

    def may_pack(self, sha256: str) -> bool:
        return True

    def delete(self, sha256: str) -> list[str]:
        """Returns files this one was packed against: the caller deletes those nothing else uses."""
        return self.packed.delete(_check(sha256))

    def ensure_local(self, sha256: str) -> Path:
        """The blob on local disk, fetched first if it only lives in the bucket, rebuilt first if it is packed. The
        path may not exist if the blob is missing everywhere; callers check."""
        p = self.path(sha256)
        return p if p.is_file() else self.packed.rebuild(sha256) or p

    def serve(self, sha256: str, media_type: str = "application/octet-stream", headers: dict | None = None,
              filename: str | None = None):
        """A response for downloading the blob. Blocking (may fetch from the bucket or rebuild a packed file): call it
        in a thread from async code. Raises FileNotFoundError when the blob is gone."""
        from fastapi.responses import FileResponse

        p = self.ensure_local(sha256)
        if not p.is_file():
            raise FileNotFoundError(sha256)
        return FileResponse(p, media_type=media_type, headers=headers, filename=filename)

    def local_files(self):
        base = self.root / "sha256"
        if base.is_dir():
            for p in base.rglob("*"):
                if p.is_file() and len(p.name) == 64:
                    yield p

    def prune_local(self) -> tuple[int, int]:
        return 0, 0

    def flush_pending(self) -> tuple[int, int]:
        return 0, 0

    def status(self) -> dict:
        n = size = 0
        for p in self.local_files():
            n += 1
            size += p.stat().st_size
        return {"backend": self.kind, "local_files": n, "local_bytes": size, **self.packed.status()}


class S3Storage(LocalStorage):
    kind = "s3"

    def __init__(self, root: Path, client, bucket: str, prefix: str = "", public_url: str = "",
                 redirect: bool = True, presign_seconds: int = 3600, local_cache_bytes: int = 10 * 1024**3,
                 fallback: bool = True):
        super().__init__(root)
        self.fallback = fallback
        self.pending_file = self.root / "pending-upload"
        import threading

        self._pending_lock = threading.Lock()
        self.client = client
        self.bucket = bucket
        self.prefix = prefix.strip("/") + "/" if prefix.strip("/") else ""
        self.public_url = public_url.rstrip("/")
        self.redirect = redirect
        self.presign_seconds = presign_seconds
        self.local_cache_bytes = local_cache_bytes

    def key(self, sha256: str) -> str:
        _check(sha256)
        return f"{self.prefix}sha256/{sha256[:2]}/{sha256[2:4]}/{sha256}"

    def remote_exists(self, sha256: str) -> bool:
        try:
            self.client.head_object(Bucket=self.bucket, Key=self.key(sha256))
            return True
        except Exception as e:
            if _not_found(e):
                return False
            raise StorageUnavailable(f"object storage: {e}") from None

    def upload(self, sha256: str, local: Path) -> None:
        try:
            self.client.upload_file(str(local), self.bucket, self.key(sha256), ExtraArgs={
                "ContentType": "application/octet-stream", "Metadata": {"sha256": sha256}})
        except Exception as e:
            raise StorageUnavailable(f"could not upload to object storage: {e}") from None

    def _after_put(self, digest: str, local: Path) -> None:
        self._touch(local)
        try:
            if not self.remote_exists(digest):
                self.upload(digest, local)
        except StorageUnavailable as e:
            if not self.fallback:
                raise
            log.warning("object storage unreachable (%s); keeping %s on local disk, upload queued", e, digest)
            self._pending_add(digest)

    # --- uploads queued while the bucket was unreachable ------------------------------------------

    def pending(self) -> list[str]:
        try:
            lines = self.pending_file.read_text().split()
        except FileNotFoundError:
            return []
        return list(dict.fromkeys(x for x in lines if len(x) == 64))

    def _pending_write(self, digests: list[str]) -> None:
        if not digests:
            self.pending_file.unlink(missing_ok=True)
            return
        tmp = self.pending_file.with_suffix(".tmp")
        tmp.write_text("".join(d + "\n" for d in digests))
        os.replace(tmp, self.pending_file)

    def _pending_add(self, digest: str) -> None:
        with self._pending_lock:
            self._pending_write(self.pending() + [digest])

    def _pending_drop(self, digest: str) -> None:
        with self._pending_lock:
            self._pending_write([d for d in self.pending() if d != digest])

    def flush_pending(self) -> tuple[int, int]:
        """Upload blobs queued while the bucket was down. (uploaded, still pending)."""
        done = 0
        for d in self.pending():
            p = self.path(d)
            try:
                if p.is_file() and not self.remote_exists(d):
                    self.upload(d, p)
            except StorageUnavailable as e:
                log.warning("queued uploads still waiting: %s", e)
                break
            self._pending_drop(d)
            done += 1
        return done, len(self.pending())

    def exists(self, sha256: str) -> bool:
        return super().exists(sha256) or self.remote_exists(sha256)

    def may_pack(self, sha256: str) -> bool:
        """Only what the bucket has: uploads, queued ones too, are made from the whole file."""
        return sha256 not in self.pending() and self.remote_exists(sha256)

    def delete(self, sha256: str) -> list[str]:
        bases = super().delete(sha256)
        if sha256 in self.pending():
            self._pending_drop(sha256)
        try:
            self.client.delete_object(Bucket=self.bucket, Key=self.key(sha256))
        except Exception as e:
            if not _not_found(e):
                log.warning("could not delete %s from object storage: %s", sha256, e)
        return bases

    def ensure_local(self, sha256: str) -> Path:
        """A packed file comes from the bucket too, which is quicker than rebuilding it, and is rebuilt if that fails."""
        p = self.path(sha256)
        if p.is_file():
            return p
        if not self.packed.find(sha256):
            return self._fetch(sha256, p)
        copy = self.packed.cache / sha256
        if self.packed.fresh(copy):
            return copy
        try:
            if self._fetch(sha256, copy).is_file():
                return copy
        except StorageUnavailable as e:
            log.warning("%s; rebuilding %s from its patch", e, sha256)
        return self.packed.rebuild(sha256) or p

    def _fetch(self, sha256: str, p: Path) -> Path:
        """Download from the bucket to `p`, which doesn't exist afterwards if the bucket hasn't got the file."""
        p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.root / "tmp")
        os.close(fd)
        try:
            try:
                self.client.download_file(self.bucket, self.key(sha256), tmp)
            except Exception as e:
                if _not_found(e):
                    return p
                raise StorageUnavailable(f"could not fetch from object storage: {e}") from None
            h = hashlib.sha256()
            with open(tmp, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
            if h.hexdigest() != sha256:
                log.error("object storage returned wrong bytes for %s; not using them", sha256)
                return p
            os.chmod(tmp, 0o644)
            os.replace(tmp, p)
            return p
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    def url(self, sha256: str, filename: str | None = None) -> str:
        if self.public_url:
            return f"{self.public_url}/{quote(self.key(sha256))}"
        params = {"Bucket": self.bucket, "Key": self.key(sha256)}
        if filename:
            params["ResponseContentDisposition"] = attachment(filename)
        return self.client.generate_presigned_url("get_object", Params=params, ExpiresIn=self.presign_seconds)

    def serve(self, sha256: str, media_type: str = "application/octet-stream", headers: dict | None = None,
              filename: str | None = None):
        from fastapi.responses import FileResponse, Response

        p = self.path(sha256)
        if not p.is_file():
            if self.redirect and self._can_redirect(sha256):
                h = {k: v for k, v in (headers or {}).items() if k.lower() == "x-alloy-sha256"}
                h["Location"] = self.url(sha256, filename)
                h["Cache-Control"] = "private, max-age=60"
                return Response(status_code=302, headers=h)
            p = self.ensure_local(sha256)
            if not p.is_file():
                raise FileNotFoundError(sha256)
        self._touch(p)
        return FileResponse(p, media_type=media_type, headers=headers, filename=filename)

    def _can_redirect(self, sha256: str) -> bool:
        packed = bool(self.packed.find(sha256))
        try:
            if self.remote_exists(sha256):
                return True
        except StorageUnavailable:
            if not packed:
                raise
        if not packed:
            raise FileNotFoundError(sha256)
        return False

    @staticmethod
    def _touch(p: Path) -> None:
        """Mark as recently used (atime is unreliable under relatime/noatime, so use mtime)."""
        try:
            os.utime(p)
        except OSError:
            pass

    def push(self) -> tuple[int, int]:
        """Upload every local blob the bucket lacks (moving an existing server to S3). (uploaded, checked)."""
        up = checked = 0
        for p in self.local_files():
            checked += 1
            if not self.remote_exists(p.name):
                self.upload(p.name, p)
                up += 1
        for sha256, _, _ in self.packed.files():
            checked += 1
            if not self.remote_exists(sha256):
                self.upload(sha256, self.ensure_local(sha256))
                up += 1
        return up, checked

    def prune_local(self) -> tuple[int, int]:
        """Trim the local cache to local_cache_bytes, least recently used first. (files removed, bytes freed).
        local_cache_bytes = 0 keeps everything (a full local mirror)."""
        if self.local_cache_bytes <= 0:
            return 0, 0
        files = []
        total = 0
        for p in self.local_files():
            st = p.stat()
            total += st.st_size
            files.append((st.st_mtime, st.st_size, st.st_nlink, p))
        if total <= self.local_cache_bytes:
            return 0, 0
        files.sort()
        n = freed = 0
        for _, size, nlink, p in files:
            if total <= self.local_cache_bytes:
                break
            if nlink > 1:  # hard-linked by the export tree: deleting frees nothing
                continue
            try:
                if not self.remote_exists(p.name):
                    self.upload(p.name, p)  # never drop the only copy
                    continue
            except StorageUnavailable as e:
                log.warning("local cache prune stopped: %s", e)
                break
            p.unlink()
            total -= size
            n += 1
            freed += size
        return n, freed

    def status(self) -> dict:
        d = super().status()
        d.update(bucket=self.bucket, prefix=self.prefix, redirect=self.redirect,
                 local_cache_bytes=self.local_cache_bytes or "0 (full local mirror)",
                 public_url=self.public_url or None, fallback=self.fallback, pending_uploads=len(self.pending()))
        return d


def _not_found(e: Exception) -> bool:
    resp = getattr(e, "response", None)
    if isinstance(resp, dict):
        code = str(resp.get("Error", {}).get("Code", ""))
        status = resp.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return code in ("404", "NoSuchKey", "NotFound") or status == 404
    return isinstance(e, (FileNotFoundError, KeyError))


def make_storage(cfg) -> LocalStorage:
    s = cfg.storage
    if s.backend == "local":
        return LocalStorage(cfg.blob_dir)
    if s.backend != "s3":
        raise ValueError(f"[storage] backend must be 'local' or 's3', not {s.backend!r}")
    if not s.s3_bucket:
        raise ValueError("[storage] backend = 's3' needs s3_bucket")
    try:
        import boto3
        from botocore.config import Config as BotoConfig
    except ImportError:
        raise ValueError("[storage] backend = 's3' needs boto3: pip install 'tg11-alloy[s3]'") from None
    secret = s.s3_secret_access_key
    if s.s3_secret_access_key_file:
        secret = Path(s.s3_secret_access_key_file).read_text().strip()
    kw = {"region_name": s.s3_region or None,
          "config": BotoConfig(signature_version="s3v4", retries={"max_attempts": 5, "mode": "standard"})}
    if s.s3_endpoint:
        kw["endpoint_url"] = s.s3_endpoint
    if s.s3_access_key_id:
        kw["aws_access_key_id"] = s.s3_access_key_id
        kw["aws_secret_access_key"] = secret
    client = boto3.client("s3", **kw)
    return S3Storage(cfg.blob_dir, client, s.s3_bucket, s.s3_prefix, s.s3_public_url, s.s3_redirect,
                     s.s3_presign_seconds, s.local_cache_bytes, s.s3_fallback)
