"""Hosted Docker (OCI) repositories: images pushed to Alloy. The routes are in docker_web, the proxy is in docker.

    docker push alloy.tg11.org/<repo>/<image>:<tag>

* Layers and image configs are in the blob store, like every other format's files, so they can live in S3/R2 too and
  equal ones are stored once. `docker_blobs` says which image has which blob: a blob is only readable through an image
  that has it, and a client is never told that some other image already does.
* Manifests are in the database, byte for byte as pushed. `docker_refs` lists what each of them needs. A manifest is
  refused unless all of that is there, so every tag can be pulled.
* Tags move, as on every registry: pushing `latest` again needs only the publish right. What a tag pointed at before
  stays pullable by digest until it is deleted or `alloy docker prune` removes it.
* Blobs no manifest needs (a push that broke off, a deleted image) are dropped a day after they were last asked for.

A push sends each layer as a POST, one or more PATCHes and a PUT. What has arrived waits in <data_dir>/docker-uploads/
until the PUT names its digest. It is written and hashed as it comes in, so a layer takes little memory whatever its size.
"""

from __future__ import annotations

import asyncio
import datetime as dt
import hashlib
import json
import logging
import re
import secrets
import shutil
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .. import metadata as md
from .auth import Principal
from .docker import IMAGE_RE, MANIFEST_TYPES, BlobUnknown, ManifestUnknown, TAG_RE
from .service import AlloyError, Conflict, Forbidden, NotFound

log = logging.getLogger("alloy.docker")

SHA256_RE = re.compile(r"sha256:([0-9a-f]{64})")
INDEX_TYPES = MANIFEST_TYPES[:2]
OCI_INDEX = MANIFEST_TYPES[0]
KEEP_UNUSED = dt.timedelta(days=1)
UPLOAD_TTL = 24 * 3600
MAX_OPEN_UPLOADS = 100          # per token; a client sends about five layers at a time
IDLE_SECONDS = 600              # past the limit, uploads quiet for this long make room
PIECE = 1024**2


class PushError(AlloyError):
    status = 400
    code = "MANIFEST_INVALID"


class BlobMissing(AlloyError):
    status = 400
    code = "MANIFEST_BLOB_UNKNOWN"


class DigestInvalid(AlloyError):
    status = 400
    code = "DIGEST_INVALID"


class UploadUnknown(NotFound):
    code = "BLOB_UPLOAD_UNKNOWN"


class UploadInvalid(AlloyError):
    status = 400
    code = "BLOB_UPLOAD_INVALID"


class TooBig(AlloyError):
    status = 413
    code = "SIZE_INVALID"


def sha256_of(digest: str) -> str:
    m = SHA256_RE.fullmatch(digest or "")
    if not m:
        raise DigestInvalid(f"Alloy stores images by sha256 digest, not {(digest or '')[:80]!r}")
    return m[1]


def check_image(name: str) -> str:
    if len(name) > 255 or not IMAGE_RE.fullmatch(name):
        raise NotFound(f"not a valid image name: {name}")
    return name


def parse_manifest(body: bytes, ctype: str) -> dict:
    """{type, refs: [(digest, may be missing)], subject, artifact, annotations}; PushError if it isn't a manifest."""
    try:
        doc = json.loads(body)
    except (ValueError, RecursionError):
        raise PushError("the manifest is not JSON") from None
    if not isinstance(doc, dict) or doc.get("schemaVersion") != 2:
        raise PushError("only image manifests of schema version 2 are supported")
    ctype = ctype.partition(";")[0].strip().lower() or doc.get("mediaType")
    if ctype not in MANIFEST_TYPES:
        raise PushError(f"unsupported manifest type {str(ctype)[:100]!r}")
    if doc.get("mediaType", ctype) != ctype:
        raise PushError(f"the manifest says it is {str(doc['mediaType'])[:100]!r} but was sent as {ctype!r}")
    is_index = ctype in INDEX_TYPES
    parts = doc.get("manifests" if is_index else "layers")
    if parts is None:
        parts = []
    config = doc.get("config")
    if not isinstance(parts, list) or (not is_index and not isinstance(config, dict)):
        raise PushError("the manifest lacks its list of manifests" if is_index else "the manifest lacks a config or layers")
    refs = []
    for d in parts if is_index else [config, *parts]:
        if not isinstance(d, dict) or not isinstance(d.get("digest"), str):
            raise PushError("the manifest has an entry without a digest")
        sha256_of(d["digest"])
        refs.append((d["digest"], bool(d.get("urls"))))  # with urls: a layer its maker doesn't let others distribute
    subject = doc.get("subject")
    if subject is not None:
        if not isinstance(subject, dict) or not isinstance(subject.get("digest"), str):
            raise PushError("the manifest's subject has no digest")
        sha256_of(subject["digest"])
        subject = subject["digest"]
    artifact = doc.get("artifactType") or (None if is_index else config.get("mediaType"))
    notes = doc.get("annotations")
    return {"type": ctype, "refs": refs, "subject": subject, "artifact": artifact if isinstance(artifact, str) else None,
            "annotations": notes if isinstance(notes, dict) else None}


# --- layers on their way in ------------------------------------------------------------------------

class PushUpload:
    """One layer being sent. Everything that changes it holds `lock`."""

    def __init__(self, uid: str, path: Path, hasher=None):
        self.id = uid
        self.path = path
        self.lock = asyncio.Lock()
        self.size = path.stat().st_size
        self.hasher = hasher   # of the bytes so far; None after a restart: finishing then reads the file again
        self.used = time.time()

    def write(self, data: bytes) -> None:
        with open(self.path, "ab") as f:
            f.write(data)
        if self.hasher is not None:
            self.hasher.update(data)
        self.size += len(data)
        self.used = time.time()

    def rollback(self, size: int, hasher) -> None:
        with open(self.path, "ab") as f:
            f.truncate(size)
        self.size, self.hasher = size, hasher

    def sha256(self) -> str:
        if self.hasher is None:
            self.hasher = hashlib.sha256()
            with open(self.path, "rb") as f:
                while chunk := f.read(PIECE):
                    self.hasher.update(chunk)
        return self.hasher.hexdigest()


class PushUploads:
    def __init__(self, cfg):
        self.root = cfg.data_dir / "docker-uploads"
        self.max_bytes = cfg.max_upload_bytes
        self.min_free = cfg.docker_min_free_bytes
        self._live: dict[str, PushUpload] = {}

    def _metas(self):
        if self.root.is_dir():
            for d in self.root.iterdir():
                try:
                    yield d, json.loads((d / "meta.json").read_text())
                except (OSError, ValueError):
                    yield d, {}

    def _idle(self, d: Path) -> float:
        up = self._live.get(d.name)
        try:
            return time.time() - (up.used if up else max(p.stat().st_mtime for p in (d, *d.iterdir())))
        except OSError:  # gone meanwhile
            return 0.0

    def check_space(self) -> None:
        if shutil.disk_usage(self.root).free < self.min_free:
            log.error("push refused: less than [docker] min_free_bytes (%d) of disk space left", self.min_free)
            raise TooBig("the server is low on disk space and takes no images right now")

    def start(self, who: Principal, r, image: str) -> PushUpload:
        self.root.mkdir(parents=True, exist_ok=True)
        self.check_space()
        mine = [d for d, m in self._metas() if m.get("token_id") == who.token_id]
        if len(mine) >= MAX_OPEN_UPLOADS:  # broken pushes leave some behind; clients start over with new ones
            idle = [d for d in mine if self._idle(d) > IDLE_SECONDS]
            if not idle:
                raise AlloyError(f"too many unfinished uploads for this token (max {MAX_OPEN_UPLOADS}); try again later")
            for d in idle:
                self.drop(d.name)
        uid = secrets.token_urlsafe(24)
        d = self.root / uid
        d.mkdir(mode=0o700)
        (d / "data").touch(mode=0o600)
        (d / "meta.json").write_text(json.dumps({"token_id": who.token_id, "repository_id": r["id"], "image": image}))
        up = self._live[uid] = PushUpload(uid, d / "data", hashlib.sha256())
        return up

    def get(self, uid: str, who: Principal, r, image: str) -> PushUpload:
        """An upload can only be continued by the token that started it, for the same image."""
        d = self.root / uid
        try:
            if not re.fullmatch(r"[A-Za-z0-9_-]{16,64}", uid):
                raise ValueError
            meta = json.loads((d / "meta.json").read_text())
            if meta != {"token_id": who.token_id, "repository_id": r["id"], "image": image}:
                raise ValueError
            return self._live.get(uid) or self._live.setdefault(uid, PushUpload(uid, d / "data"))
        except (OSError, ValueError):
            raise UploadUnknown("no such upload; it may have been finished, cancelled or too old") from None

    async def receive(self, up: PushUpload, stream, resumable: bool) -> None:
        """Append a request's body: all of it or nothing. resumable: the client numbers its chunks, so it can send a
        broken one again. Others start over with a new upload, and this one goes."""
        size, hasher = up.size, up.hasher.copy() if up.hasher is not None else None
        buf = bytearray()

        def flush():
            if up.size + len(buf) > self.max_bytes:
                raise TooBig(f"the layer is too large (at most {self.max_bytes} bytes)")
            self.check_space()
            up.write(bytes(buf))
            buf.clear()

        try:
            async for piece in stream:
                buf += piece
                if len(buf) >= PIECE:
                    await asyncio.to_thread(flush)
            if buf:
                await asyncio.to_thread(flush)
        except BaseException:
            if resumable:
                up.rollback(size, hasher)
            else:
                self.drop(up.id)
            raise

    def drop(self, uid: str) -> None:
        self._live.pop(uid, None)
        shutil.rmtree(self.root / uid, ignore_errors=True)

    def cleanup(self) -> int:
        old = [d.name for d, _ in self._metas() if self._idle(d) > UPLOAD_TTL]
        for uid in old:
            self.drop(uid)
        return len(old)


# --- images ----------------------------------------------------------------------------------------

# Manifests an image's manifest leads to, itself included. Parameters: manifest id.
_TREE = """WITH RECURSIVE tree(id) AS (SELECT ? UNION SELECT c.id FROM tree
  JOIN docker_manifests p ON p.id=tree.id JOIN docker_refs x ON x.manifest_id=p.id
  JOIN docker_manifests c ON c.repository_id=p.repository_id AND c.image=p.image AND c.digest=x.digest)"""


class DockerHosted:
    def __init__(self, repo):
        self.repo = repo
        self.uploads = PushUploads(repo.cfg)
        # Finishing a layer may include uploading it to the bucket. Two at a time, and not in the threads that
        # everything else on the server shares.
        self.pool = ThreadPoolExecutor(2, "docker-push")

    def _hosted(self, conn, name: str):
        r = conn.execute("SELECT * FROM repositories WHERE name=? AND format='docker'", (name,)).fetchone()
        if r is None:
            raise NotFound(f"no Docker repository {name}")
        if r["type"] != "hosted":
            raise AlloyError(f"{name} is a {r['type']} repository, not a hosted one")
        return r

    @staticmethod
    def may(who: Principal, r, image: str, action: str) -> bool:
        return who.may_use_repo(r["id"], action) and who.allows(action, image)

    def check_rights(self, who: Principal, r, image: str, action: str) -> None:
        if not self.may(who, r, image, action):
            raise Forbidden(f"this token may not {action} {image} in {r['name']}")

    # --- blobs ---------------------------------------------------------------------------------

    def blob(self, r, image: str, digest: str):
        row = self.repo.db.connect().execute(
            "SELECT * FROM docker_blobs WHERE repository_id=? AND image=? AND sha256=?",
            (r["id"], image, sha256_of(digest))).fetchone()
        if row is None:
            raise BlobUnknown(f"{image} has no blob {digest}")
        return row

    def keep(self, row) -> None:
        """A client that is told a blob is here won't send it, so it has to stay until the manifest arrives."""
        now = md.utcnow()
        if now - md.parse_iso(row["seen"]) > dt.timedelta(hours=1):
            with self.repo.db.connect() as conn:
                conn.execute("UPDATE docker_blobs SET seen=? WHERE id=?", (md.iso(now), row["id"]))

    def _add_blob(self, conn, r, image: str, sha256: str, size: int) -> None:
        conn.execute("INSERT INTO docker_blobs (repository_id, image, sha256, size, seen) VALUES (?,?,?,?,?)"
                     " ON CONFLICT(repository_id, image, sha256) DO UPDATE SET seen=excluded.seen",
                     (r["id"], image, sha256, size, md.iso(md.utcnow())))

    def mount(self, r, image: str, src, src_image: str, digest: str) -> bool:
        """Give the image a blob that another one has. The caller has checked that the client may read that one."""
        with self.repo.db.connect() as conn:
            row = conn.execute("SELECT * FROM docker_blobs WHERE repository_id=? AND image=? AND sha256=?",
                               (src["id"], src_image, sha256_of(digest))).fetchone()
            if row is not None:
                self._add_blob(conn, r, image, row["sha256"], row["size"])
            return row is not None

    async def finish(self, up: PushUpload, r, image: str, digest: str) -> None:
        await asyncio.get_running_loop().run_in_executor(self.pool, self._finish, up, r, image, digest)

    def _finish(self, up: PushUpload, r, image: str, digest: str) -> None:
        try:
            want, got = sha256_of(digest), up.sha256()
            if got != want:
                raise DigestInvalid(f"the layer that arrived is sha256:{got}, not {digest}")
            try:
                self.repo.storage.adopt(up.path, got)
                with self.repo.db.connect() as conn:
                    self._add_blob(conn, r, image, got, up.size)
                if not self.repo.storage.exists(got):  # deleted with its last user just before the line above
                    with self.repo.db.connect() as conn:
                        conn.execute("DELETE FROM docker_blobs WHERE repository_id=? AND image=? AND sha256=?",
                                     (r["id"], image, got))
                    raise UploadInvalid("the layer could not be stored; push again")
            except BaseException:
                self.repo._gc_blobs([got])
                raise
        finally:
            self.uploads.drop(up.id)

    # --- manifests -----------------------------------------------------------------------------

    def put_manifest(self, who: Principal, repo_name: str, image: str, ref: str, body: bytes, ctype: str,
                     ip: str | None = None) -> tuple[str, str | None]:
        """(digest, subject) of the manifest, now stored. ref: a tag or its digest."""
        digest = "sha256:" + hashlib.sha256(body).hexdigest()
        tag = None if ":" in ref else ref
        if tag is None and ref != digest:
            sha256_of(ref)
            raise DigestInvalid(f"the manifest that arrived is {digest}, not {ref}")
        if tag is not None and not TAG_RE.fullmatch(tag):
            raise PushError(f"not a valid tag: {tag[:200]}")
        m = parse_manifest(body, ctype)
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
            self.check_rights(who, r, image, "publish")
            here = (r["id"], image)
            for d, optional in m["refs"]:
                found = conn.execute("SELECT 1 FROM docker_blobs WHERE repository_id=? AND image=? AND sha256=?",
                                     (*here, d[7:])).fetchone()
                if m["type"] in INDEX_TYPES and not found:  # build caches list layers in an index, too
                    found = conn.execute("SELECT 1 FROM docker_manifests WHERE repository_id=? AND image=? AND digest=?",
                                         (*here, d)).fetchone()
                if not found and not optional:
                    raise BlobMissing(f"{image} has no {d}, which this manifest needs; push that first")
            now = md.iso(md.utcnow())
            old = conn.execute("SELECT id, media_type FROM docker_manifests WHERE repository_id=? AND image=? AND digest=?",
                               (*here, digest)).fetchone()
            if old is not None and old["media_type"] != m["type"]:
                raise PushError(f"{digest} is stored as {old['media_type']}")
            if old is None:
                mid = conn.execute(
                    "INSERT INTO docker_manifests (repository_id, image, digest, media_type, body, size, subject,"
                    " artifact_type, annotations, pushed, pushed_by, changed) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (*here, digest, m["type"], body, len(body), m["subject"], m["artifact"],
                     json.dumps(m["annotations"]) if m["annotations"] else None, now, who.actor, now)).lastrowid
                conn.executemany("INSERT OR IGNORE INTO docker_refs (manifest_id, digest) VALUES (?,?)",
                                 [(mid, d) for d, _ in m["refs"]])
            else:
                mid = old["id"]
                conn.execute("UPDATE docker_manifests SET changed=? WHERE id=?", (now, mid))
            before = self._tag(conn, r, image, tag) if tag else None
            if tag and before != digest:
                conn.execute("INSERT INTO docker_tags (repository_id, image, tag, digest, updated, updated_by)"
                             " VALUES (?,?,?,?,?,?) ON CONFLICT(repository_id, image, tag) DO UPDATE SET"
                             " digest=excluded.digest, updated=excluded.updated, updated_by=excluded.updated_by",
                             (*here, tag, digest, now, who.actor))
                self._untagged(conn, r, image, before)
                self.repo.emit(conn, r, "publish", image, tag, who.actor, files=[
                    {"name": f"{image}:{tag}", "sha256": digest[7:], "size": self._size(conn, mid)}])
            if old is None or (tag and before != digest):
                self.repo.audit(conn, who.actor, "docker.push", f"{repo_name}/{image}{':' + tag if tag else '@' + digest}",
                                {"digest": digest, **({"previous": before} if before else {})}, ip)
        return digest, m["subject"]

    @staticmethod
    def _tag(conn, r, image: str, tag: str) -> str | None:
        t = conn.execute("SELECT digest FROM docker_tags WHERE repository_id=? AND image=? AND tag=?",
                         (r["id"], image, tag)).fetchone()
        return t["digest"] if t else None

    @staticmethod
    def _untagged(conn, r, image: str, digest: str | None) -> None:
        """prune() counts days from here."""
        if digest:
            conn.execute("UPDATE docker_manifests SET changed=? WHERE repository_id=? AND image=? AND digest=?",
                         (md.iso(md.utcnow()), r["id"], image, digest))

    @staticmethod
    def _size(conn, manifest_id: int) -> int:
        """Bytes of every layer and config the manifest leads to, for all platforms together."""
        return conn.execute(f"{_TREE} SELECT coalesce(sum(b.size),0) FROM docker_blobs b JOIN docker_manifests m ON m.id=?"
                            " WHERE b.repository_id=m.repository_id AND b.image=m.image AND 'sha256:' || b.sha256 IN"
                            " (SELECT digest FROM docker_refs WHERE manifest_id IN tree)",
                            (manifest_id, manifest_id)).fetchone()[0]

    def manifest(self, r, image: str, ref: str):
        conn = self.repo.db.connect()
        digest = ref if ":" in ref else self._tag(conn, r, image, ref)
        row = conn.execute("SELECT * FROM docker_manifests WHERE repository_id=? AND image=? AND digest=?",
                           (r["id"], image, digest)).fetchone()
        if row is None:
            raise ManifestUnknown(f"no {image}{'@' if ':' in ref else ':'}{ref[:200]} in {r['name']}")
        return row

    def tags(self, r, image: str, n: str | None, last: str | None) -> tuple[list[str], str | None]:
        """One page of tags in alphabetical order, and the query string of the next page."""
        conn = self.repo.db.connect()
        if not conn.execute("SELECT 1 FROM docker_manifests WHERE repository_id=? AND image=?", (r["id"], image)).fetchone():
            raise NotFound(f"no image {image} in {r['name']}")
        limit = min(int(n), 10_000) if n and n.isdecimal() else 10_000
        tags = [t["tag"] for t in conn.execute(
            "SELECT tag FROM docker_tags WHERE repository_id=? AND image=? AND tag>? ORDER BY tag LIMIT ?",
            (r["id"], image, last or "", limit + 1))]
        more = limit and len(tags) > limit
        return tags[:limit], f"n={limit}&last={tags[limit - 1]}" if more else None

    def referrers(self, r, image: str, digest: str, artifact_type: str | None) -> dict:
        """An index of the manifests (signatures, SBOMs) that name this one as their subject."""
        sha256_of(digest)
        out = []
        for m in self.repo.db.connect().execute(
                "SELECT * FROM docker_manifests WHERE repository_id=? AND image=? AND subject=? ORDER BY id",
                (r["id"], image, digest)):
            if artifact_type and m["artifact_type"] != artifact_type:
                continue
            d = {"mediaType": m["media_type"], "digest": m["digest"], "size": m["size"]}
            if m["artifact_type"]:
                d["artifactType"] = m["artifact_type"]
            if m["annotations"]:
                d["annotations"] = json.loads(m["annotations"])
            out.append(d)
        return {"schemaVersion": 2, "mediaType": OCI_INDEX, "manifests": out}

    # --- removing ------------------------------------------------------------------------------

    def remove(self, who: Principal, repo_name: str, image: str, ref: str, ip: str | None = None) -> None:
        """ref: a tag, which leaves the image itself, or a digest, which takes the tags that point at it along."""
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
            self.check_rights(who, r, image, "delete")
            here = (r["id"], image)
            if ":" not in ref:
                before = self._tag(conn, r, image, ref)
                if before is None:
                    raise ManifestUnknown(f"no {image}:{ref[:200]} in {repo_name}")
                conn.execute("DELETE FROM docker_tags WHERE repository_id=? AND image=? AND tag=?", (*here, ref))
                self._untagged(conn, r, image, before)
                gone = [ref]
            else:
                m = conn.execute("SELECT id FROM docker_manifests WHERE repository_id=? AND image=? AND digest=?",
                                 (*here, ref)).fetchone()
                if m is None:
                    raise ManifestUnknown(f"no {image}@{ref[:200]} in {repo_name}")
                parent = conn.execute("SELECT p.digest FROM docker_refs x JOIN docker_manifests p ON p.id=x.manifest_id"
                                      " WHERE p.repository_id=? AND p.image=? AND x.digest=?", (*here, ref)).fetchone()
                if parent:
                    raise Conflict(f"{ref} is part of the multi-platform image {parent['digest']}; delete that instead")
                gone = [t["tag"] for t in conn.execute(
                    "DELETE FROM docker_tags WHERE repository_id=? AND image=? AND digest=? RETURNING tag", (*here, ref))]
                conn.execute("DELETE FROM docker_manifests WHERE id=?", (m["id"],))
            self.repo.audit(conn, who.actor, "docker.remove", f"{repo_name}/{image}{'@' if ':' in ref else ':'}{ref}",
                            {"tags": gone} if ":" in ref else {"digest": before}, ip)
            for t in gone or [ref]:
                self.repo.emit(conn, r, "delete", image, t, who.actor)
        self.drop_unused()

    def drop_unused(self) -> tuple[int, int]:
        """Blobs that no manifest of their image needs and nobody asked for in a day: (number, bytes)."""
        with self.repo.db.connect() as conn:
            rows = conn.execute(
                "DELETE FROM docker_blobs WHERE seen<? AND NOT EXISTS (SELECT 1 FROM docker_refs x"
                " JOIN docker_manifests m ON m.id=x.manifest_id WHERE x.digest='sha256:' || docker_blobs.sha256"
                " AND m.repository_id=docker_blobs.repository_id AND m.image=docker_blobs.image) RETURNING sha256, size",
                (md.iso(md.utcnow() - KEEP_UNUSED),)).fetchall()
        self.repo._gc_blobs([x["sha256"] for x in rows])
        return len(rows), sum(x["size"] for x in rows)

    def prune(self, repo_name: str, days: float, dry_run: bool = False, actor: str = "cli") -> list[str]:
        """Delete manifests that have had no tag for `days`, unless a tagged or younger one needs them."""
        cutoff, gone = md.iso(md.utcnow() - dt.timedelta(days=days)), []
        with self.repo.db.connect() as conn:
            r = self._hosted(conn, repo_name)
            rows = conn.execute("SELECT id, image, digest, subject, changed FROM docker_manifests WHERE repository_id=?",
                                (r["id"],)).fetchall()
            tagged = {(t["image"], t["digest"]) for t in conn.execute(
                "SELECT image, digest FROM docker_tags WHERE repository_id=?", (r["id"],))}
            live: set[tuple[str, str]] = set()
            todo = [m for m in rows if (m["image"], m["digest"]) in tagged or m["changed"] >= cutoff]
            by_key = {(m["image"], m["digest"]): m for m in rows}
            signs: dict[tuple[str, str], list] = {}
            for m in rows:
                if m["subject"]:
                    signs.setdefault((m["image"], m["subject"]), []).append(m)
            while todo:
                m = todo.pop()
                key = (m["image"], m["digest"])
                if key in live:
                    continue
                live.add(key)
                todo += signs.get(key, [])  # signatures and SBOMs have no tag; they stay with their image
                todo += [by_key[m["image"], x["digest"]] for x in conn.execute(
                    "SELECT digest FROM docker_refs WHERE manifest_id=?", (m["id"],)) if (m["image"], x["digest"]) in by_key]
            for key, m in by_key.items():
                if key not in live:
                    gone.append(f"{m['image']}@{m['digest']}")
                    if not dry_run:
                        conn.execute("DELETE FROM docker_manifests WHERE id=?", (m["id"],))
            if gone and not dry_run:
                self.repo.audit(conn, actor, "docker.prune", repo_name, {"days": days, "manifests": gone})
        if gone and not dry_run:
            self.drop_unused()
        return gone

    def cleanup(self) -> tuple[int, int]:
        self.uploads.cleanup()
        return self.drop_unused()

    # --- lists ---------------------------------------------------------------------------------

    def images(self, repo_id: int) -> list[dict]:
        """Every image with its tags, the newest first, and how many manifests have none."""
        conn = self.repo.db.connect()
        out: dict[str, dict] = {}
        for m in conn.execute("SELECT DISTINCT image FROM docker_manifests WHERE repository_id=? ORDER BY image", (repo_id,)):
            out[m["image"]] = {"name": m["image"], "tags": [], "size": conn.execute(
                "SELECT coalesce(sum(size),0) FROM docker_blobs WHERE repository_id=? AND image=?",
                (repo_id, m["image"])).fetchone()[0]}
        for t in conn.execute("SELECT t.*, m.id mid FROM docker_tags t JOIN docker_manifests m ON m.repository_id="
                              "t.repository_id AND m.image=t.image AND m.digest=t.digest WHERE t.repository_id=?"
                              " ORDER BY t.updated DESC, t.tag", (repo_id,)):
            out[t["image"]]["tags"].append({"tag": t["tag"], "digest": t["digest"], "updated": t["updated"],
                                            "size": self._size(conn, t["mid"])})
        return list(out.values())
