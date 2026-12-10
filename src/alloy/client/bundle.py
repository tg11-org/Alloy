"""`.alloy` bundles: one release plus everything needed to verify it with no network.

Layout (after the b"ALLOY-BUNDLE 1\\n" magic line, a standard zip)::

  bundle.json                 what this is: server, package, version, the ref it was exported from
  metadata/root/<n>.root.json every root version 1..N, exactly as the server signed them
  metadata/package.json       the signed package manifest, byte for byte
  metadata/timestamp.json     the timestamp at export time (informational: freshness can't be
                              checked offline)
  files/<asset>               the release's files

Verification walks the root chain from a root the user already trusts (or root 1 matched against
a fingerprint), checks the manifest's hybrid release signatures and expiry, then every file's size
and SHA-256 against the manifest. Files are stored, not compressed: the payloads are usually
already compressed and this keeps export and install fast.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import tempfile
import zipfile
from dataclasses import dataclass
from pathlib import Path

from .. import crypto, formats, metadata as md
from .trust import TrustError, TrustStore

BUNDLE_VERSION = 1


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def write(out: Path, server: str, package: str, version: str, ref: str, roots: list[bytes],
          manifest_body: bytes, timestamp_body: bytes, files: list[tuple[str, Path]]) -> dict:
    info = {
        "alloy_bundle": BUNDLE_VERSION,
        "server": server,
        "package": package,
        "version": version,
        "ref": ref,
        "exported": md.iso(md.utcnow()),
        "root_fingerprint": md.root_fingerprint(json.loads(roots[0])),
        "files": [name for name, _ in files],
    }
    tmp = out.with_name(out.name + ".part")
    with open(tmp, "wb") as raw:
        raw.write(formats.BUNDLE_MAGIC)
        with zipfile.ZipFile(raw, "w", zipfile.ZIP_STORED) as z:
            z.writestr("bundle.json", json.dumps(info, indent=1, sort_keys=True) + "\n")
            for i, body in enumerate(roots, start=1):
                z.writestr(f"metadata/root/{i}.root.json", body)
            z.writestr("metadata/package.json", manifest_body)
            if timestamp_body:
                z.writestr("metadata/timestamp.json", timestamp_body)
            for name, path in files:
                z.write(path, "files/" + name)
    os.replace(tmp, out)
    return info


@dataclass
class Verified:
    info: dict
    manifest: dict
    root: dict
    assets: list[dict]
    warnings: list[str]


def _open(path: Path) -> zipfile.ZipFile:
    with open(path, "rb") as f:
        if f.read(len(formats.BUNDLE_MAGIC)) != formats.BUNDLE_MAGIC:
            raise TrustError(f"{path} is not an .alloy bundle")
    # zipfile finds the archive from its end, so the magic line in front is fine.
    return zipfile.ZipFile(path)


def verify(path: Path | str, trust: TrustStore | None = None, fingerprint: str | None = None,
           allow_expired: bool = False, now: dt.datetime | None = None) -> Verified:
    path = Path(path)
    warnings: list[str] = []
    with _open(path) as z:
        names = set(z.namelist())
        info = json.loads(z.read("bundle.json"))
        if info.get("alloy_bundle") != BUNDLE_VERSION:
            raise TrustError("unsupported bundle version; upgrade alloyctl")
        chain = sorted(
            (int(n.split("/")[-1].split(".")[0]), n) for n in names if n.startswith("metadata/root/")
        )
        roots = {v: json.loads(z.read(n)) for v, n in chain}
        required = trust.required if trust else crypto.DEFAULT_REQUIRED_FAMILIES

        # 1. Starting point of trust.
        if trust is not None and trust.initialised():
            start_env = trust.root()
        elif fingerprint:
            start_env = roots.get(1)
            if start_env is None or md.root_fingerprint(start_env) != fingerprint.lower():
                raise TrustError("bundle's root does not match the fingerprint; refusing it")
            md.check_type(start_env, "root")
            md.verify_role(start_env, "root", start_env["signed"], required)
        else:
            raise TrustError("no trusted root: run `alloyctl trust` first or pass --fingerprint")
        trusted = start_env["signed"]
        known = {trusted["version"]: md.own_signatures(start_env)}

        # 2. Walk forward through newer roots in the bundle (old roots may have expired; that's fine).
        v = trusted["version"] + 1
        while v in roots:
            trusted = md.verify_root_update(trusted, roots[v], required)
            known[v] = md.own_signatures(roots[v])
            v += 1
        if max(roots, default=0) < trusted["version"]:
            warnings.append("this machine trusts a newer root than the bundle carries")
        try:
            md.check_expiry(trusted, now)
        except md.ExpiredError:
            if not allow_expired:
                raise
            warnings.append(f"root expired {trusted['expires']}")

        # 2b. Walk backward to older roots (from this machine's history or the bundle), so a release
        #     signed with a key that has since been rotated out still verifies.
        candidates = {**roots, **(trust.history() if trust is not None and trust.initialised() else {})}
        revoked = md.revoked_keyids(e["signed"] for e in known.values())
        v = min(known)
        while v - 1 in candidates:
            try:
                md.verify_root_predecessor(known[v], candidates[v - 1], required, revoked)
            except md.MetadataError:
                break
            known[v - 1] = md.own_signatures(candidates[v - 1])
            v -= 1
        history_chain = [known[v]["signed"] for v in sorted(known, reverse=True)]

        # 3. The package manifest.
        menv = json.loads(z.read("metadata/package.json"))
        manifest = md.check_type(menv, "package")
        if manifest.get("name") != info["package"]:
            raise TrustError("bundle's manifest is for a different package")
        used = md.verify_role_in_history(menv, "release", history_chain, required)
        if used["version"] != trusted["version"]:
            warnings.append(f"signed with the release key of root v{used['version']}, since rotated; "
                            f"root v{trusted['version']} still chains back to it")
        try:
            md.check_expiry(manifest, now)
        except md.ExpiredError:
            if not allow_expired:
                raise TrustError(
                    f"manifest expired {manifest['expires']}; export a fresh bundle or pass --allow-expired"
                ) from None
            warnings.append(f"manifest expired {manifest['expires']}")
        if trust is not None and trust.initialised():
            seen = trust.state()["manifests"].get(info["package"], 0)
            if manifest["version"] < seen:
                warnings.append(
                    f"older than the {info['package']} metadata this machine has already seen (v{seen})")

        # 4. Files.
        entry = manifest["versions"].get(info["version"])
        if entry is None:
            raise TrustError(f"signed manifest has no version {info['version']}")
        assets = entry["assets"]
        expected = {"files/" + a["name"] for a in assets}
        present = {n for n in names if n.startswith("files/") and not n.endswith("/")}
        if present != expected:
            raise TrustError(f"bundle files differ from the signed manifest: "
                             f"missing {sorted(expected - present)}, extra {sorted(present - expected)}")
        for a in assets:
            zi = z.getinfo("files/" + a["name"])
            if zi.file_size != a["size"]:
                raise TrustError(f"{a['name']}: size does not match the signed manifest")
            h = hashlib.sha256()
            with z.open(zi) as f:
                while chunk := f.read(1 << 20):
                    h.update(chunk)
            if h.hexdigest() != a["sha256"]:
                raise TrustError(f"{a['name']}: SHA-256 does not match the signed manifest")
    return Verified(info, manifest, trusted, assets, warnings)


def install(path: Path | str, dest: Path | str, trust: TrustStore | None = None, fingerprint: str | None = None,
            allow_expired: bool = False) -> tuple[Verified, list[Path]]:
    """Verify, then extract the files. Each file is re-hashed while it is written."""
    path, dest = Path(path), Path(dest)
    v = verify(path, trust, fingerprint, allow_expired)
    dest.mkdir(parents=True, exist_ok=True)
    out = []
    with _open(path) as z:
        for a in v.assets:
            name = Path(a["name"]).name
            fd, tmp = tempfile.mkstemp(dir=dest, prefix=".alloy-")
            try:
                h = hashlib.sha256()
                with os.fdopen(fd, "wb") as f, z.open("files/" + a["name"]) as src:
                    while chunk := src.read(1 << 20):
                        h.update(chunk)
                        f.write(chunk)
                if h.hexdigest() != a["sha256"]:
                    raise TrustError(f"{a['name']} changed while installing")
                os.replace(tmp, dest / name)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            out.append(dest / name)
    return v, out
