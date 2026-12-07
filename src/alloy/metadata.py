"""Signed metadata, modelled on TUF (theupdateframework.io).

Roles:
  root       offline key. Signs root.json, which names every role's keys.
  release    online key. Signs each package manifest (versions, assets, channels).
  timestamp  online key. Signs timestamp.json: current version + hash of every manifest,
             with a short expiry so a frozen mirror is noticed quickly.

Every document carries `version` (monotonic, stops rollback) and `expires` (stops freeze).
A role lists the algorithms it is signed with; a document is valid for a role only when
EVERY listed algorithm has at least `threshold` valid signatures from that role's keys.
"""

from __future__ import annotations

import datetime as dt
import json
from typing import Any, Iterable

from . import canonical, crypto
from .keys import HybridKey, Key

SPEC_VERSION = "1.0"
ROLES = ("root", "release", "timestamp")


class MetadataError(Exception):
    pass


class SignatureError(MetadataError):
    pass


class ExpiredError(MetadataError):
    pass


class RollbackError(MetadataError):
    pass


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def iso(t: dt.datetime) -> str:
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(s: str) -> dt.datetime:
    return dt.datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.timezone.utc)


def message(role: str, signed: dict) -> bytes:
    return crypto.SIG_DOMAIN + role.encode() + b"\n" + canonical.encode(signed)


def sign(role: str, signed: dict, signers: Iterable[HybridKey]) -> dict:
    msg = message(role, signed)
    sigs = []
    for hk in signers:
        for k in hk.keys:
            if k.private is None:
                raise ValueError("signing key has no private half")
            sigs.append({"keyid": k.keyid, "alg": k.alg, "sig": crypto.b64e(crypto.get(k.alg).sign(k.private, msg))})
    return {"signed": signed, "signatures": sigs}


def add_signatures(envelope: dict, role: str, signers: Iterable[HybridKey]) -> dict:
    extra = sign(role, envelope["signed"], signers)["signatures"]
    have = {(s["keyid"]) for s in envelope["signatures"]}
    envelope["signatures"] += [s for s in extra if s["keyid"] not in have]
    return envelope


def role_keys(root_signed: dict, role: str) -> tuple[dict[str, Key], dict]:
    r = root_signed["roles"].get(role)
    if r is None:
        raise MetadataError(f"root has no role {role!r}")
    keys = {}
    for kid in r["keyids"]:
        kd = root_signed["keys"].get(kid)
        if kd is None:
            raise MetadataError(f"role {role} names unknown key {kid}")
        k = Key(kd["alg"], crypto.b64d(kd["public"]))
        if k.keyid != kid:
            raise MetadataError(f"key id mismatch for {kid}")
        keys[kid] = k
    return keys, r


def verify_role(
    envelope: dict,
    role: str,
    root_signed: dict,
    required_families: Iterable[str] = crypto.DEFAULT_REQUIRED_FAMILIES,
) -> None:
    """Raise SignatureError unless `envelope` is validly signed for `role` under `root_signed`."""
    keys, r = role_keys(root_signed, role)
    algorithms = list(r["algorithms"])
    threshold = int(r.get("threshold", 1))
    if threshold < 1:
        raise SignatureError("threshold must be at least 1")
    families = set()
    for a in algorithms:
        try:
            families.add(crypto.get(a).family)
        except crypto.UnknownAlgorithm:
            raise SignatureError(
                f"role {role} requires algorithm {a!r}, which this client does not know; upgrade alloyctl"
            ) from None
    missing = set(required_families) - families
    if missing:
        raise SignatureError(f"role {role} is not signed with required families: {sorted(missing)}")

    msg = message(role, envelope["signed"])
    good: dict[str, set[str]] = {a: set() for a in algorithms}
    for s in envelope.get("signatures", []):
        k = keys.get(s.get("keyid"))
        if k is None or k.alg != s.get("alg") or k.alg not in good:
            continue
        try:
            sig = crypto.b64d(s["sig"])
        except Exception:
            continue
        if crypto.get(k.alg).verify(k.public, msg, sig):
            good[k.alg].add(s["keyid"])
    for a in algorithms:
        if len(good[a]) < threshold:
            raise SignatureError(f"{role}: {len(good[a])}/{threshold} valid {a} signatures")


def check_type(envelope: dict, kind: str) -> dict:
    s = envelope.get("signed")
    if not isinstance(s, dict) or s.get("_type") != kind:
        raise MetadataError(f"expected {kind} metadata")
    if not isinstance(s.get("version"), int) or s["version"] < 1:
        raise MetadataError("bad version")
    return s


def check_expiry(signed: dict, now: dt.datetime | None = None) -> None:
    now = now or utcnow()
    if parse_iso(signed["expires"]) <= now:
        raise ExpiredError(f"{signed['_type']} metadata expired at {signed['expires']}")


# --- builders --------------------------------------------------------------------------------

def build_root(
    version: int,
    expires: dt.datetime,
    role_holders: dict[str, list[HybridKey]],
    thresholds: dict[str, int] | None = None,
    openpgp: dict[str, list[str]] | None = None,
) -> dict:
    keys: dict[str, Any] = {}
    roles: dict[str, Any] = {}
    for role in ROLES:
        holders = role_holders.get(role) or []
        if not holders:
            raise ValueError(f"no keys for role {role}")
        ids, algs = [], []
        for hk in holders:
            for k in hk.keys:
                keys[k.keyid] = k.public_dict()
                ids.append(k.keyid)
                if k.alg not in algs:
                    algs.append(k.alg)
        roles[role] = {"keyids": sorted(ids), "algorithms": algs, "threshold": (thresholds or {}).get(role, 1)}
    out = {
        "_type": "root",
        "spec_version": SPEC_VERSION,
        "version": version,
        "expires": iso(expires),
        "keys": keys,
        "roles": roles,
    }
    if openpgp:
        # OpenPGP keys the root vouches for, by v4 fingerprint (upper-case hex). "apt" signs the
        # hosted apt repositories; alloyctl apt-key only installs a key listed here.
        out["openpgp"] = {use: sorted(f.upper() for f in fprs) for use, fprs in openpgp.items() if fprs}
    return out


def verify_root_update(trusted: dict, new_env: dict, required_families=crypto.DEFAULT_REQUIRED_FAMILIES) -> dict:
    """TUF rule: root N+1 must be signed by root N's root role AND by its own root role."""
    new = check_type(new_env, "root")
    if new["version"] != trusted["version"] + 1:
        raise RollbackError(f"expected root version {trusted['version'] + 1}, got {new['version']}")
    verify_role(new_env, "root", trusted, required_families)
    verify_role(new_env, "root", new, required_families)
    return new


def dumps(envelope: dict) -> bytes:
    """Wire format: pretty enough to read, but signatures cover canonical bytes only."""
    return (json.dumps(envelope, indent=1, sort_keys=True, ensure_ascii=False) + "\n").encode()


def root_fingerprint(envelope: dict) -> str:
    """Stable id of a root: SHA-256 of its canonical signed body (independent of whitespace)."""
    return crypto.sha256_hex(canonical.encode(envelope["signed"]))
