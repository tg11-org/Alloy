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
    exclude: Iterable[str] = (),
) -> None:
    """Raise SignatureError unless `envelope` is validly signed for `role` under `root_signed`.

    Signatures by key ids in `exclude` (revoked keys) do not count.
    """
    keys, r = role_keys(root_signed, role)
    for kid in exclude:
        keys.pop(kid, None)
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
    previous: dict | None = None,
    revoked: Iterable[str] = (),
) -> dict:
    """`previous` (from root_link) pins root N-1 by hash, so a client that only has root N can still
    prove which keys signed older artifacts. `revoked` lists key ids that must never be honoured again,
    not even for old artifacts (use it when rotating a key because it leaked)."""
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
    if previous:
        out["previous"] = {"version": int(previous["version"]), "sha256": str(previous["sha256"])}
    revoked = sorted(set(revoked))
    if revoked:
        out["revoked_keyids"] = revoked
    return out


def root_link(prev_envelope: dict) -> dict:
    """What root N records about root N-1: its version and fingerprint."""
    return {"version": prev_envelope["signed"]["version"], "sha256": root_fingerprint(prev_envelope)}


def root_keyids(root_signed: dict) -> set[str]:
    return set(root_signed["roles"]["root"]["keyids"])


def own_signatures(envelope: dict) -> dict:
    """Copy of a root envelope keeping only signatures by its own root role.

    Anyone can append extra valid signatures to an envelope in transit. They do no harm when walking
    forward, but walking backward ("which root came before this one?") trusts the signatures on the
    newer root, so roots are stored with only their own root role's signatures.
    """
    ids = root_keyids(envelope["signed"])
    return {"signed": envelope["signed"], "signatures": [s for s in envelope["signatures"] if s.get("keyid") in ids]}


def verify_root_predecessor(new_envelope: dict, old_envelope: dict, required_families=crypto.DEFAULT_REQUIRED_FAMILIES,
                            revoked: Iterable[str] = ()) -> dict:
    """Backward step: given trusted root N, decide whether `old_envelope` really is root N-1.

    If root N records the hash of N-1 (`previous`), that settles it. Older roots have no link; then N-1
    is accepted only if its own root keys signed N, and N's envelope must already be reduced to
    own_signatures(), so only keys that N itself trusts as root can vouch. Without a hash link that means
    the walk cannot cross a root key rotation, which is the safe failure.
    """
    new = new_envelope["signed"]
    old = check_type(old_envelope, "root")
    if old["version"] != new["version"] - 1:
        raise RollbackError(f"expected root version {new['version'] - 1}, got {old['version']}")
    link = new.get("previous")
    if link is not None:
        if link.get("version") != old["version"] or link.get("sha256") != root_fingerprint(old_envelope):
            raise SignatureError(f"root v{old['version']} is not the one root v{new['version']} records")
        return old
    if root_keyids(old) & set(revoked):
        raise SignatureError(f"root v{old['version']} relies on a revoked root key")
    verify_role(old_envelope, "root", old, required_families)
    verify_role(new_envelope, "root", old, required_families, exclude=revoked)
    return old


def revoked_keyids(roots: Iterable[dict]) -> set[str]:
    out: set[str] = set()
    for r in roots:
        out.update(r.get("revoked_keyids") or ())
    return out


def verify_role_in_history(envelope: dict, role: str, roots: list[dict],
                           required_families=crypto.DEFAULT_REQUIRED_FAMILIES) -> dict:
    """Verify against the newest root first, then each older trusted root in turn.

    `roots` are signed root bodies the caller has already verified as one chain, newest first. Lets a
    client that only trusts today's root verify something signed with a key that has since been rotated
    out, unless any root in the chain revoked that key. Returns the root that verified it.
    """
    if not roots:
        raise MetadataError("no trusted root")
    revoked = revoked_keyids(roots)
    first_error: Exception | None = None
    for r in roots:
        try:
            verify_role(envelope, role, r, required_families, exclude=revoked)
            return r
        except (SignatureError, MetadataError) as e:
            first_error = first_error or e
    raise first_error  # type: ignore[misc]


def next_root(
    prev_envelope: dict,
    expires: dt.datetime,
    *,
    add: dict[str, list[HybridKey]] | None = None,
    replace_root: list[HybridKey] | None = None,
    drop_keyids: Iterable[str] = (),
    revoke_keyids: Iterable[str] = (),
    add_openpgp: dict[str, list[str]] | None = None,
    drop_openpgp: Iterable[str] = (),
) -> dict:
    """Root N+1 from root N: same keys unless told otherwise, hash-linked to N.

    The one-command way to renew a root before it expires, or to move any role to new keys:
    add the new key while the old one is still listed, switch over, then drop (or revoke) the old one.
    """
    import copy

    old = prev_envelope["signed"]
    keys: dict[str, Any] = copy.deepcopy(old["keys"])
    roles: dict[str, Any] = copy.deepcopy(old["roles"])
    revoked = set(old.get("revoked_keyids") or ()) | set(revoke_keyids)
    drop = set(drop_keyids) | set(revoke_keyids)
    if replace_root:
        roles["root"]["keyids"] = []
    for role, holders in list((add or {}).items()) + [("root", replace_root or [])]:
        if role not in roles:
            raise ValueError(f"unknown role {role}")
        for hk in holders:
            for k in hk.keys:
                if k.keyid in revoked:
                    raise ValueError(f"key {k.keyid} is revoked and cannot be added back")
                keys[k.keyid] = k.public_dict()
                if k.keyid not in roles[role]["keyids"]:
                    roles[role]["keyids"].append(k.keyid)
    for role, r in roles.items():
        r["keyids"] = sorted(k for k in r["keyids"] if k not in drop)
        if not r["keyids"]:
            raise ValueError(f"role {role} would have no keys left")
        algs = []
        for kid in r["keyids"]:
            if keys[kid]["alg"] not in algs:
                algs.append(keys[kid]["alg"])
        r["algorithms"] = algs
    used = {kid for r in roles.values() for kid in r["keyids"]}
    keys = {kid: v for kid, v in keys.items() if kid in used}
    out = {
        "_type": "root",
        "spec_version": SPEC_VERSION,
        "version": old["version"] + 1,
        "expires": iso(expires),
        "keys": keys,
        "roles": roles,
    }
    openpgp = {use: set(f.upper() for f in fprs) for use, fprs in (old.get("openpgp") or {}).items()}
    for use, fprs in (add_openpgp or {}).items():
        openpgp.setdefault(use, set()).update(f.replace(" ", "").upper() for f in fprs)
    dropped = {f.replace(" ", "").upper() for f in drop_openpgp}
    openpgp = {use: sorted(f for f in fprs if f not in dropped) for use, fprs in openpgp.items()}
    openpgp = {use: fprs for use, fprs in openpgp.items() if fprs}
    if openpgp:
        out["openpgp"] = openpgp
    out["previous"] = root_link(prev_envelope)
    if revoked:
        out["revoked_keyids"] = sorted(revoked)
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
