"""Signature algorithms, behind one registry so they can change without breaking installs.

Each algorithm has a *family*. Clients require at least one signature from every family in
their minimum set (by default: classical + hash-based), whatever the concrete algorithms are.
No RSA anywhere.
"""

from __future__ import annotations

import base64
import hashlib
import os
from dataclasses import dataclass
from typing import Callable

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

# Families. A client's minimum accepted set is expressed in families.
CLASSICAL = "classical"
HASH_BASED = "hash-based"
LATTICE = "lattice"

DEFAULT_ALGORITHMS = ("ed25519", "slh-dsa-sha2-128s")
DEFAULT_REQUIRED_FAMILIES = (CLASSICAL, HASH_BASED)

# Domain separation: every signature covers this prefix + the role name + canonical bytes.
SIG_DOMAIN = b"ALLOY-METADATA-V1\n"


def b64e(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def b64d(s: str) -> bytes:
    return base64.b64decode(s.encode("ascii"), validate=True)


def random_bytes(n: int, extra_entropy: bytes | None = None) -> bytes:
    """Seed material from the OS CSPRNG (getrandom / BCryptGenRandom via os.urandom).

    Extra entropy (for example from a USB TRNG) is only ever mixed in, never used alone,
    so a weak or hostile extra source cannot make the result weaker than os.urandom.
    """
    base = os.urandom(64)
    if not extra_entropy:
        return base[:n] if n <= 64 else base + os.urandom(n - 64)
    out = b""
    counter = 0
    while len(out) < n:
        out += hashlib.sha512(b"alloy-keygen" + counter.to_bytes(4, "big") + base + extra_entropy).digest()
        counter += 1
    return out[:n]


@dataclass(frozen=True)
class Algorithm:
    name: str
    family: str
    generate: Callable[[bytes | None], tuple[bytes, bytes]]  # -> (private, public)
    public_from_private: Callable[[bytes], bytes]
    sign: Callable[[bytes, bytes], bytes]  # (private, msg) -> sig
    verify: Callable[[bytes, bytes, bytes], bool]  # (public, msg, sig) -> ok


# --- Ed25519 -----------------------------------------------------------------------------

def _ed_gen(extra: bytes | None) -> tuple[bytes, bytes]:
    seed = random_bytes(32, extra)
    return seed, _ed_pub(seed)


def _ed_pub(priv: bytes) -> bytes:
    from cryptography.hazmat.primitives import serialization as s

    return Ed25519PrivateKey.from_private_bytes(priv).public_key().public_bytes(
        s.Encoding.Raw, s.PublicFormat.Raw
    )


def _ed_sign(priv: bytes, msg: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(priv).sign(msg)


def _ed_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


# --- SLH-DSA (FIPS 205), pure interface, empty context --------------------------------------

def slh_keygen_internal(param_name: str, sk_seed: bytes, sk_prf: bytes, pk_seed: bytes) -> tuple[bytes, bytes]:
    """FIPS 205 Algorithm 18 (slh_keygen_internal). Returns (private, public) encodings."""
    import slhdsa
    from slhdsa.lowlevel.addresses import Address
    from slhdsa.lowlevel.xmss import XMSS

    par = getattr(slhdsa, param_name)
    if not (len(sk_seed) == len(sk_prf) == len(pk_seed) == par.n):
        raise ValueError("bad seed length")
    pk_root = XMSS(par).node(sk_seed, 0, par.h_m, pk_seed, Address(par.d - 1, 0))
    return sk_seed + sk_prf + pk_seed + pk_root, pk_seed + pk_root


def _slh(param_name: str) -> Algorithm:
    import slhdsa

    par = getattr(slhdsa, param_name)
    n = par.n

    def gen(extra: bytes | None) -> tuple[bytes, bytes]:
        # Seeds come from our own CSPRNG mix rather than the library's.
        seeds = random_bytes(3 * n, extra)
        return slh_keygen_internal(param_name, seeds[:n], seeds[n : 2 * n], seeds[2 * n :])

    def pub_from_priv(priv: bytes) -> bytes:
        if len(priv) != 4 * n:
            raise ValueError("bad SLH-DSA private key length")
        return priv[2 * n :]

    def sign(priv: bytes, msg: bytes) -> bytes:
        sk = slhdsa.SecretKey.from_digest(priv, par)
        # Hedged signing (fresh randomness), as FIPS 205 recommends.
        return sk.sign_pure(msg, randomize=True)

    def verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
        try:
            pk = slhdsa.PublicKey.from_digest(pub, par)
            return bool(pk.verify_pure(msg, sig))
        except Exception:
            return False

    return Algorithm("slh-dsa-" + param_name.replace("_", "-"), HASH_BASED, gen, pub_from_priv, sign, verify)


# --- ML-DSA (FIPS 204), available for agility, not used by default ------------------------

def _mldsa65() -> Algorithm | None:
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:  # pragma: no cover
        return None
    priv_cls = getattr(mldsa, "MLDSA65PrivateKey", None)
    pub_cls = getattr(mldsa, "MLDSA65PublicKey", None)
    if priv_cls is None or pub_cls is None:  # pragma: no cover
        return None
    from cryptography.hazmat.primitives import serialization as s

    def gen(extra: bytes | None) -> tuple[bytes, bytes]:
        seed = random_bytes(32, extra)
        return seed, pub(seed)

    def pub(priv: bytes) -> bytes:
        return priv_cls.from_seed_bytes(priv).public_key().public_bytes(s.Encoding.Raw, s.PublicFormat.Raw)

    def sign(priv: bytes, msg: bytes) -> bytes:
        return priv_cls.from_seed_bytes(priv).sign(msg)

    def verify(p: bytes, msg: bytes, sig: bytes) -> bool:
        try:
            pub_cls.from_public_bytes(p).verify(sig, msg)
            return True
        except Exception:
            return False

    return Algorithm("ml-dsa-65", LATTICE, gen, pub, sign, verify)


ALGORITHMS: dict[str, Algorithm] = {
    "ed25519": Algorithm("ed25519", CLASSICAL, _ed_gen, _ed_pub, _ed_sign, _ed_verify),
}
for _p in ("sha2_128s", "sha2_128f", "shake_128s", "sha2_192s", "sha2_256s"):
    _a = _slh(_p)
    ALGORITHMS[_a.name] = _a
_m = _mldsa65()
if _m:
    ALGORITHMS[_m.name] = _m


def get(name: str) -> Algorithm:
    try:
        return ALGORITHMS[name]
    except KeyError:
        raise UnknownAlgorithm(name) from None


class UnknownAlgorithm(Exception):
    pass


def keyid(alg: str, public: bytes) -> str:
    from . import canonical

    return hashlib.sha256(canonical.encode({"alg": alg, "public": b64e(public)})).hexdigest()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
