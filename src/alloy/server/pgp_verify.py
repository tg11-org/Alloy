"""Checks OpenPGP signatures made by others, against keys that come with Alloy (used by alloy.server.iso).

Only what Linux distributions sign with: v4 signatures by RSA or Ed25519 keys over SHA-256, SHA-384 or SHA-512, detached
or around a cleartext document. There is no web of trust and no key lookup: a signature counts if it was made by one of
the keys the caller passes in, and those are picked by their full fingerprint. Expiry and revocation of keys aren't looked
at, so a key that must no longer be trusted has to be taken off the caller's list.
"""

from __future__ import annotations

import hashlib
import struct
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives.hashes import SHA256, SHA384, SHA512

from ..openpgp import (ALG_EDDSA_LEGACY, ED25519_OID, SIG_BINARY, SIG_TEXT, TAG_PUBLIC_KEY, TAG_SIGNATURE, OpenPGPError,
                       dearmor, fingerprint_of_body, parse_packets)

HASHES = {8: ("sha256", SHA256), 9: ("sha384", SHA384), 10: ("sha512", SHA512)}
ALG_RSA = (1, 3)
TAG_PUBLIC_SUBKEY = 14
# Subpackets that are understood or may be skipped: creation and expiry time, issuer, notation, issuer fingerprint, ...
SUB_CREATED, SUB_EXPIRES, SUB_ISSUER, SUB_ISSUER_FPR = 2, 3, 16, 33
KNOWN_SUBPACKETS = {SUB_CREATED, SUB_EXPIRES, SUB_ISSUER, SUB_ISSUER_FPR}
CLEAR_BEGIN, SIG_BEGIN = "-----BEGIN PGP SIGNED MESSAGE-----", "-----BEGIN PGP SIGNATURE-----"


class UnknownKey(OpenPGPError):
    """None of the signatures was made by a key the caller trusts."""


class BadSignature(OpenPGPError):
    """A trusted key's signature doesn't fit the data (or can't be read)."""


def _mpis(data: bytes) -> list[int]:
    out, i = [], 0
    while i < len(data):
        n = (struct.unpack(">H", data[i:i + 2])[0] + 7) // 8
        if i + 2 + n > len(data):
            raise OpenPGPError("truncated number")
        out.append(int.from_bytes(data[i + 2:i + 2 + n], "big"))
        i += 2 + n
    return out


def _public_key(body: bytes):
    """The key in a v4 public key packet, None if it is of a kind that isn't used here."""
    if body[5] in ALG_RSA:
        n, e = _mpis(body[6:])
        return rsa.RSAPublicNumbers(e, n).public_key()
    if body[5] == ALG_EDDSA_LEGACY and body[6:7 + body[6]] == bytes([len(ED25519_OID)]) + ED25519_OID:
        point, = _mpis(body[7 + body[6]:])
        raw = point.to_bytes(33, "big")
        return ed25519.Ed25519PublicKey.from_public_bytes(raw[1:]) if raw[0] == 0x40 else None
    return None


def load_keys(certificates: str, fingerprints) -> dict[str, object]:
    """fingerprint -> public key, for exactly these fingerprints, out of armored certificates. The fingerprint is computed
    from the key itself, so what else the file holds doesn't matter. OpenPGPError if one is missing."""
    want, out = set(fingerprints), {}
    for tag, body in parse_packets(dearmor(certificates)):
        if tag in (TAG_PUBLIC_KEY, TAG_PUBLIC_SUBKEY) and body[0] == 4 and fingerprint_of_body(body) in want:
            key = _public_key(body)
            if key is not None:
                out[fingerprint_of_body(body)] = key
    if want - set(out):
        raise OpenPGPError(f"no usable key {', '.join(sorted(want - set(out)))}")
    return out


def _subpackets(data: bytes) -> dict[int, bytes]:
    out, i = {}, 0
    while i < len(data):
        n, i = data[i], i + 1
        if n >= 255:
            n, i = struct.unpack(">I", data[i:i + 4])[0], i + 4
        elif n >= 192:
            n, i = ((n - 192) << 8) + data[i] + 192, i + 1
        if n < 1 or i + n > len(data):
            raise OpenPGPError("truncated subpacket")
        kind = data[i] & 0x7F
        if data[i] & 0x80 and kind not in KNOWN_SUBPACKETS:
            raise OpenPGPError(f"critical subpacket {kind} is not understood")
        out[kind] = data[i + 1:i + n]
        i += n
    return out


class Signature:
    """One signature by a trusted key, still to be compared with the data: feed `hasher()` the data, then `check` it."""

    def __init__(self, body: bytes, keys: dict[str, object]):
        if body[0] != 4:
            raise UnknownKey(f"version {body[0]} signature")
        self.type, self.alg, hash_alg = body[1], body[2], body[3]
        n = struct.unpack(">H", body[4:6])[0]
        hashed, rest = body[6:6 + n], body[6 + n:]
        m = struct.unpack(">H", rest[:2])[0]
        subs, loose = _subpackets(hashed), _subpackets(rest[2:2 + m])
        issuer = (subs.get(SUB_ISSUER_FPR) or loose.get(SUB_ISSUER_FPR) or b"")[1:].hex().upper()
        issuer = issuer or (subs.get(SUB_ISSUER) or loose.get(SUB_ISSUER) or b"").hex().upper()
        self.fingerprint = next((f for f in keys if issuer and f.endswith(issuer)), None)
        if self.fingerprint is None:
            raise UnknownKey(f"signed by the key {issuer or '(not named)'}, which Alloy doesn't know")
        self.key = keys[self.fingerprint]
        if hash_alg not in HASHES:
            raise BadSignature(f"hash algorithm {hash_alg} is not accepted")
        if len(subs.get(SUB_CREATED, b"")) != 4:
            raise BadSignature("no creation time")
        created, expires = (int.from_bytes(subs.get(k, b""), "big") for k in (SUB_CREATED, SUB_EXPIRES))
        if expires and created + expires < time.time():
            raise BadSignature("the signature has expired")
        self.hash_name, self._hash = HASHES[hash_alg]
        self._left16 = rest[2 + m:4 + m]
        self._numbers = _mpis(rest[4 + m:])
        self._trailer = body[:6 + n] + b"\x04\xff" + struct.pack(">I", 6 + n)

    def hasher(self):
        return hashlib.new(self.hash_name)

    def check(self, hasher) -> str:
        """The signing key's fingerprint, if `hasher` has seen exactly the signed data. BadSignature otherwise."""
        h = hasher.copy()
        h.update(self._trailer)
        digest = h.digest()
        try:
            if isinstance(self.key, rsa.RSAPublicKey) and self.alg in ALG_RSA:
                s, = self._numbers
                self.key.verify(s.to_bytes((self.key.key_size + 7) // 8, "big"), digest, padding.PKCS1v15(),
                                Prehashed(self._hash()))
            elif isinstance(self.key, ed25519.Ed25519PublicKey) and self.alg == ALG_EDDSA_LEGACY:
                r, s = self._numbers
                self.key.verify(r.to_bytes(32, "big") + s.to_bytes(32, "big"), digest)
            else:
                raise BadSignature("the signature is of another kind than its key")
        except (InvalidSignature, ValueError, OverflowError):
            raise BadSignature("the signature does not match") from None
        return self.fingerprint


def read_signature(data: bytes, keys: dict[str, object], type_: int = SIG_BINARY) -> Signature:
    """The first signature by one of `keys` in a detached signature, armored or not. A file may hold several."""
    problem: OpenPGPError = BadSignature("there is no signature in it")
    try:
        if data.lstrip().startswith(b"-----BEGIN"):
            data = dearmor(data.decode("ascii"))
        packets = parse_packets(data)
    except (OpenPGPError, ValueError, IndexError, struct.error) as e:
        raise BadSignature(f"it can't be read ({e})") from None
    for tag, body in packets:
        if tag != TAG_SIGNATURE:
            continue
        try:
            sig = Signature(body, keys)
            if sig.type != type_:
                raise BadSignature(f"signature type {sig.type} is not accepted")
            return sig
        except UnknownKey as e:
            if not isinstance(problem, UnknownKey):
                problem = e
        except BadSignature:
            raise
        except (OpenPGPError, ValueError, IndexError, struct.error) as e:
            raise BadSignature(f"it can't be read ({e})") from None
    raise problem


def verify_detached(data: bytes, signature: bytes, keys: dict[str, object]) -> str:
    """The fingerprint of the key that signed `data`. UnknownKey or BadSignature if none did."""
    sig = read_signature(signature, keys)
    h = sig.hasher()
    h.update(data)
    return sig.check(h)


def verify_clearsigned(document: str, keys: dict[str, object]) -> tuple[str, str]:
    """(the signed text, the signing key's fingerprint). Nothing outside the signature gets into the text."""
    lines = [line.rstrip(" \t\r") for line in document.split("\n")]
    try:
        end = lines.index(SIG_BEGIN)
        start = lines.index("") + 1
    except ValueError:
        end = start = 0
    if lines[0] != CLEAR_BEGIN or not 0 < start <= end or not all(x.startswith("Hash: ") for x in lines[1:start - 1]):
        raise BadSignature("it is not a signed document")
    text = [line.removeprefix("- ") for line in lines[start:end]]
    sig = read_signature("\n".join(lines[end:]).encode("utf-8", "replace"), keys, SIG_TEXT)
    h = sig.hasher()
    h.update("\r\n".join(text).encode())
    return "\n".join(text) + "\n", sig.check(h)
