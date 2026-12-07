"""Minimal OpenPGP (RFC 4880 / RFC 9580 v4) for signing apt repositories.

apt only trusts OpenPGP signatures (gpgv, or sqv on newer releases), so the hosted apt repository
needs an OpenPGP key. This module does exactly what that needs and nothing more:

  * a v4 Ed25519 signing key (EdDSA "legacy", algorithm 22): accepted by gpgv >= 2.1 and sqv;
  * the public key as a certificate (key + user id + self-signature), binary or ASCII-armored;
  * detached signatures (Release.gpg) and cleartext signatures (InRelease), SHA-256 only.

The cryptography is Ed25519 from `cryptography`; this file is only packet serialisation, and the tests
check every output with real gpgv. No RSA, no SHA-1 except where the v4 fingerprint is defined by it.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import struct
import time
from dataclasses import dataclass
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ALG_EDDSA_LEGACY = 22
HASH_SHA256 = 8
ED25519_OID = bytes.fromhex("2b06010401da470f01")  # 1.3.6.1.4.1.11591.15.1

SIG_BINARY = 0x00
SIG_TEXT = 0x01
SIG_POSITIVE_CERT = 0x13

TAG_SIGNATURE = 2
TAG_PUBLIC_KEY = 6
TAG_USER_ID = 13


class OpenPGPError(Exception):
    pass


# --- packet encoding -------------------------------------------------------------------------

def _packet(tag: int, body: bytes) -> bytes:
    """New-format packet header (RFC 9580 4.2.1)."""
    n = len(body)
    if n < 192:
        length = bytes([n])
    elif n < 8384:
        n2 = n - 192
        length = bytes([(n2 >> 8) + 192, n2 & 0xFF])
    else:
        length = b"\xff" + struct.pack(">I", n)
    return bytes([0xC0 | tag]) + length + body


def _mpi(data: bytes) -> bytes:
    data = data.lstrip(b"\x00")
    bits = len(data) * 8 - (8 - data[0].bit_length()) if data else 0
    return struct.pack(">H", bits) + data


def _subpacket(type_: int, data: bytes) -> bytes:
    n = len(data) + 1
    assert n < 192
    return bytes([n, type_]) + data


def parse_packets(data: bytes) -> list[tuple[int, bytes]]:
    out, i = [], 0
    while i < len(data):
        hdr = data[i]
        if not hdr & 0x80:
            raise OpenPGPError("not an OpenPGP packet")
        if hdr & 0x40:  # new format
            tag = hdr & 0x3F
            o = data[i + 1]
            if o < 192:
                n, i = o, i + 2
            elif o < 224:
                n, i = ((o - 192) << 8) + data[i + 2] + 192, i + 3
            elif o == 255:
                n, i = struct.unpack(">I", data[i + 2:i + 6])[0], i + 6
            else:
                raise OpenPGPError("partial body lengths are not supported")
        else:  # old format
            tag, lt = (hdr >> 2) & 0x0F, hdr & 0x03
            if lt == 3:
                raise OpenPGPError("indeterminate length")
            size = (1, 2, 4)[lt]
            n = int.from_bytes(data[i + 1:i + 1 + size], "big")
            i += 1 + size
        out.append((tag, data[i:i + n]))
        i += n
    return out


# --- ASCII armor -----------------------------------------------------------------------------

def crc24(data: bytes) -> int:
    crc = 0xB704CE
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc <<= 1
            if crc & 0x1000000:
                crc ^= 0x1864CFB
    return crc & 0xFFFFFF


def armor(kind: str, data: bytes) -> str:
    b64 = base64.b64encode(data).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    crc = base64.b64encode(crc24(data).to_bytes(3, "big")).decode()
    return f"-----BEGIN PGP {kind}-----\n\n" + "\n".join(lines) + f"\n={crc}\n-----END PGP {kind}-----\n"


def dearmor(text: str) -> bytes:
    lines = text.strip().splitlines()
    if not lines or not lines[0].startswith("-----BEGIN PGP "):
        raise OpenPGPError("not ASCII-armored")
    body, i = [], 1
    while i < len(lines) and lines[i].strip():  # armor headers
        i += 1
    for line in lines[i + 1:]:
        line = line.strip()
        if line.startswith("-----END"):
            break
        if line.startswith("="):
            continue
        body.append(line)
    return base64.b64decode("".join(body))


# --- keys ------------------------------------------------------------------------------------

def _public_key_body(public: bytes, created: int) -> bytes:
    return (bytes([4]) + struct.pack(">I", created) + bytes([ALG_EDDSA_LEGACY, len(ED25519_OID)]) + ED25519_OID
            + _mpi(b"\x40" + public))


def fingerprint_of_body(key_body: bytes) -> str:
    return hashlib.sha1(b"\x99" + struct.pack(">H", len(key_body)) + key_body).hexdigest().upper()


@dataclass
class SigningKey:
    """An Ed25519 OpenPGP signing key. `created` is part of the fingerprint, so it is stored."""

    private: bytes
    created: int
    uid: str

    @classmethod
    def generate(cls, uid: str, extra_entropy: bytes | None = None) -> "SigningKey":
        seed = os.urandom(32)
        if extra_entropy:
            seed = hashlib.sha256(seed + hashlib.sha512(extra_entropy).digest()).digest()
        return cls(seed, int(time.time()), uid)

    @property
    def _sk(self) -> Ed25519PrivateKey:
        return Ed25519PrivateKey.from_private_bytes(self.private)

    @property
    def public(self) -> bytes:
        return self._sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

    @property
    def key_body(self) -> bytes:
        return _public_key_body(self.public, self.created)

    @property
    def fingerprint(self) -> str:
        return fingerprint_of_body(self.key_body)

    @property
    def keyid(self) -> str:
        return self.fingerprint[-16:]

    # --- signatures --------------------------------------------------------------------------
    def _signature(self, sig_type: int, prefix: bytes, created: int | None = None,
                   extra_hashed: bytes = b"") -> bytes:
        fpr = bytes.fromhex(self.fingerprint)
        hashed = (_subpacket(2, struct.pack(">I", created if created is not None else int(time.time())))
                  + _subpacket(33, b"\x04" + fpr) + extra_hashed)
        head = bytes([4, sig_type, ALG_EDDSA_LEGACY, HASH_SHA256]) + struct.pack(">H", len(hashed)) + hashed
        trailer = b"\x04\xff" + struct.pack(">I", len(head))
        digest = hashlib.sha256(prefix + head + trailer).digest()
        sig = self._sk.sign(digest)
        unhashed = _subpacket(16, fpr[-8:])
        body = head + struct.pack(">H", len(unhashed)) + unhashed + digest[:2] + _mpi(sig[:32]) + _mpi(sig[32:])
        return _packet(TAG_SIGNATURE, body)

    def certificate(self) -> bytes:
        """Transferable public key: key packet, user id, positive self-certification."""
        kb = self.key_body
        uid = self.uid.encode()
        prefix = b"\x99" + struct.pack(">H", len(kb)) + kb + b"\xb4" + struct.pack(">I", len(uid)) + uid
        extra = (_subpacket(27, b"\x03")            # key flags: certify + sign
                 + _subpacket(21, bytes([HASH_SHA256, 10, 9])))  # preferred hashes: SHA256, SHA512, SHA384
        selfsig = self._signature(SIG_POSITIVE_CERT, prefix, created=self.created, extra_hashed=extra)
        return _packet(TAG_PUBLIC_KEY, kb) + _packet(TAG_USER_ID, uid) + selfsig

    def armored_certificate(self) -> str:
        return armor("PUBLIC KEY BLOCK", self.certificate())

    def detached(self, data: bytes) -> str:
        """Armored detached binary signature, as in Release.gpg."""
        return detached(data, [self])

    def clearsign(self, text: str) -> str:
        """Cleartext-signed document, as in InRelease."""
        return clearsign(text, [self])

    # --- storage -----------------------------------------------------------------------------
    def to_json(self) -> str:
        return json.dumps({"alloy_openpgp_key": 1, "alg": "ed25519", "uid": self.uid, "created": self.created,
                           "fingerprint": self.fingerprint, "private": base64.b64encode(self.private).decode()},
                          indent=2) + "\n"

    @classmethod
    def from_json(cls, text: str) -> "SigningKey":
        d = json.loads(text)
        k = cls(base64.b64decode(d["private"]), int(d["created"]), d["uid"])
        if d.get("fingerprint") and d["fingerprint"] != k.fingerprint:
            raise OpenPGPError("key file fingerprint does not match its key")
        return k

    def save(self, path: str | os.PathLike) -> None:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(self.to_json())

    @classmethod
    def load(cls, path: str | os.PathLike) -> "SigningKey":
        return cls.from_json(Path(path).read_text())


# --- signing with several keys at once (key rollover) ----------------------------------------
#
# During an apt key rollover the indexes carry one signature per active key. apt (gpgv and sqv) accepts
# a file when at least one signature comes from a key in the Signed-By keyring; signatures by keys it
# does not have are only reported. So a client holding just the old key, or just the new one, keeps
# working, and nobody is cut off on the day the keys change.

def detached(data: bytes, keys: list["SigningKey"]) -> str:
    """Armored detached signature with one signature packet per key (Release.gpg)."""
    if not keys:
        raise OpenPGPError("no signing key")
    return armor("SIGNATURE", b"".join(k._signature(SIG_BINARY, data) for k in keys))


def clearsign(text: str, keys: list["SigningKey"]) -> str:
    """Cleartext-signed document with one signature per key (InRelease)."""
    if not keys:
        raise OpenPGPError("no signing key")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    canonical = "\r\n".join(line.rstrip(" \t\r") for line in lines).encode()
    sigs = b"".join(k._signature(SIG_TEXT, canonical) for k in keys)
    escaped = "\n".join(("- " + l) if l.startswith("-") else l for l in lines)
    return ("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA256\n\n" + escaped + "\n"
            + armor("SIGNATURE", sigs))


def keyring(keys: list["SigningKey"]) -> bytes:
    """Binary keyring: the certificates of several keys back to back (what Signed-By files hold)."""
    return b"".join(k.certificate() for k in keys)


def armored_keyring(keys: list["SigningKey"]) -> str:
    return armor("PUBLIC KEY BLOCK", keyring(keys))


# --- reading certificates (client side) ------------------------------------------------------

def certificate_fingerprint(cert: bytes | str) -> str:
    """Fingerprint of the primary key in a (binary or armored) certificate."""
    if isinstance(cert, str) or cert[:5] == b"-----":
        cert = dearmor(cert if isinstance(cert, str) else cert.decode())
    for tag, body in parse_packets(cert):
        if tag == TAG_PUBLIC_KEY:
            if body[0] != 4:
                raise OpenPGPError("only v4 keys are supported")
            return fingerprint_of_body(body)
    raise OpenPGPError("no public key packet")



def split_certificates(data: bytes | str) -> list[tuple[str, bytes]]:
    """(fingerprint, binary certificate) for every key in a keyring, binary or armored."""
    if isinstance(data, str) or data[:5] == b"-----":
        data = dearmor(data if isinstance(data, str) else data.decode())
    out: list[tuple[str, bytes]] = []
    cur: list[bytes] = []
    fpr = None
    for tag, body in parse_packets(data):
        if tag == TAG_PUBLIC_KEY:
            if fpr is not None:
                out.append((fpr, b"".join(cur)))
            if body[0] != 4:
                raise OpenPGPError("only v4 keys are supported")
            fpr, cur = fingerprint_of_body(body), []
        elif fpr is None:
            raise OpenPGPError("keyring does not start with a public key packet")
        cur.append(_packet(tag, body))
    if fpr is not None:
        out.append((fpr, b"".join(cur)))
    if not out:
        raise OpenPGPError("no public key packet")
    return out
