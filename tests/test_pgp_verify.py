"""alloy.server.pgp_verify against what the distributions really published (tests/vectors/iso, fetched 2026-12-30)."""

import shutil
import subprocess
from pathlib import Path

import pytest

from alloy.openpgp import SigningKey, clearsign, detached
from alloy.server.iso_sources import KEYS, SOURCES, sums
from alloy.server.pgp_verify import (BadSignature, OpenPGPError, UnknownKey, load_keys, read_signature, verify_clearsigned,
                                     verify_detached)

V = Path(__file__).with_name("vectors") / "iso"
LISTS = [("ubuntu", "ubuntu-SHA256SUMS", ".gpg"), ("debian", "debian-SHA256SUMS", ".sign"), ("mint", "mint-sha256sum.txt", ".gpg")]
A, B = SigningKey.generate("a"), SigningKey.generate("b")
KEYS_A = load_keys(A.armored_certificate(), [A.fingerprint])


@pytest.mark.parametrize("distro, file, ext", LISTS)
def test_real_lists(distro, file, ext):
    src, data, sig = SOURCES[distro], (V / file).read_bytes(), (V / (file + ext)).read_bytes()
    assert verify_detached(data, sig, src.keys) in src.signers
    assert any(src.parse(f) for f in sums(data.decode()))
    with pytest.raises(BadSignature):
        verify_detached(data.replace(b"a", b"b", 1), sig, src.keys)
    with pytest.raises(UnknownKey):
        verify_detached(data, sig, SOURCES["fedora"].keys)


def test_real_fedora_list():
    src, doc = SOURCES["fedora"], (V / "Fedora-Server-45-1.4-x86_64-CHECKSUM").read_text()
    text, signer = verify_clearsigned(doc, src.keys)
    assert src.signers[signer] == "Fedora (45)"
    assert "Fedora-Server-dvd-x86_64-45-1.4.iso" in sums(text) and "PGP" not in text
    with pytest.raises(BadSignature):
        verify_clearsigned(doc.replace("= f", "= e", 1), src.keys)


@pytest.mark.parametrize("distro, file", [("arch", "arch.iso.sig"), ("alpine", "alpine.iso.asc")])
def test_real_image_signatures_are_by_the_known_key(distro, file):
    src = SOURCES[distro]
    sig = read_signature((V / file).read_bytes(), src.keys)
    assert sig.fingerprint in src.signers and sig.hash_name == "sha512"
    with pytest.raises(BadSignature):
        sig.check(sig.hasher())


@pytest.mark.parametrize("distro", SOURCES)
def test_every_distribution_has_its_keys(distro):
    assert set(SOURCES[distro].keys) == set(SOURCES[distro].signers) != set()
    if shutil.which("gpg"):  # the fingerprints as gpg computes them
        out = subprocess.run(["gpg", "--show-keys", "--with-colons", KEYS / f"{distro}.asc"], capture_output=True, text=True).stdout
        assert set(SOURCES[distro].signers) <= {x.split(":")[9] for x in out.splitlines() if x.startswith("fpr:")}


def test_only_named_keys_count():
    both = A.armored_certificate()
    with pytest.raises(OpenPGPError):
        load_keys(both, [A.fingerprint, B.fingerprint])
    with pytest.raises(UnknownKey):
        verify_detached(b"x", B.detached(b"x").encode(), KEYS_A)
    assert verify_detached(b"x", detached(b"x", [B, A]).encode(), KEYS_A) == A.fingerprint  # one of several is enough


def test_clearsigned_text_is_only_what_was_signed():
    doc = clearsign("one\n- two\n\n-three\n", [A])
    assert verify_clearsigned(doc, KEYS_A) == ("one\n- two\n\n-three\n", A.fingerprint)
    assert verify_clearsigned(doc.replace("\n", "\r\n"), KEYS_A)[0] == "one\n- two\n\n-three\n"
    assert "evil" not in verify_clearsigned(doc + "evil\n", KEYS_A)[0]
    for bad in ("evil\n" + doc, doc.replace("Hash: SHA256\n", "Hash: SHA256\nevil: 1\n"), doc.replace("one", "evil"),
                doc.replace("\n\none", "\nevil\n\none"), "", "one\n", doc.partition("-----BEGIN PGP SIGNATURE")[0]):
        with pytest.raises(BadSignature):
            verify_clearsigned(bad, KEYS_A)


def test_junk_is_a_bad_signature():
    good = (V / "arch.iso.sig").read_bytes()
    keys = SOURCES["arch"].keys
    for junk in (b"", b"\x00", b"<html>", b"-----BEGIN PGP SIGNATURE-----\n\n!!!\n", b"\xff" * 50, "\u00e9".encode() * 9):
        with pytest.raises(BadSignature):
            verify_detached(b"x", junk, keys)
    for n in range(len(good)):  # cut anywhere, or with one byte changed: an OpenPGPError, never another exception
        for data in (good[:n], good[:n] + bytes([good[n] ^ 0x41]) + good[n + 1:]):
            with pytest.raises(OpenPGPError):
                verify_detached(b"x", data, keys)
