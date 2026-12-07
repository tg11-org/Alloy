"""SLH-DSA checked against NIST ACVP vectors (SHA2-128s and SHA2-128f subset)."""

import json
from pathlib import Path

import pytest
import slhdsa

from alloy import crypto

V = json.loads((Path(__file__).parent / "vectors" / "slh_dsa_acvp.json").read_text())
PARAM = {"SLH-DSA-SHA2-128s": "sha2_128s", "SLH-DSA-SHA2-128f": "sha2_128f"}


@pytest.mark.parametrize("t", V["keyGen"], ids=lambda t: f"keygen-{t['tcId']}")
def test_keygen(t):
    priv, pub = crypto.slh_keygen_internal(
        PARAM[t["parameterSet"]], bytes.fromhex(t["skSeed"]), bytes.fromhex(t["skPrf"]), bytes.fromhex(t["pkSeed"])
    )
    assert priv.hex().upper() == t["sk"]
    assert pub.hex().upper() == t["pk"]


@pytest.mark.parametrize("t", V["sigGen"], ids=lambda t: f"siggen-{t['tcId']}")
def test_deterministic_sign(t):
    par = getattr(slhdsa, PARAM[t["parameterSet"]])
    sk = slhdsa.SecretKey.from_digest(bytes.fromhex(t["sk"]), par)
    sig = sk.sign_pure(bytes.fromhex(t["message"]), randomize=False, ctx=bytes.fromhex(t["context"]))
    assert sig.hex().upper() == t["signature"]


@pytest.mark.parametrize("t", V["sigVer"], ids=lambda t: f"sigver-{t['tcId']}")
def test_verify(t):
    par = getattr(slhdsa, PARAM[t["parameterSet"]])
    pk = slhdsa.PublicKey.from_digest(bytes.fromhex(t["pk"]), par)
    try:
        ok = pk.verify_pure(bytes.fromhex(t["message"]), bytes.fromhex(t["signature"]), bytes.fromhex(t["context"]))
    except Exception:
        ok = False
    assert bool(ok) == t["testPassed"], t.get("reason")

