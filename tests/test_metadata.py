import pytest

from alloy import crypto, metadata as md
from alloy.keys import HybridKey

FAST = ("ed25519", "slh-dsa-sha2-128f")


def _root(version, root_keys, release, ts, signers=None):
    signed = md.build_root(version, md.utcnow() + md.dt.timedelta(days=30),
                           {"root": [k.public_only() for k in root_keys], "release": [release.public_only()],
                            "timestamp": [ts.public_only()]})
    return md.sign("root", signed, signers or root_keys)


def test_hybrid_requires_every_algorithm():
    rk, rel, ts = (HybridKey.generate(r, FAST) for r in ("root", "release", "timestamp"))
    env = _root(1, [rk], rel, ts)
    md.verify_role(env, "root", env["signed"])
    # Drop the SLH-DSA signature: Ed25519 alone is not enough.
    only_ed = {"signed": env["signed"], "signatures": [s for s in env["signatures"] if s["alg"] == "ed25519"]}
    with pytest.raises(md.SignatureError):
        md.verify_role(only_ed, "root", env["signed"])
    only_slh = {"signed": env["signed"], "signatures": [s for s in env["signatures"] if s["alg"] != "ed25519"]}
    with pytest.raises(md.SignatureError):
        md.verify_role(only_slh, "root", env["signed"])


def test_tampering_breaks_signature():
    rk, rel, ts = (HybridKey.generate(r, FAST) for r in ("root", "release", "timestamp"))
    env = _root(1, [rk], rel, ts)
    env["signed"]["expires"] = "2099-01-01T00:00:00Z"
    with pytest.raises(md.SignatureError):
        md.verify_role(env, "root", env["signed"])


def test_role_signature_cannot_be_replayed_for_another_role():
    rk, rel, ts = (HybridKey.generate(r, FAST) for r in ("root", "release", "timestamp"))
    root = _root(1, [rk], rel, ts)["signed"]
    # Make release and timestamp share keys, then sign as timestamp and present as release.
    root["roles"]["release"] = root["roles"]["timestamp"]
    env = md.sign("timestamp", {"_type": "package", "version": 1, "expires": "2099-01-01T00:00:00Z"}, [ts])
    with pytest.raises(md.SignatureError):
        md.verify_role(env, "release", root)


def test_client_minimum_families_enforced():
    rk = HybridKey.generate("root", ("ed25519",))
    rel, ts = HybridKey.generate("release", ("ed25519",)), HybridKey.generate("timestamp", ("ed25519",))
    env = _root(1, [rk], rel, ts)
    with pytest.raises(md.SignatureError, match="hash-based"):
        md.verify_role(env, "root", env["signed"])
    md.verify_role(env, "root", env["signed"], required_families=[crypto.CLASSICAL])


def test_algorithm_agility_ml_dsa_added():
    algs = ("ed25519", "slh-dsa-sha2-128f", "ml-dsa-65")
    if "ml-dsa-65" not in crypto.ALGORITHMS:
        pytest.skip("cryptography without ML-DSA")
    rk, rel, ts = (HybridKey.generate(r, algs) for r in ("root", "release", "timestamp"))
    env = _root(1, [rk], rel, ts)
    md.verify_role(env, "root", env["signed"])


def test_root_rotation_needs_old_and_new():
    old, new = HybridKey.generate("root", FAST), HybridKey.generate("root", FAST)
    rel, ts = HybridKey.generate("release", FAST), HybridKey.generate("timestamp", FAST)
    v1 = _root(1, [old], rel, ts)
    v2_new_only = _root(2, [new], rel, ts)
    with pytest.raises(md.SignatureError):
        md.verify_root_update(v1["signed"], v2_new_only)
    v2 = _root(2, [new], rel, ts, signers=[old, new])
    assert md.verify_root_update(v1["signed"], v2)["version"] == 2
    with pytest.raises(md.RollbackError):
        md.verify_root_update(v2["signed"], v1)


def test_canonical_rejects_floats():
    from alloy import canonical

    with pytest.raises(TypeError):
        canonical.encode({"a": 1.5})
    assert canonical.encode({"b": 1, "a": "é"}) == '{"a":"é","b":1}'.encode()


def test_extra_entropy_is_mixed_not_used_alone():
    a = crypto.random_bytes(32, b"\x00" * 64)
    b = crypto.random_bytes(32, b"\x00" * 64)
    assert a != b
