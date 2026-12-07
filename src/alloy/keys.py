"""Key files.

A *hybrid key* is one key per algorithm (by default Ed25519 + SLH-DSA). Private key files are
JSON, written 0600. Public files hold only the public halves and are safe to share.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

from . import crypto, formats


@dataclass
class Key:
    alg: str
    public: bytes
    private: bytes | None = None

    @property
    def keyid(self) -> str:
        return crypto.keyid(self.alg, self.public)

    def public_dict(self) -> dict:
        return {"alg": self.alg, "public": crypto.b64e(self.public)}


@dataclass
class HybridKey:
    role: str
    keys: list[Key] = field(default_factory=list)

    @classmethod
    def generate(cls, role: str, algorithms=crypto.DEFAULT_ALGORITHMS, extra_entropy: bytes | None = None) -> "HybridKey":
        keys = []
        for name in algorithms:
            priv, pub = crypto.get(name).generate(extra_entropy)
            keys.append(Key(name, pub, priv))
        return cls(role, keys)

    def public_only(self) -> "HybridKey":
        return HybridKey(self.role, [Key(k.alg, k.public) for k in self.keys])

    def to_json(self, include_private: bool) -> str:
        out = {"alloy_key": 1, "role": self.role, "keys": []}
        for k in self.keys:
            d = k.public_dict()
            d["keyid"] = k.keyid
            if include_private:
                if k.private is None:
                    raise ValueError("no private key to write")
                d["private"] = crypto.b64e(k.private)
            out["keys"].append(d)
        return json.dumps(out, indent=2) + "\n"

    @classmethod
    def from_json(cls, text: str) -> "HybridKey":
        d = json.loads(text)
        keys = []
        for k in d["keys"]:
            priv = crypto.b64d(k["private"]) if "private" in k else None
            pub = crypto.b64d(k["public"])
            if priv is not None and crypto.get(k["alg"]).public_from_private(priv) != pub:
                raise ValueError(f"private and public {k['alg']} keys do not match")
            keys.append(Key(k["alg"], pub, priv))
        return cls(d.get("role", ""), keys)

    def save(self, path: str | os.PathLike, include_private: bool) -> None:
        """Private keys get the .alkey magic header; public files stay plain JSON."""
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = self.to_json(include_private).encode()
        if include_private:
            data = formats.dump_key(data.decode())
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
        else:
            path.write_bytes(data)

    @classmethod
    def load(cls, path: str | os.PathLike) -> "HybridKey":
        return cls.from_json(formats.parse_key(Path(path).read_bytes()))
