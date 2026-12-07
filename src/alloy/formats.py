"""Alloy's own file formats.

Every format starts with a fixed magic line so a file is recognised even when renamed:

  .alroot   root metadata              b"ALLOY-ROOT 1\\n"   + signed root JSON
  .alkey    private (hybrid) key        b"ALLOY-KEY 1\\n"    + key JSON (0600)
  .altoken  publisher token             "ALLOY-TOKEN 1"     + key: value lines (text)
  .alloy    signed offline bundle       b"ALLOY-BUNDLE 1\\n" + zip archive

Readers also accept the older plain forms (root.json, *.key JSON, a bare token), so
nothing made before these formats existed stops working.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path

ROOT_MAGIC = b"ALLOY-ROOT 1\n"
KEY_MAGIC = b"ALLOY-KEY 1\n"
TOKEN_MAGIC = "ALLOY-TOKEN 1"
BUNDLE_MAGIC = b"ALLOY-BUNDLE 1\n"

EXT_ROOT = ".alroot"
EXT_KEY = ".alkey"
EXT_TOKEN = ".altoken"
EXT_BUNDLE = ".alloy"

_MAGICS = {
    ROOT_MAGIC: "root",
    KEY_MAGIC: "key",
    TOKEN_MAGIC.encode(): "token",
    BUNDLE_MAGIC: "bundle",
}


class FormatError(ValueError):
    pass


def sniff(path: str | os.PathLike) -> str | None:
    """Return 'root', 'key', 'token' or 'bundle' from a file's magic line, else None."""
    with open(path, "rb") as f:
        head = f.read(32)
    for magic, kind in _MAGICS.items():
        if head.startswith(magic):
            return kind
    return None


def _strip(data: bytes, magic: bytes) -> bytes:
    return data[len(magic):] if data.startswith(magic) else data


def _write_private(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


# --- .alroot ---------------------------------------------------------------------------------

def dump_root(envelope_bytes: bytes) -> bytes:
    return ROOT_MAGIC + envelope_bytes


def load_root(path: str | os.PathLike) -> dict:
    """Read a .alroot or a legacy root.json."""
    data = Path(path).read_bytes()
    try:
        env = json.loads(_strip(data, ROOT_MAGIC))
    except ValueError:
        raise FormatError(f"{path} is not an Alloy root file") from None
    if not isinstance(env, dict) or env.get("signed", {}).get("_type") != "root":
        raise FormatError(f"{path} is not an Alloy root file")
    return env


# --- .alkey ----------------------------------------------------------------------------------

def dump_key(key_json: str) -> bytes:
    return KEY_MAGIC + key_json.encode()


def parse_key(data: bytes) -> str:
    """Key JSON text from a .alkey or a legacy .key/.pub file."""
    return _strip(data, KEY_MAGIC).decode()


# --- .altoken --------------------------------------------------------------------------------

@dataclass
class TokenFile:
    token: str
    server: str | None = None
    name: str | None = None
    scopes: list[str] = field(default_factory=list)

    def dumps(self) -> str:
        lines = [TOKEN_MAGIC, "# Alloy publisher token. Secret: keep it out of git and chat."]
        if self.server:
            lines.append(f"server: {self.server}")
        if self.name:
            lines.append(f"name: {self.name}")
        if self.scopes:
            lines.append(f"scopes: {' '.join(self.scopes)}")
        lines.append(f"token: {self.token}")
        return "\n".join(lines) + "\n"

    def save(self, path: str | os.PathLike) -> None:
        _write_private(Path(path), self.dumps().encode())

    @classmethod
    def loads(cls, text: str) -> "TokenFile":
        text = text.lstrip("﻿")  # PowerShell Out-File may add a BOM
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if not lines:
            raise FormatError("empty token file")
        if lines[0] != TOKEN_MAGIC:
            # Legacy: the file is just the token.
            if len(lines) == 1 and lines[0].startswith("alloy_"):
                return cls(lines[0])
            raise FormatError("not an Alloy token file")
        fields: dict[str, str] = {}
        for ln in lines[1:]:
            if ln.startswith("#") or ":" not in ln:
                continue
            k, _, v = ln.partition(":")
            fields[k.strip().lower()] = v.strip()
        if not fields.get("token", "").startswith("alloy_"):
            raise FormatError("token file has no token")
        return cls(fields["token"], fields.get("server"), fields.get("name"), fields.get("scopes", "").split())

    @classmethod
    def load(cls, path: str | os.PathLike) -> "TokenFile":
        return cls.loads(Path(path).read_text(encoding="utf-8-sig"))
