"""Canonical JSON: the exact bytes that get signed.

Sorted keys, no insignificant whitespace, UTF-8, no floats. Floats are refused because
their text form is not stable across implementations.
"""

from __future__ import annotations

import json
from typing import Any


def _check(obj: Any) -> None:
    if isinstance(obj, float):
        raise TypeError("floats are not allowed in signed metadata")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise TypeError("object keys must be strings")
            _check(v)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _check(v)


def encode(obj: Any) -> bytes:
    _check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
