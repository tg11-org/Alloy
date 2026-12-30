"""Table cells whose text can be any length must be allowed to wrap, or the columns after them leave the screen."""

import re
from pathlib import Path

import pytest

import alloy.server

TEMPLATES = Path(alloy.server.__file__).parent / "templates"
# Text of any length: descriptions, upstream addresses and joined lists.
LONG = re.compile(r"\{\{[^}]*(\.description|\.summary|\.upstream|\bjoin\()")
SHORT = ("s.arches",)  # a fixed list of a few processor names
WRAPS = {"list", "name", "hash", "scopes"}


@pytest.mark.parametrize("path", sorted(TEMPLATES.rglob("*.html")), ids=lambda p: str(p.relative_to(TEMPLATES)))
def test_long_cells_wrap(path):
    for attrs, cell in re.findall(r"<td\b([^>]*)>(.*?)</td>", path.read_text(encoding="utf-8"), re.S):
        if LONG.search(cell) and not any(s in cell for s in SHORT):
            classes = set((re.search(r'class="([^"]*)"', attrs) or [None, ""])[1].split())
            assert classes & WRAPS or "white-space:normal" in attrs, f"this cell can't wrap: {' '.join(cell.split())[:120]}"
