"""Sphinx configuration for the Alloy documentation (built on Read the Docs from .readthedocs.yaml)."""

import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))
# Help strings mention the token folder; show the generic path, not the build machine's home.
os.environ.setdefault("ALLOY_TOKEN_DIR", "~/.alloy")

from alloy import __version__  # noqa: E402

project = "Alloy"
author = "TG11"
copyright = "2026, TG11 LLC"
release = __version__
version = ".".join(__version__.split(".")[:2])

extensions = [
    "myst_parser",
    "sphinx.ext.autodoc",
    "sphinx.ext.napoleon",
    "sphinx.ext.viewcode",
    "sphinxarg.ext",
    "sphinx_copybutton",
]
source_suffix = {".rst": "restructuredtext", ".md": "markdown"}
exclude_patterns = ["_build", "requirements.txt"]
myst_enable_extensions = ["colon_fence", "deflist"]
myst_heading_anchors = 3

autodoc_member_order = "bysource"
autodoc_typehints = "description"
autodoc_default_options = {"members": True, "undoc-members": False}

copybutton_prompt_text = r"\$ |PS> "
copybutton_prompt_is_regexp = True

html_theme = "furo"
html_title = f"Alloy {release}"
html_logo = "../src/alloy/server/static/logo.svg"
html_favicon = "../src/alloy/server/static/logo.svg"
html_static_path = ["_static"]
html_css_files = ["alloy.css"]
html_theme_options = {
    "source_repository": "https://github.com/tg11-org/alloy/",
    "source_branch": "main",
    "source_directory": "docs/",
    "light_css_variables": {
        "color-brand-primary": "#007F82",
        "color-brand-content": "#007F82",
    },
    "dark_css_variables": {
        "color-brand-primary": "#00ABAD",
        "color-brand-content": "#00ABAD",
        "color-background-primary": "#111418",
        "color-background-secondary": "#171b20",
    },
}
