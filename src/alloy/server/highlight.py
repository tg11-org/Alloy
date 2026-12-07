"""Code-block colouring, ported from ai.tg11.org's highlighter (/opt/remote-ai-access/public/app.js).

Same token classes (tok-key, tok-keyword, tok-string, tok-number, tok-comment, tok-fn, tok-type) and the
same regex rules, run on the server so pages need no JavaScript. Matches are swapped for placeholders as
they are found so later rules never match inside an earlier span. One addition: a "config" mode for
key: value / key = value files (deb822 .sources, TOML, INI, YAML).
"""

from __future__ import annotations

import html
import re

KEYWORDS = (
    "if else for while do switch case default break continue return try catch finally throw throws new class "
    "interface extends implements public private protected static const let var function async await import "
    "export from as type enum struct trait fn def lambda true false null none undefined this super yield"
).split()

_KEYWORD_RE = re.compile(r"\b(?:" + "|".join(KEYWORDS) + r")\b")
_NUMBER_RE = re.compile(r"\b-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?\b")
_STRING_RE = re.compile(r"(\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`(?:\\.|[^`\\])*`)")
_LANG_RE = re.compile(r"^[a-z0-9_+-]{1,24}$")

# Extras beyond the original: `--` comments and a few keywords for languages the MISERY mods use.
DASH_COMMENT_LANGS = {"lua", "sql", "haskell", "hs"}
EXTRA_KEYWORDS = {
    "lua": "local then end elseif nil and or not in repeat until goto",
    "powershell": "param process begin foreach",
    "ps1": "param process begin foreach",
}

JSON_LANGS = {"json", "jsonc"}
CONFIG_LANGS = {"toml", "ini", "cfg", "conf", "yaml", "yml", "sources", "deb822", "properties", "env"}


def _escape(text: str) -> str:
    return html.escape(text, quote=False)


class _Tokens:
    """Placeholders like \\x00tka\\x00: lowercase letters only, so no later rule can match inside them."""

    def __init__(self):
        self.spans: list[str] = []

    def _key(self, i: int) -> str:
        v, s = i + 1, ""
        while v > 0:
            v -= 1
            s = chr(97 + v % 26) + s
            v //= 26
        return f"\x00tk{s}\x00"

    def add(self, cls: str, text: str) -> str:
        self.spans.append(f'<span class="tok-{cls}">{text}</span>')
        return self._key(len(self.spans) - 1)

    def sub(self, regex: re.Pattern, cls: str, text: str) -> str:
        return regex.sub(lambda m: self.add(cls, m.group(0)), text)

    def restore(self, text: str) -> str:
        for i in range(len(self.spans) - 1, -1, -1):
            text = text.replace(self._key(i), self.spans[i])
        return text


def _json(raw: str) -> str:
    t, tok = _escape(raw), _Tokens()
    t = tok.sub(re.compile(r'"(?:\\.|[^"\\])*"(?=\s*:)'), "key", t)
    t = tok.sub(re.compile(r'"(?:\\.|[^"\\])*"'), "string", t)
    t = tok.sub(_NUMBER_RE, "number", t)
    t = tok.sub(re.compile(r"\b(?:true|false|null)\b"), "keyword", t)
    return tok.restore(t)


def _comments(t: str, tok: _Tokens) -> str:
    # Unlike the original, `//` only starts a comment at a line start or after whitespace, so
    # URLs in shell commands (https://...) stay uncoloured.
    t = re.sub(r"(^|\s)(//[^\n]*)", lambda m: m.group(1) + tok.add("comment", m.group(2)), t, flags=re.M)
    return re.sub(r"(^|\s)(#[^\n]*)", lambda m: m.group(1) + tok.add("comment", m.group(2)), t, flags=re.M)


def _generic(raw: str, lang: str = "") -> str:
    t, tok = _escape(raw), _Tokens()
    if lang in DASH_COMMENT_LANGS:
        # before strings, so quotes inside a comment don't start a string
        t = re.sub(r"(^|\s)(--[^\n]*)", lambda m: m.group(1) + tok.add("comment", m.group(2)), t, flags=re.M)
    t = tok.sub(_STRING_RE, "string", t)
    t = _comments(t, tok)
    t = tok.sub(_KEYWORD_RE, "keyword", t)
    if lang in EXTRA_KEYWORDS:
        t = tok.sub(re.compile(r"\b(?:" + "|".join(EXTRA_KEYWORDS[lang].split()) + r")\b"), "keyword", t)
    t = tok.sub(_NUMBER_RE, "number", t)
    t = tok.sub(re.compile(r"\b[A-Z][A-Za-z0-9_]*\b"), "type", t)
    t = tok.sub(re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*(?=\s*\()"), "fn", t)
    return tok.restore(t)


def _config(raw: str) -> str:
    t, tok = _escape(raw), _Tokens()
    t = re.sub(r"^(\s*)([#;][^\n]*)", lambda m: m.group(1) + tok.add("comment", m.group(2)), t, flags=re.M)
    t = tok.sub(re.compile(r"^\s*\[[^\]\n]+\]", re.M), "type", t)
    t = re.sub(r"^(\s*-?\s*)([A-Za-z0-9_.-]+)(?=\s*[:=])",
               lambda m: m.group(1) + tok.add("key", m.group(2)), t, flags=re.M)
    t = tok.sub(_STRING_RE, "string", t)
    t = tok.sub(re.compile(r"\b(?:true|false|null|yes|no|on|off)\b"), "keyword", t)
    t = tok.sub(_NUMBER_RE, "number", t)
    return tok.restore(t)


def highlight(raw: str, lang: str = "") -> str:
    """Highlighted HTML for the inside of a <code> element (input is plain text)."""
    lang = (lang or "").strip().lower()
    if lang in JSON_LANGS:
        return _json(raw)
    if lang in CONFIG_LANGS:
        return _config(raw)
    return _generic(raw, lang)


def code_block(raw: str, lang: str = "") -> str:
    lang = (lang or "").strip().lower().split()[0] if (lang or "").strip() else ""
    safe = lang if _LANG_RE.match(lang) else ""
    code = raw.replace("\r", "")
    if code.endswith("\n"):
        code = code[:-1]
    badge = f'<span class="code-lang">{safe}</span>' if safe else ""
    cls = f"code language-{safe}" if safe else "code"
    return f'<pre class="code-block">{badge}<code class="{cls}">{highlight(code, safe)}</code></pre>'


def markdown_fence(content: str, lang: str, attrs: str) -> str:
    """markdown-it `highlight` hook: returning a <pre> makes markdown-it use it as-is."""
    return code_block(content, lang)
