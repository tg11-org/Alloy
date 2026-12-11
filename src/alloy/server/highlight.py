"""Code-block colouring, ported from ai.tg11.org's highlighter (/opt/remote-ai-access/public/app.js).

Same token classes (tok-key, tok-keyword, tok-string, tok-number, tok-comment, tok-fn, tok-type) and the
same regex rules, run on the server so pages need no JavaScript. Matches are swapped for placeholders as
they are found so later rules never match inside an earlier span. One addition: a "config" mode for
key: value / key = value files (deb822 .sources, TOML, INI, YAML).
"""

from __future__ import annotations

import html
import json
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
SHELL_LANGS = {"sh", "bash", "shell", "zsh", "console", "powershell", "ps1", "pwsh", "cmd", "bat"}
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


# --- Shell mode: commands, subcommands, flags, variables, package specs ---------------------------
# Words that run the next word as the command (so `sudo apt install` colours apt as the command).
_PREFIX_WORDS = {"sudo", "doas", "env", "time", "nohup", "exec", "xargs", "command"}
# After these subcommands the following bare words are package / file specs.
_SPEC_AFTER = {"install", "uninstall", "add", "remove", "upgrade", "pull", "export", "verify", "promote",
               "delete", "info", "latest", "publish", "trust"}
_SHELL_TOKEN = re.compile(
    r"""(?P<ws>\s+)|(?P<str>"(?:\\.|[^"\\])*"?|'[^']*'?)|(?P<op>&&|\|\||[|;&])|(?P<word>[^\s"'|;&]+)""")
_HEXISH = re.compile(r"^(?:[0-9a-fA-F]{16,}|-?\d+(?:\.\d+)?)$")
_ASSIGN = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
_WIN_SWITCH = re.compile(r"^/[A-Za-z?][A-Za-z0-9-]*(?::\S*)?$")   # cmd / icacls style switches


def _shell_line(line: str, tok: _Tokens, cont: bool) -> str:
    out: list[str] = []
    expect_cmd, after_cmd, spec_mode, assigning, call = not cont, False, cont, False, False
    for m in _SHELL_TOKEN.finditer(line):
        kind, text = m.lastgroup, m.group(0)
        if kind == "ws":
            out.append(text)
            continue
        if kind == "word" and text.startswith("#") and (m.start() == 0 or line[m.start() - 1].isspace()):
            out.append(tok.add("comment", _escape(line[m.start():])))
            break
        esc = _escape(text)
        if kind == "op":
            out.append(esc)
            expect_cmd, after_cmd, spec_mode, call = True, False, False, text == "&"
        elif call:
            out.append(tok.add("fn", esc))               # PowerShell: & "C:\path\tool.exe" / & $exe
            expect_cmd, after_cmd, call = False, True, False
        elif kind == "str":
            out.append(tok.add("string", esc))
            expect_cmd = after_cmd = False
        elif expect_cmd and text in ("$", ">", "PS>"):
            out.append(tok.add("comment", esc))          # a prompt, not part of the command
        elif expect_cmd and text in _PREFIX_WORDS:
            out.append(tok.add("keyword", esc))
        elif expect_cmd and text.startswith("$"):
            out.append(tok.add("key", esc))              # $env:X = ...  /  $x = ...
            assigning = True
        elif assigning and text == "=":
            out.append(esc)
            assigning = False                              # the value starts a new command
        elif expect_cmd and _ASSIGN.match(text):
            name, _, value = text.partition("=")
            out.append(tok.add("key", _escape(name)) + "=" + _escape(value))
        elif expect_cmd:
            out.append(tok.add("fn", esc))
            expect_cmd, after_cmd = False, True
        elif text.startswith("-") and len(text) > 1 and not _HEXISH.match(text) or _WIN_SWITCH.match(text):
            out.append(tok.add("type", esc))             # -x, --flag=value, -Recurse, /grant:r
        elif text.startswith("$") or text.startswith("%") and text.endswith("%"):
            out.append(tok.add("key", esc))
        elif "://" in text:
            out.append(tok.add("string", esc))
        elif _HEXISH.match(text):
            out.append(tok.add("number", esc))
        elif after_cmd and re.match(r"^[a-z][a-z0-9-]*$", text):
            out.append(tok.add("keyword", esc))          # subcommand: pip install, alloyctl pull
            spec_mode = text in _SPEC_AFTER
            after_cmd = not spec_mode                      # uv tool install: one more subcommand
        elif spec_mode and (re.match(r"^[A-Za-z0-9][A-Za-z0-9._+-]*(?:\[[^\]]*\])?(?:@\S+)?$", text) or "@" in text):
            out.append(tok.add("string", esc))           # tg11-alloy, misery-tg11@stable
        else:
            out.append(esc)
            after_cmd = False
    return "".join(out)


def _shell(raw: str) -> str:
    tok, lines, cont = _Tokens(), [], False
    for line in raw.split("\n"):
        lines.append(_shell_line(line, tok, cont))
        # a trailing \ (sh) or ` (PowerShell) continues the same command on the next line
        cont = line.rstrip().endswith(("\\", "`")) and not line.lstrip().startswith("#")
    return tok.restore("\n".join(lines))


_SHELL_HINT = re.compile(
    r"^(?:\$ |sudo |pip3? |pipx |uv |alloyctl |alloy |curl |wget |apt(?:-get)? |dpkg |git |cd |export |"
    r"python3? |py |systemctl |journalctl |ssh |scp |echo |cat |ls |mkdir |rm |cp |mv |chmod |chown |docker |"
    r"npm |npx |winget |choco |icacls |certutil |\.[\\/]|& |\$env:)")


def guess_lang(code: str) -> str:
    """Language for a fence that names none: json, sh, or text."""
    s = code.strip()
    if not s:
        return "text"
    if s[0] in "{[":
        try:
            json.loads(s)
            return "json"
        except ValueError:
            pass
    first = next((ln.strip() for ln in s.splitlines() if ln.strip() and not ln.strip().startswith("#")), "")
    if _SHELL_HINT.match(first):
        return "sh"
    return "text"


def highlight(raw: str, lang: str = "") -> str:
    """Highlighted HTML for the inside of a <code> element (input is plain text)."""
    lang = (lang or "").strip().lower()
    if lang in JSON_LANGS:
        return _json(raw)
    if lang in CONFIG_LANGS:
        return _config(raw)
    if lang in SHELL_LANGS:
        return _shell(raw)
    if lang in ("text", "txt", "plain", "plaintext", "output"):
        return _escape(raw)
    return _generic(raw, lang)


def code_block(raw: str, lang: str = "") -> str:
    lang = (lang or "").strip().lower().split()[0] if (lang or "").strip() else ""
    safe = lang if _LANG_RE.match(lang) else ""
    code = raw.replace("\r", "")
    if code.endswith("\n"):
        code = code[:-1]
    if not safe:
        safe = guess_lang(code)   # every block gets a label: sh, json or text
    badge = f'<span class="code-lang">{safe}</span>'
    cls = f"code language-{safe}"
    return f'<pre class="code-block">{badge}<code class="{cls}">{highlight(code, safe)}</code></pre>'


def markdown_fence(content: str, lang: str, attrs: str) -> str:
    """markdown-it `highlight` hook: returning a <pre> makes markdown-it use it as-is."""
    return code_block(content, lang)
