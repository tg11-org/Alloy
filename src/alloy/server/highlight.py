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
SHELL_LANGS = {"sh", "bash", "shell", "zsh", "console", "terminal", "powershell", "ps1", "pwsh", "ps", "bat", "cmd"}
# Words that run another command: the word after them is a command too.
SHELL_PREFIXES = {"sudo", "doas", "time", "exec", "nohup", "env", "xargs", "&", "."}
SHELL_KEYWORDS = {"if", "then", "else", "elif", "fi", "for", "while", "do", "done", "case", "esac", "in",
                  "function", "return", "export", "local", "set", "unset", "foreach", "param"}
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


_SHELL_TOKEN_RE = re.compile(
    r"""(?P<ws>[ \t]+)
      |(?P<comment>\#.*)
      |(?P<str>"(?:\\.|[^"\\])*"?|'[^']*'?)
      |(?P<op>&&|\|\||[|;]|>>?|<<-?|=(?=\s|$))
      |(?P<word>[^\s"'|;]+)""",
    re.X,
)
_HEREDOC_RE = re.compile(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")
_HEX_RE = re.compile(r"^(?:sha256:)?[0-9a-fA-F]{16,}$")
_NUM_WORD_RE = re.compile(r"^-?\d+(?:\.\d+)*$")


def _span(cls: str, text: str) -> str:
    return f'<span class="tok-{cls}">{_escape(text)}</span>'


def _shell_line(line: str) -> str:
    out, expect_cmd, prev_ws = [], True, True
    for m in _SHELL_TOKEN_RE.finditer(line):
        kind, text = m.lastgroup, m.group(0)
        if kind == "ws":
            out.append(text)
            prev_ws = True
            continue
        if kind == "comment" and not prev_ws:
            kind = "word"  # a # inside a word (URL fragment, C#) is not a comment
        prev_ws = False
        if kind == "comment":
            out.append(_span("comment", text))
        elif kind == "str":
            out.append(_span("string", text))
            expect_cmd = False
        elif kind == "op":
            out.append(_escape(text))
            if text in ("&&", "||", "|", ";", "="):
                expect_cmd = True
        else:
            low = text.lower()
            if text.startswith("$"):
                out.append(_span("key", text))  # $VAR, $env:TEMP, $HOME
            elif expect_cmd and (low in SHELL_PREFIXES or text == "&"):
                out.append(_span("keyword", text))
            elif expect_cmd and low in SHELL_KEYWORDS:
                out.append(_span("keyword", text))
            elif expect_cmd and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", text):
                name, _, value = text.partition("=")  # FOO=bar cmd
                out.append(_span("key", name) + "=" + _escape(value))
            elif expect_cmd:
                out.append(_span("fn", text))
                expect_cmd = False
            elif re.match(r"^--?[A-Za-z]", text):
                out.append(_span("type", text))  # --flags and -f
            elif _HEX_RE.match(text) or _NUM_WORD_RE.match(text):
                out.append(_span("number", text))  # hashes, fingerprints, plain numbers
            else:
                out.append(_escape(text))
    return "".join(out)


def _shell(raw: str) -> str:
    """Command lines: commands, sudo-style prefixes, flags, $variables, strings, # comments and
    hashes. A heredoc body (<<'EOF' ... EOF) is coloured as a config file."""
    lines, out, i = raw.split("\n"), [], 0
    while i < len(lines):
        line = lines[i]
        out.append(_shell_line(line))
        m = _HEREDOC_RE.search(line)
        i += 1
        if m:
            end = m.group(1)
            body = []
            while i < len(lines) and lines[i].strip() != end:
                body.append(lines[i])
                i += 1
            if body:
                out.append(_config("\n".join(body)))
            if i < len(lines):
                out.append(_span("keyword", lines[i]))  # the heredoc's closing word
                i += 1
    return "\n".join(out)


KNOWN_COMMANDS = set("""
alloyctl alloy pip pip3 pipx uv python python3 py git curl wget apt apt-get dpkg sudo cd ls cat echo export
npm npx node docker podman systemctl journalctl tee mkdir cp mv rm chmod chown ssh scp gpg make cargo go
winget choco scoop powershell pwsh cmd setx get-content invoke-webrequest iwr irm start-process
""".split())


def _looks_like_command(line: str) -> bool:
    word = line.strip().split()[0]
    if word in ("$", "&", ">", "PS>"):
        return True
    w = word.lower().lstrip(".\\/")
    return (word.lower() in KNOWN_COMMANDS or w in KNOWN_COMMANDS or word.startswith(("./", ".\\", "/", "~/"))
            or word.startswith("$") or word.lower().endswith((".exe", ".sh", ".ps1", ".bat")))


def guess_lang(raw: str) -> str:
    """Best guess for a block with no language, so every block gets a label."""
    text = raw.strip()
    if not text:
        return "text"
    if text[0] in "{[":
        try:
            import json

            json.loads(text)
            return "json"
        except ValueError:
            pass
    lines = [ln for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith(("#", ";"))]
    if len(lines) == 1 and re.match(r"^[a-z][a-z0-9+.-]*://\S+$", lines[0].strip()):
        return "url"
    if lines and all(re.match(r"^\s*(\[[^\]]+\]|-?\s*[A-Za-z0-9_.-]+\s*[:=](\s|$))", ln) for ln in lines):
        return "conf"
    if lines and all(_looks_like_command(ln) for ln in lines):
        return "sh"
    return "text"


def highlight(raw: str, lang: str = "") -> str:
    """Highlighted HTML for the inside of a <code> element (input is plain text)."""
    lang = (lang or "").strip().lower()
    if lang in ("text", "plain", "txt", "url", "none"):
        return _escape(raw)
    if lang in SHELL_LANGS:
        return _shell(raw)
    if lang in JSON_LANGS:
        return _json(raw)
    if lang in CONFIG_LANGS or lang == "conf":
        return _config(raw)
    return _generic(raw, lang)


def code_block(raw: str, lang: str = "") -> str:
    lang = (lang or "").strip().lower().split()[0] if (lang or "").strip() else ""
    safe = lang if _LANG_RE.match(lang) else ""
    code = raw.replace("\r", "")
    if code.endswith("\n"):
        code = code[:-1]
    if not safe:
        safe = guess_lang(code)  # every block gets a label
    badge = f'<span class="code-lang">{safe}</span>'
    cls = f"code language-{safe}"
    return f'<pre class="code-block">{badge}<code class="{cls}">{highlight(code, safe)}</code></pre>'


def markdown_fence(content: str, lang: str, attrs: str) -> str:
    """markdown-it `highlight` hook: returning a <pre> makes markdown-it use it as-is."""
    return code_block(content, lang)


def markdown_indented(self, tokens, idx, options, env) -> str:
    """Render rule for indented (4-space) code blocks, which markdown-it never passes to `highlight`."""
    return code_block(tokens[idx].content, "") + "\n"
