from alloy.server.highlight import code_block, guess_lang, highlight

from conftest import upload


def test_generic_tokens_and_escaping():
    out = highlight('if x < 3 { return "a<b" } // done\nfoo(Bar, 42) # note', "rust")
    assert '<span class="tok-keyword">if</span>' in out
    assert '<span class="tok-string">"a&lt;b"</span>' in out
    assert '<span class="tok-comment">// done</span>' in out
    assert '<span class="tok-fn">foo</span>' in out and '<span class="tok-type">Bar</span>' in out
    assert '<span class="tok-number">42</span>' in out and "x &lt; " in out


def test_urls_are_not_comments():
    out = highlight("sudo curl -fsSLo key.asc https://alloy.tg11.org/apt/keys/alloy.asc", "sh")
    assert "tok-comment" not in out


def test_json_and_config_modes():
    j = highlight('{"a": 1, "b": [true, null, "x"]}', "json")
    assert '<span class="tok-key">"a"</span>' in j and '<span class="tok-string">"x"</span>' in j
    c = highlight("Types: deb\n# c\n[server]\nport = 8000", "sources")
    assert '<span class="tok-key">Types</span>' in c and '<span class="tok-type">[server]</span>' in c


def test_placeholders_never_leak():
    out = highlight(("as do fn if " * 40) + ('"s" ' * 60), "")
    assert "\x00" not in out and "tk" not in out.replace("tok-", "")


def test_injection_is_escaped():
    out = code_block('<script>alert(1)</script>', '"><script>')
    assert "<script>" not in out and "&quot;" not in out
    assert '<span class="code-lang">text</span>' in out   # a bad language is dropped, then guessed


def test_readme_fences_are_coloured(env):
    readme = "# Hi\n\n```powershell\nalloyctl pull misery-tg11@stable # get it\n```\n\nUse `inline` code.\n"
    assert upload(env.tc, env.promoter, "misery-x", "1.0", {"a": b"1"}, readme=readme, channel="stable").status_code == 201
    page = env.tc.get("/packages/misery-x").text
    assert '<pre class="code-block"><span class="code-lang">powershell</span>' in page
    assert '<span class="tok-comment"># get it</span>' in page
    assert "<code>inline</code>" in page
    # the install command box is highlighted too, and theme picker is present
    assert '<span class="tok-fn">alloyctl</span> <span class="tok-keyword">pull</span> <span class="tok-string">misery-x@stable</span>' in page and 'id="code-theme"' in page


def test_lua_comments_and_keywords():
    out = highlight('local N = require("net")\nN.enforce = true -- "public" builds', "lua")
    assert '<span class="tok-keyword">local</span>' in out
    assert '<span class="tok-comment">-- "public" builds</span>' in out


def test_shell_commands_subcommands_flags_and_specs():
    out = highlight('pip install "tg11-alloy[server]"  # plus the server\n'
                    "sudo apt install /tmp/k.deb && sudo apt update\n"
                    "alloyctl trust --fingerprint c1b71648be47bfe71bf9f4b34765610860fdccd7492d5ce2fa64f34afe25143b\n"
                    "uv tool install tg11-alloy", "sh")
    assert '<span class="tok-fn">pip</span> <span class="tok-keyword">install</span>' in out
    assert '<span class="tok-string">"tg11-alloy[server]"</span>' in out
    assert '<span class="tok-comment"># plus the server</span>' in out
    assert '<span class="tok-keyword">sudo</span> <span class="tok-fn">apt</span>' in out
    assert '&amp;&amp; <span class="tok-keyword">sudo</span>' in out
    assert '<span class="tok-type">--fingerprint</span> <span class="tok-number">c1b7' in out
    assert '<span class="tok-keyword">tool</span> <span class="tok-keyword">install</span> <span class="tok-string">tg11-alloy</span>' in out
    assert "\x00" not in out


def test_powershell_assignment_call_and_continuation():
    out = highlight('$env:T = Get-Content "$HOME\\t"\n& $HOME\\py\\pip install -q x\nicacls $f `\n  /grant:r "u:F"', "powershell")
    assert '<span class="tok-key">$env:T</span> = <span class="tok-fn">Get-Content</span>' in out
    assert '&amp; <span class="tok-fn">$HOME\\py\\pip</span>' in out
    assert '<span class="tok-type">/grant:r</span>' in out          # continued line: still arguments


def test_every_block_gets_a_label():
    assert guess_lang("alloyctl pull misery-tg11@test -o x/") == "sh"
    assert guess_lang("# get it\nsudo apt update") == "sh"
    assert guess_lang('{"a": [1]}') == "json"
    assert guess_lang("plain output") == "text"
    assert '<span class="code-lang">sh</span>' in code_block("pipx install tg11-alloy\n")
    assert '<span class="code-lang">text</span>' in code_block("hello")


def test_alloy_theme_is_offered(env):
    page = env.tc.get("/").text
    assert "<option>alloy</option>" in page
    css = env.tc.get("/static/alloy.css").text
    assert 'html[data-code-theme="alloy"]' in css
