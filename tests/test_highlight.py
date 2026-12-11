from alloy.server.highlight import code_block, highlight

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
    assert "<script>" not in out and "&quot;&gt;" not in out and '<span class="code-lang">text</span>' in out


def test_readme_fences_are_coloured(env):
    readme = "# Hi\n\n```powershell\nalloyctl pull misery-tg11@stable # get it\n```\n\nUse `inline` code.\n"
    assert upload(env.tc, env.promoter, "misery-x", "1.0", {"a": b"1"}, readme=readme, channel="stable").status_code == 201
    page = env.tc.get("/packages/misery-x").text
    assert '<pre class="code-block"><span class="code-lang">powershell</span>' in page
    assert '<span class="tok-comment"># get it</span>' in page
    assert "<code>inline</code>" in page
    # the install command box is highlighted too, and theme picker is present
    assert '<span class="tok-fn">alloyctl</span> pull misery-x@stable' in page and 'id="code-theme"' in page


def test_lua_comments_and_keywords():
    out = highlight('local N = require("net")\nN.enforce = true -- "public" builds', "lua")
    assert '<span class="tok-keyword">local</span>' in out
    assert '<span class="tok-comment">-- "public" builds</span>' in out


def test_shell_commands_flags_hashes_and_comments():
    out = highlight("alloyctl trust --fingerprint c1b71648be47bfe71bf9f4b34765610860fdccd7492d5ce2fa64f34afe25143b"
                    "   # it's once per machine", "sh")
    assert '<span class="tok-fn">alloyctl</span>' in out
    assert '<span class="tok-type">--fingerprint</span>' in out
    assert '<span class="tok-number">c1b71648' in out
    assert "<span class=\"tok-comment\"># it's once per machine</span>" in out
    out = highlight("sudo apt install /tmp/k.deb && sudo apt update", "sh")
    assert out.count('<span class="tok-keyword">sudo</span>') == 2 and out.count('<span class="tok-fn">apt</span>') == 2
    assert "tok-" not in highlight("curl -fsSLo k.deb https://x.org/a#frag", "sh").split("-fsSLo</span>")[1]


def test_powershell_and_heredoc():
    out = highlight('$env:ALLOY_TOKEN = Get-Content "$HOME\\t"\n& "C:\\x.exe"', "powershell")
    assert '<span class="tok-key">$env:ALLOY_TOKEN</span>' in out and '<span class="tok-fn">Get-Content</span>' in out
    assert '<span class="tok-keyword">&amp;</span>' in out
    out = highlight("sudo tee x.sources <<'EOF'\nTypes: deb\nEOF", "sh")
    assert '<span class="tok-key">Types</span>' in out and '<span class="tok-keyword">EOF</span>' in out


def test_every_block_gets_a_label():
    assert '<span class="code-lang">sh</span>' in code_block("pipx install tg11-alloy\n# or\nuv tool install tg11-alloy")
    assert '<span class="code-lang">json</span>' in code_block('{"a": 1}')
    assert '<span class="code-lang">url</span>' in code_block("https://alloy.tg11.org/apt/tg11")
    assert '<span class="code-lang">text</span>' in code_block("Hello there, this is prose.")


def test_indented_markdown_blocks_are_coloured(env):
    readme = "Install:\n\n    pip install tg11-alloy   # client\n"
    assert upload(env.tc, env.promoter, "misery-y", "1.0", {"a": b"1"}, readme=readme, channel="stable").status_code == 201
    page = env.tc.get("/packages/misery-y").text
    assert '<span class="code-lang">sh</span>' in page and '<span class="tok-fn">pip</span>' in page


def test_install_page_blocks_are_labelled(env):
    page = env.tc.get("/install").text
    assert '<pre class="code-block"><code' not in page  # no unlabelled blocks left
    assert '<span class="tok-fn">pipx</span>' in page and "alloy-steel" in page
