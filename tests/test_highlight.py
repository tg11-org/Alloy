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
    assert "<script>" not in out and "code-lang" not in out


def test_readme_fences_are_coloured(env):
    readme = "# Hi\n\n```powershell\nalloyctl pull misery-tg11@stable # get it\n```\n\nUse `inline` code.\n"
    assert upload(env.tc, env.promoter, "misery-x", "1.0", {"a": b"1"}, readme=readme, channel="stable").status_code == 201
    page = env.tc.get("/packages/misery-x").text
    assert '<pre class="code-block"><span class="code-lang">powershell</span>' in page
    assert '<span class="tok-comment"># get it</span>' in page
    assert "<code>inline</code>" in page
    # the install command box is highlighted too, and theme picker is present
    assert "alloyctl pull misery-x@stable" in page and 'id="code-theme"' in page


def test_lua_comments_and_keywords():
    out = highlight('local N = require("net")\nN.enforce = true -- "public" builds', "lua")
    assert '<span class="tok-keyword">local</span>' in out
    assert '<span class="tok-comment">-- "public" builds</span>' in out
