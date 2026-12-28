import base64
import hashlib
import html
import io
import json
import re
import xml.etree.ElementTree as ET
import zipfile

import httpx
import pytest
from fastapi.testclient import TestClient

from alloy.server import auth
from alloy.server import nuget_feed as feed
from alloy.server.app import create_app

D = "{http://schemas.microsoft.com/ado/2007/08/dataservices}"
A = "{http://www.w3.org/2005/Atom}"


def nuspec(name="Demo.Tool", version="1.0.0", extra="", head='<?xml version="1.0"?>') -> bytes:
    return (f'{head}<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata><id>{name}</id>'
            f"<version>{version}</version><authors>TG11</authors><description>A &lt;demo&gt; &amp; more</description>"
            f"<tags>demo  admin</tags>{extra}</metadata></package>").encode()


def nupkg(name="Demo.Tool", version="1.0.0", extra="", files=None, spec=None) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for path, data in (files or {}).items():
            z.writestr(path, data)
        if spec is not False:
            z.writestr(f"{name}.nuspec", spec or nuspec(name, version, extra))
        z.writestr("tools/chocolateyInstall.ps1", b"Write-Host hi")
    return buf.getvalue()


def key(t):
    return {"X-NuGet-ApiKey": t}


def basic(t):
    return {"Authorization": "Basic " + base64.b64encode(f"anyone:{t}".encode()).decode()}


@pytest.fixture
def hosted(env):
    env.repo.create_repository("win", "hosted", "nuget")
    with env.repo.db.connect() as conn:
        env.demo = auth.create_token(conn, "demo", ["publish:demo.*", "delete:demo.*"])
        env.all = auth.create_token(conn, "all", ["publish:*"])
    return env


def push(env, data=None, token=None, repo="win", path="v2/package/", **kw):
    data = nupkg(**kw) if data is None else data
    return env.tc.put(f"/nuget/{repo}/{path}", files={"package": ("package.nupkg", data)}, headers=key(token or env.demo))


def found(r):
    """[(id, version)] of a V2 feed."""
    assert r.status_code == 200, r.text
    return [(p.find(D + "Id").text, p.find(D + "Version").text) for p in ET.fromstring(r.text).iter() if p.tag.endswith("}properties")]


def private(env, name):
    with env.repo.db.connect() as conn:
        conn.execute("UPDATE repositories SET visibility='private' WHERE name=?", (name,))


# --- versions, XML and filters ------------------------------------------------------------------

def test_versions():
    n = feed.normalize
    assert [n(v) for v in ("1", "1.0", "1.02.3", "1.2.3.0", "1.2.3.4", "1.0-Beta+x", "2.0.0-rc.1")] == \
        ["1.0.0", "1.0.0", "1.2.3", "1.2.3", "1.2.3.4", "1.0.0-Beta", "2.0.0-rc.1"]
    assert not any(n(v) for v in ("", "v1", "1.0.0.0.0", "1.0-", "1.0/..", "1.0\n", "1.0.0+", None, "٣.0", "1" * 11))
    ordered = ["1.0.0-alpha", "1.0.0-alpha.2", "1.0.0-ALPHA.10", "1.0.0-beta", "1.0.0", "1.0.0.1", "1.2.0", "1.10.0"]
    assert sorted(reversed(ordered), key=feed.version_key) == ordered


def test_xml_without_dtds():
    with pytest.raises(feed.FeedError):
        feed.parse_xml(b'<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>')
    with pytest.raises(feed.FeedError):
        feed.parse_xml('<!DOCTYPE x [<!ENTITY a "b">]><x>&a;</x>'.encode("utf-16"))
    assert feed.parse_xml('<?xml version="1.0" encoding="utf-16"?><x>é</x>'.encode("utf-16")).text == "é"


def test_filters():
    ps = feed.props({"id": "Demo.Tool", "version": "1.2.0", "latest": True, "published": "2026-01-02T00:00:00Z",
                     "description": "it's here", "size": 10})
    yes = ["IsLatestVersion", "(tolower(Id) eq 'demo.tool') and IsLatestVersion", "Id eq 'DEMO.TOOL'", "not IsPrerelease",
           "((((Id ne null) and substringof('tool',tolower(Id))) or false))", "startswith(tolower(Id),'demo')",
           "Description eq 'it''s here'", "Published gt datetime'2025-01-01T00:00:00'", "PackageSize ge 10L",
           "IsLatestVersion eq true and not (Id eq 'x')", "indexof(Id,'tool') gt -1", "Copyright eq null"]
    for f in yes:
        assert feed.evaluate(feed.parse_filter(f), ps) is True, f
    for f in ("IsPrerelease", "Id eq 'x'", "Nope eq 'x'", "Copyright gt 'a'", "IsAbsoluteLatestVersion"):
        assert not feed.evaluate(feed.parse_filter(f), ps), f
    for f in ("Id eq", "(Id", "Id eq 'x' 'y'", "drop(Id)", "Id ; x", "tolower(Id,Id)", "(" * 200 + "Id" + ")" * 200, "x" * 20_000):
        with pytest.raises(feed.FeedError):
            feed.parse_filter(f)
    ids = lambda f: feed.filter_ids(feed.parse_filter(f))
    assert ids("(tolower(Id) eq 'a') or (Id eq 'B')") == {"a", "b"}
    assert ids("IsLatestVersion and 'A' eq Id") == {"a"}
    assert ids("Id eq 'a' or IsLatestVersion") is None and ids("Id ne 'a'") is None


def test_dependencies_in_v2_form():
    text = "a:[1.0, 2.0):net45|b::net45|::netstandard2.0|c:1.0"
    groups = feed.unpack_deps(text)
    assert groups == [{"tfm": "net45", "deps": [{"id": "a", "range": "[1.0, 2.0)"}, {"id": "b", "range": ""}]},
                      {"tfm": "netstandard2.0", "deps": []}, {"tfm": "", "deps": [{"id": "c", "range": "1.0"}]}]
    assert feed.pack_deps(groups) == text


# --- hosted -------------------------------------------------------------------------------------

DEPS = ('<license type="expression">MIT</license><docsUrl>https://example.com/docs</docsUrl><dependencies>'
        '<group targetFramework="net8.0"><dependency id="Serilog" version="3.0.0" /></group>'
        '<group targetFramework=".NETFramework4.8" /></dependencies>')


def test_push_and_v3(hosted):
    tc, data = hosted.tc, nupkg(version="1.0", extra=DEPS)
    assert push(hosted, data).status_code == 201
    assert push(hosted, version="1.1.0-rc.1").status_code == 201
    index = tc.get("/nuget/win/v3/index.json").json()
    urls = {x["@type"]: x["@id"].removeprefix("http://testserver") for x in index["resources"]}
    assert urls["PackagePublish/2.0.0"] == "/nuget/win/v2/package" and "VulnerabilityInfo/6.7.0" not in urls
    flat = urls["PackageBaseAddress/3.0.0"]
    assert tc.get(flat + "demo.tool/index.json").json() == {"versions": ["1.0.0", "1.1.0-rc.1"]}
    d = tc.get(flat + "demo.tool/1.0.0/demo.tool.1.0.0.nupkg")
    assert d.content == data and "immutable" in d.headers["cache-control"]
    spec = tc.get(flat + "demo.tool/1.0.0/demo.tool.nuspec")
    assert spec.content == nuspec(version="1.0", extra=DEPS)
    assert spec.headers["content-security-policy"].startswith("sandbox")  # it could hold a script
    assert spec.headers["content-disposition"].startswith("attachment")
    for missing in ("demo.tool/9.0.0/demo.tool.9.0.0.nupkg", "nope/index.json", "demo.tool/1.0.0/other.1.0.0.nupkg", "a..b/index.json"):
        assert tc.get(flat + missing).status_code == 404, missing
    (page,) = tc.get(urls["RegistrationsBaseUrl/3.6.0"] + "demo.tool/index.json").json()["items"]
    assert (page["count"], page["lower"], page["upper"]) == (2, "1.0.0", "1.1.0-rc.1")
    c = page["items"][0]["catalogEntry"]
    assert (c["id"], c["version"], c["licenseExpression"], c["tags"]) == ("Demo.Tool", "1.0", "MIT", ["demo", "admin"])
    assert c["packageHash"] == base64.b64encode(hashlib.sha512(data).digest()).decode()
    assert [(g["targetFramework"], [(x["id"], x["range"]) for x in g["dependencies"]]) for g in c["dependencyGroups"]] == \
        [("net8.0", [("Serilog", "3.0.0")]), (".NETFramework4.8", [])]
    assert tc.get("/nuget/win/v3/registration/demo.tool/1.0.0.json").json()["catalogEntry"]["version"] == "1.0"
    s = tc.get(urls["SearchQueryService"] + "?q=demo%20tag:admin").json()
    assert s["totalHits"] == 1 and s["data"][0]["version"] == "1.0"
    s = tc.get(urls["SearchQueryService"] + "?q=id:demo&prerelease=true&semVerLevel=2.0.0").json()["data"][0]
    assert s["version"] == "1.1.0-rc.1" and [v["version"] for v in s["versions"]] == ["1.0", "1.1.0-rc.1"]
    assert tc.get(urls["SearchQueryService"] + "?q=tag:dem").json()["data"] == []
    auto = urls["SearchAutocompleteService"]
    assert tc.get(auto + "?q=dem").json()["data"] == ["Demo.Tool"]
    assert tc.get(auto + "?id=demo.tool").json()["data"] == ["1.0"]
    page = tc.get("/nuget/win/").text
    assert "Demo.Tool" in page and "&lt;demo&gt;" in page
    text = html.unescape(re.sub(r"<[^>]+>", "", page))
    assert "choco push my-package" in text and '<packageSource key="win">' in text
    assert "Demo.Tool.1.0.0.nupkg" in tc.get("/browse/win/Demo.Tool/1.0.0/").text
    href = tc.get("/browse/win/Demo.Tool/1.0.0/?format=json").json()["entries"][0]["url"]
    assert tc.get(href).content == data
    assert "/nuget/win/" in tc.get("/").text


def test_v2_as_chocolatey_asks(hosted):
    tc = hosted.tc
    for v in ("1.2.0", "1.10.0", "2.0.0-beta1", "2.0.0-rc.1"):
        assert push(hosted, version=v, extra=DEPS, path="v2/").status_code == 201  # choco push uses the feed's own URL
    v2 = "/nuget/win/v2/"
    assert "Packages" in tc.get(v2).text and tc.get("/nuget/win/v2").status_code == 200
    assert 'FunctionImport Name="Search"' in tc.get(v2 + "$metadata").text
    ET.fromstring(tc.get(v2 + "$metadata").text)
    q = "&semVerLevel=2.0.0"
    latest = v2 + "Packages()?$filter=(tolower(Id) eq 'demo.tool') and IsLatestVersion" + q
    assert found(tc.get(latest)) == [("Demo.Tool", "1.10.0")]
    assert found(tc.get(latest.replace("IsLatest", "IsAbsoluteLatest"))) == [("Demo.Tool", "2.0.0-rc.1")]
    by_id = tc.get(v2 + "FindPackagesById()?id='DEMO.TOOL'" + q)
    assert [v for _, v in found(by_id)] == ["1.2.0", "1.10.0", "2.0.0-beta1", "2.0.0-rc.1"]
    # clients older than SemVer 2 fail on the whole feed if it holds a version they can't read
    assert [v for _, v in found(tc.get(v2 + "FindPackagesById()?id='demo.tool'"))] == ["1.2.0", "1.10.0", "2.0.0-beta1"]
    assert found(tc.get(v2 + "FindPackagesById()?id='nope'")) == []
    search = v2 + "Search()?searchTerm='demo'&targetFramework=''&includePrerelease=false&$skip=0&$top=30&$orderby=Id"
    assert found(tc.get(search + "&$filter=IsLatestVersion" + q)) == [("Demo.Tool", "1.10.0")]
    assert len(found(tc.get(search + q))) == 2
    assert tc.get(v2 + "Search()/$count?searchTerm='demo'&$filter=IsLatestVersion").text == "1"
    assert found(tc.get(v2 + "Packages()?$filter=startswith(Id,'dem')&$orderby=Version desc" + q))[0][1] == "2.0.0-rc.1"
    one = tc.get(v2 + "Packages(Id='demo.tool',Version='1.2')")
    e = ET.fromstring(one.text)
    p = {x.tag.removeprefix(D): x.text for x in e.iter() if x.tag.startswith(D)}
    assert e.tag == A + "entry" and "type=entry" in one.headers["content-type"]
    assert (p["Dependencies"], p["DocsUrl"], p["PackageHashAlgorithm"]) == \
        ("Serilog:3.0.0:net8.0|::.NETFramework4.8", "https://example.com/docs", "SHA512")
    assert p["Description"] == "A <demo> & more"
    src = e.find(A + "content").get("src")
    assert hashlib.sha512(tc.get(src).content).digest() == base64.b64decode(p["PackageHash"])
    assert tc.get(v2 + "Packages(Id='demo.tool',Version='7.0')").status_code == 404
    for bad in ("Packages()?$filter=drop(Id)", "Packages(Id='x')", "Packages(Id='x' or 1)"):
        assert tc.get(v2 + bad).status_code == 400, bad
    assert tc.get(v2 + "Nope()").status_code == 404


def test_v2_pages(hosted, monkeypatch):
    from alloy.server import nuget_web

    monkeypatch.setattr(nuget_web, "PAGE", 2)
    for i in range(5):
        push(hosted, version=f"1.{i}.0")
    for start in ("FindPackagesById()?id='demo.tool'&$orderby=Id", "Packages()?$filter=not IsPrerelease"):
        url, got = "/nuget/win/v2/" + start, []
        while url:
            r = hosted.tc.get(url)
            got += [v for _, v in found(r)]
            url = next((x.get("href") for x in ET.fromstring(r.text) if x.get("rel") == "next"), None)
        assert got == [f"1.{i}.0" for i in range(5)]
    r = hosted.tc.get("/nuget/win/v2/FindPackagesById()?id='demo.tool'&$top=2")
    assert 'rel="next"' not in r.text and len(found(r)) == 2


def test_push_rules(hosted):
    code = lambda *a, **k: push(hosted, *a, **k).status_code
    r = hosted.tc.put("/nuget/win/v2/package", files={"package": ("p", nupkg())})
    assert r.status_code == 401 and r.headers["www-authenticate"].startswith("Basic")
    assert code(token="alloy_nope") == 403
    assert code(name="Other") == 403
    assert code(b"plain") == 400
    assert code(nupkg()[:80]) == 400
    assert code(nupkg(spec=False)) == 400
    assert code(nupkg(files={"second.nuspec": nuspec()})) == 400
    assert code(nupkg(files={"../x": b""})) == 400
    assert code(nupkg(files={"/etc/x": b""})) == 400
    assert code(nupkg(files={"a\\..\\..\\x": b""})) == 400
    assert code(nupkg(spec=b"<x/>")) == 400
    assert code(nupkg(spec=b"not xml")) == 400
    assert code(nupkg(spec=nuspec(head='<!DOCTYPE package [<!ENTITY a "b">]>'))) == 400
    assert code(nupkg(spec=nuspec() + b" " * 1024**2)) == 400
    assert code(version="one") == 400
    assert code(name="demo..x") == 400
    assert code(extra='<dependencies><dependency id="a|b" version="1" /></dependencies>') == 400
    assert code(extra='<dependencies><dependency id="a" version="1:x|y" /></dependencies>') == 400
    assert code(extra='<packageTypes><packageType name="SymbolsPackage" /></packageTypes>') == 400
    assert hosted.tc.put("/nuget/win/v2/package", data={"x": "y"}, files={}, headers=key(hosted.demo)).status_code == 400
    assert code() == 201
    assert code() == 409
    assert code(name="demo.tool", version="1.0") == 409          # the same package and version, written differently
    assert code(version="1.0.0+rebuilt") == 409
    raw = hosted.tc.put("/nuget/win/v2/package", content=nupkg(version="1.1.0"), headers=key(hosted.demo))
    assert raw.status_code == 201
    hosted.cfg.max_upload_bytes = 100
    assert code(version="3.0.0") == 400
    assert hosted.tc.put("/nuget/win/v2/package", content=nupkg(version="3.0.0"), headers=key(hosted.demo)).status_code == 400


def test_unlist_relist_remove(hosted):
    tc, h = hosted.tc, key(hosted.demo)
    push(hosted)
    push(hosted, version="2.0.0")
    url = "/nuget/win/v2/package/Demo.Tool/2.0.0"
    assert tc.delete(url).status_code == 401
    assert tc.delete(url, headers=h).status_code == 204
    assert tc.delete("/nuget/win/v2/package/Demo.Tool/7.0.0", headers=h).status_code == 404
    v2 = "/nuget/win/v2/"
    assert found(tc.get(v2 + "Packages()?$filter=Id eq 'Demo.Tool' and IsLatestVersion")) == [("Demo.Tool", "1.0.0")]
    assert found(tc.get(v2 + "Search()?searchTerm=''")) == [("Demo.Tool", "1.0.0")]
    assert tc.get("/nuget/win/v3/search?q=").json()["data"][0]["version"] == "1.0.0"
    assert "1900-01-01" in tc.get(v2 + "Packages(Id='Demo.Tool',Version='2.0.0')").text
    leaf = tc.get("/nuget/win/v3/registration/demo.tool/2.0.0.json").json()
    assert leaf["listed"] is False and leaf["published"].startswith("1900")
    assert tc.get("/nuget/win/v3/flat/demo.tool/index.json").json()["versions"] == ["1.0.0", "2.0.0"]
    assert tc.get("/nuget/win/v3/flat/demo.tool/2.0.0/demo.tool.2.0.0.nupkg").status_code == 200  # still installs
    assert tc.post(url, headers=h).status_code == 200
    assert found(tc.get(v2 + "Packages()?$filter=Id eq 'Demo.Tool' and IsLatestVersion")) == [("Demo.Tool", "2.0.0")]
    sha = hashlib.sha256(tc.get(v2 + "package/Demo.Tool/2.0.0").content).hexdigest()
    gone = "/v1/nuget/win/packages/demo.tool/versions/2.0"
    assert tc.delete(gone, headers=key(hosted.all)).status_code == 403
    assert tc.delete(gone, headers={"Authorization": f"Bearer {hosted.demo}"}).status_code == 200
    assert tc.get(v2 + "package/Demo.Tool/2.0.0").status_code == 404
    assert not hosted.repo.storage.path(sha).exists()


def test_private_feed(hosted):
    tc = hosted.tc
    push(hosted)
    private(hosted, "win")
    for path in ("v3/index.json", "v2/", "v3/flat/demo.tool/index.json", "v2/package/Demo.Tool/1.0.0",
                 "v3/registration/demo.tool/index.json", "v2/FindPackagesById()?id='demo.tool'", "v3/search"):
        r = tc.get(f"/nuget/win/{path}")
        assert r.status_code == 401 and r.headers["www-authenticate"] == 'Basic realm="Alloy"', path
        assert tc.get(f"/nuget/win/{path}", headers=basic(hosted.demo)).status_code == 401, path  # may only publish
        assert tc.get(f"/nuget/win/{path}", headers=basic(hosted.admin)).status_code == 200, path
    assert tc.get("/nuget/nope/v3/index.json").text.replace("nope", "win") == tc.get("/nuget/win/v3/index.json").text
    assert tc.get("/nuget/win/v2/package/Demo.Tool/1.0.0", headers=basic(hosted.admin)).headers["cache-control"].startswith("private")
    assert tc.get("/nuget/win/").status_code == 404
    assert push(hosted, version="2.0.0", token=hosted.admin).status_code == 201  # the API key alone is enough


def test_webhook_events(hosted):
    from alloy.server import webhooks

    seen = []
    orig, webhooks.emit = webhooks.emit, lambda conn, cfg, r, ev, pkg, ver, actor, **x: seen.append((ev, pkg, ver)) or 0
    try:
        push(hosted)
        url = "/nuget/win/v2/package/Demo.Tool/1.0.0"
        hosted.tc.delete(url, headers=key(hosted.demo))
        hosted.tc.post(url, headers=key(hosted.demo))
        hosted.tc.delete("/v1/nuget/win/packages/Demo.Tool/versions/1.0.0", headers=key(hosted.demo))
    finally:
        webhooks.emit = orig
    assert seen == [(e, "Demo.Tool", "1.0.0") for e in ("publish", "yank", "delete")]


def test_ratelimit(env):
    from alloy.config import RateLimitConfig
    from alloy.server.ratelimit import RateLimiter, token_in

    assert token_in({"x-nuget-apikey": "alloy_abc"}) == "alloy_abc" and token_in({"x-nuget-apikey": "x"}) is None
    lim = RateLimiter(RateLimitConfig(enabled=True, requests_per_minute=60, burst=5), lambda t: None, [], lambda: 1000.0)
    assert [lim.check("GET", "/nuget/n/v3/flat/a/index.json", "203.0.113.1", {}) for _ in range(20)] == [0] * 20


# --- proxies and groups ---------------------------------------------------------------------------

SERILOG = nupkg("Serilog", "3.0.0")
EVIL = nupkg("Demo.Tool", "99.0.0")
b64 = lambda data: base64.b64encode(hashlib.sha512(data).digest()).decode()


def v2_entry(name, version, data, src="https://files.example/p", latest=True, published="2024-01-01T00:00:00", more=""):
    return (f'<entry><title>{name}</title><author><name>A</name></author><content type="application/zip" '
            f'src="{src}/{name}/{version}" /><m:properties><d:Id>{name}</d:Id><d:Version>{version}</d:Version>'
            f'<d:PackageHash>{b64(data)}</d:PackageHash><d:PackageHashAlgorithm>SHA512</d:PackageHashAlgorithm>'
            f'<d:IsLatestVersion m:type="Edm.Boolean">{str(latest).lower()}</d:IsLatestVersion>'
            f'<d:Published m:type="Edm.DateTime">{published}</d:Published><d:Dependencies>x:1.0:net45</d:Dependencies>{more}'
            "</m:properties></entry>")


def v2_feed(*entries, more=""):
    return ('<?xml version="1.0"?><feed xmlns="http://www.w3.org/2005/Atom" xmlns:d="http://schemas.microsoft.com/ado/'
            '2007/08/dataservices" xmlns:m="http://schemas.microsoft.com/ado/2007/08/dataservices/metadata">'
            f'<m:count>41</m:count>{"".join(entries)}{more}</feed>')


class Upstream:
    """nuget.example speaks V3 the way nuget.org does, choco.example V2 the way chocolatey.org does."""

    def __init__(self):
        self.hits, self.down = [], False
        self.files = {"Serilog": SERILOG}
        self.count = ""
        self.versions = ["2.0.0", "3.0.0"]

    def handler(self, request: httpx.Request) -> httpx.Response:
        host, path, q = request.url.host, request.url.path, dict(request.url.params)
        self.hits.append(host + path)
        if self.down:
            raise httpx.ConnectError("down")
        return (self.v3 if host == "nuget.example" else self.v2)(host, path, q)

    def file(self, data):
        return httpx.Response(200, stream=httpx.ByteStream(data), headers={"Content-Length": str(len(data))})

    def v3(self, host, path, q):
        u = "https://nuget.example"
        leaf = lambda v, **x: {"catalogEntry": {"@id": f"{u}/catalog/{v}.json", "id": "Serilog", "version": v, "authors": "S",
                                                "listed": v != "2.0.0", "published": "2024-01-01T00:00:00+00:00", "tags": ["log"],
                                                "dependencyGroups": [{"targetFramework": "net8.0"}], **x}}
        if path == "/v3/index.json":
            kinds = {"PackageBaseAddress/3.0.0": "/flat/", "RegistrationsBaseUrl/3.6.0": "/reg/", "SearchQueryService": "/search",
                     "VulnerabilityInfo/6.7.0": "/vuln/index.json"}
            res = [{"@id": u + p, "@type": t} for t, p in kinds.items()]
            return httpx.Response(200, json={"version": "3.0.0", "resources": [{"@id": u + "/broken", "@type": "SearchQueryService"}, *res]})
        if path == "/flat/serilog/index.json":
            return httpx.Response(200, json={"versions": self.versions})
        if path == "/flat/demo.tool/index.json":  # a public package named like a private one
            return httpx.Response(200, json={"versions": ["99.0.0"]})
        if path == "/reg/serilog/index.json":  # one page inline, one to fetch
            return httpx.Response(200, json={"items": [{"@id": "x", "items": [leaf(self.versions[0])]}, {"@id": "page2.json"}]})
        if path == "/reg/serilog/page2.json":
            return httpx.Response(200, json={"items": [leaf(v, vulnerabilities=[{"severity": "2"}]) for v in self.versions[1:]]})
        if path == "/reg/serilog/3.0.0.json":
            return httpx.Response(200, json={"catalogEntry": f"{u}/catalog/3.0.0.json"})
        if path == "/catalog/3.0.0.json":
            return httpx.Response(200, json={"packageHash": b64(SERILOG), "packageHashAlgorithm": "SHA512"})
        if path == "/flat/serilog/3.0.0/serilog.3.0.0.nupkg":
            return self.file(self.files["Serilog"])
        if path == "/flat/serilog/3.0.0/serilog.nuspec":
            return httpx.Response(200, content=nuspec("Serilog", "3.0.0"))
        if path == "/flat/serilog/4.0.0/serilog.4.0.0.nupkg":
            return httpx.Response(200, stream=httpx.ByteStream(b"x"), headers={"Content-Length": str(5 * 1024**3)})
        if path == "/search":
            hit = lambda i, v: {"id": i, "version": v, "authors": ["S"], "totalDownloads": 7, "versions": [{"version": v, "downloads": 7}]}
            return httpx.Response(200, json={"totalHits": 40, "data": [hit("Serilog", "3.0.0"), hit("Demo.Tool", "99.0.0")]})
        if path == "/vuln/index.json":
            return httpx.Response(200, json=[{"@name": "base", "@id": f"{u}/vuln/base.json", "@updated": "2026-01-01T00:00:00Z"}])
        if path == "/vuln/base.json":
            return httpx.Response(200, json={"serilog": [{"severity": 2}]})
        return httpx.Response(404)

    def v2(self, host, path, q):
        git = [v2_entry("git", v, SERILOG, latest=v == "2.1.0", published=p, more='<d:IsApproved m:type="Edm.Boolean">true</d:IsApproved>')
               for v, p in (("1.0.0", "2024-01-01T00:00:00"), ("2.0.0", "1900-01-01T00:00:00"), ("2.1.0", "2024-01-01T00:00:00"))]
        if path == "/api/v2/FindPackagesById()" and q.get("id") == "'git'":
            if q.get("$skip") == "2":
                return httpx.Response(200, text=v2_feed(git[2]))
            return httpx.Response(200, text=v2_feed(*git[:2], more='<link rel="next" href="https://choco.example/api/v2/FindPackagesById()?id=%27git%27&amp;$skip=2" />'))
        if path == "/api/v2/FindPackagesById()":
            return httpx.Response(200, text=v2_feed())
        if path == "/api/v2/Search()":
            self.asked = q
            if self.count:  # chocolatey.org: the page's size as the total, and a next link
                return httpx.Response(200, text=v2_feed(git[2], more='<link rel="next" href="x" />').replace(">41<", ">1<"))
            return httpx.Response(200, text=v2_feed(git[2]))
        if path == "/api/v2/Search()/$count":
            return httpx.Response(200, text=self.count)
        if host == "files.example" and path == "/p/git/2.1.0":
            return self.file(SERILOG)
        return httpx.Response(404)


@pytest.fixture
def proxied(hosted):
    up = Upstream()
    make = hosted.repo.create_repository
    make("nuget-org", "proxy", "nuget", config={"upstream": "https://nuget.example/v3/index.json"})
    make("chocolatey", "proxy", "nuget", config={"upstream": "https://choco.example/api/v2"})
    make("both", "group", "nuget", config={"members": ["win", "nuget-org", "chocolatey"]})
    hosted.tc = TestClient(create_app(hosted.cfg, hosted.repo, resign_interval=0,
                                      upstream_transport=httpx.MockTransport(up.handler)))
    hosted.up = up
    return hosted


def expire(env):
    with env.repo.db.connect() as conn:
        conn.execute("UPDATE proxy_cache SET fetched='2000-01-01T00:00:00Z'")


NUPKG = "v3/flat/serilog/3.0.0/serilog.3.0.0.nupkg"


def test_v3_proxy(proxied):
    tc, up = proxied.tc, proxied.up
    base = "/nuget/nuget-org/"
    r = tc.get(base + "v3/flat/serilog/index.json")
    assert r.json()["versions"] == ["2.0.0", "3.0.0"] and r.headers["x-alloy-cache"] == "miss"
    assert not any("/reg/" in h for h in up.hits)  # a restore doesn't make Alloy read the big registration files
    assert tc.get(base + "v3/flat/serilog/index.json").headers["x-alloy-cache"] == "hit"
    d = tc.get(base + NUPKG)
    assert d.content == SERILOG and d.headers["x-alloy-cache"] == "miss"
    assert tc.get(base + NUPKG).headers["x-alloy-cache"] == "hit"
    assert tc.get(base + "v3/flat/serilog/3.0.0/serilog.nuspec").content == nuspec("Serilog", "3.0.0")
    leaves = tc.get(base + "v3/registration/serilog/index.json").json()["items"][0]["items"]
    assert [x["catalogEntry"]["listed"] for x in leaves] == [False, True]
    assert leaves[1]["packageContent"] == f"http://testserver{base}{NUPKG}"
    assert leaves[1]["catalogEntry"]["vulnerabilities"] == [{"severity": "2"}]
    assert "nuget.example" not in json.dumps(leaves)
    # the same upstream over V2
    assert found(tc.get(base + "v2/Packages()?$filter=Id eq 'serilog' and IsLatestVersion")) == [("Serilog", "3.0.0")]
    r = tc.get(base + "v2/Search()?searchTerm='log'&$filter=IsLatestVersion")
    assert found(r)[0] == ("Serilog", "3.0.0") and "1900-01-01" not in r.text
    assert tc.get(base + "v3/search?q=log&take=5").json()["totalHits"] == 40  # after the first search URL failed
    (v,) = tc.get(base + "v3/vulnerabilities/index.json").json()
    assert v["@name"] == "nuget-org-base" and tc.get(v["@id"]).json() == {"serilog": [{"severity": 2}]}
    assert tc.get(base + "v3/vulnerabilities/nuget-org/7.json").status_code == 404
    assert tc.get(base + "v3/flat/none/index.json").status_code == 404
    expire(proxied)
    up.down = True
    assert tc.get(base + "v3/flat/serilog/index.json").headers["x-alloy-cache"] == "stale"
    assert tc.get(base + NUPKG).content == SERILOG
    assert tc.get(base + "v3/flat/other/index.json").status_code == 502
    assert "<code>serilog</code>" in tc.get(base).text
    for d in ("packages/serilog", "nuspec/serilog", "meta", "flat"):
        for e in tc.get(f"/browse/nuget-org/{d}/?format=json").json()["entries"]:
            assert tc.get(e["url"]).status_code == 200, e


def test_v2_proxy(proxied):
    tc, up = proxied.tc, proxied.up
    base = "/nuget/chocolatey/"
    r = tc.get(base + "v2/FindPackagesById()?id='Git'")
    assert [v for _, v in found(r)] == ["1.0.0", "2.0.0", "2.1.0"]
    assert "choco.example" not in r.text and "files.example" not in r.text
    assert '<d:IsApproved m:type="Edm.Boolean">true</d:IsApproved>' in r.text  # what else the upstream says
    d = tc.get(base + "v2/package/git/2.1.0")
    assert d.content == SERILOG and d.headers["x-alloy-cache"] == "miss"
    assert tc.get(base + "v3/flat/git/2.1.0/git.2.1.0.nupkg").headers["x-alloy-cache"] == "hit"  # and over V3
    assert tc.get(base + "v3/flat/git/2.1.0/git.nuspec").content == nuspec("Serilog", "3.0.0")  # out of the package
    assert tc.get(base + "v3/flat/git/index.json").json()["versions"] == ["1.0.0", "2.0.0", "2.1.0"]
    assert [x["listed"] for x in tc.get(base + "v3/registration/git/index.json").json()["items"][0]["items"]] == [True, False, True]
    assert tc.get(base + "v2/package/git/9.0.0").status_code == 404
    assert found(tc.get(base + "v2/FindPackagesById()?id='nope'")) == []
    q = "searchTerm='it''s'&$filter=IsLatestVersion&$orderby=DownloadCount desc&$top=30&includePrerelease=false"
    assert found(tc.get(base + "v2/Search()?" + q)) == [("git", "2.1.0")]
    assert up.asked["searchTerm"] == "'it''s'" and up.asked["$orderby"] == "DownloadCount desc" and up.asked["$top"] == "30"
    assert tc.get(base + "v2/Search()/$count?searchTerm='git'").text == "41"
    assert tc.get(base + "v3/search?q=git").json()["data"][0]["version"] == "2.1.0"
    for up.count, total in (("47", 47), ("nonsense", 2)):
        assert tc.get(base + "v3/search?q=git&take=1").json()["totalHits"] == total
        assert tc.get(base + "v2/Search()/$count?searchTerm='git'").text == str(total)
    assert "<h2>Chocolatey" in tc.get(base).text and "<h2>Chocolatey" not in tc.get("/nuget/nuget-org/").text
    types = [x["@type"] for x in tc.get(base + "v3/index.json").json()["resources"]]
    assert "PackagePublish/2.0.0" not in types and "VulnerabilityInfo/6.7.0" not in types


def test_proxy_refuses_a_file_that_fails_its_hash(proxied):
    tc, up = proxied.tc, proxied.up
    up.files["Serilog"] = SERILOG[:-1] + b"X"
    with pytest.raises(ValueError, match="sha512"):  # the connection breaks: the client must not take it for whole
        tc.get("/nuget/nuget-org/" + NUPKG)
    up.files["Serilog"] = SERILOG
    r = tc.get("/nuget/nuget-org/" + NUPKG)
    assert r.headers["x-alloy-cache"] == "miss" and r.content == SERILOG


def test_proxy_redirects_big_files(proxied):
    r = proxied.tc.get("/nuget/nuget-org/v3/flat/serilog/4.0.0/serilog.4.0.0.nupkg", follow_redirects=False)
    assert r.status_code == 302 and r.headers["location"] == "https://nuget.example/flat/serilog/4.0.0/serilog.4.0.0.nupkg"


def test_group_first_member_wins(proxied):
    tc = proxied.tc
    push(proxied)
    base = "/nuget/both/"
    assert tc.get(base + "v3/flat/demo.tool/index.json").json()["versions"] == ["1.0.0"]
    assert tc.get(base + "v3/flat/demo.tool/99.0.0/demo.tool.99.0.0.nupkg").status_code == 404
    assert found(tc.get(base + "v2/FindPackagesById()?id='demo.tool'")) == [("Demo.Tool", "1.0.0")]
    assert tc.get(base + NUPKG).content == SERILOG
    assert tc.get(base + "v2/package/git/2.1.0").content == SERILOG
    s = tc.get(base + "v3/search?q=o").json()["data"]
    assert [(x["id"], x["version"]) for x in s] == [("Demo.Tool", "1.0.0"), ("Serilog", "3.0.0"), ("git", "2.1.0")]
    assert found(tc.get(base + "v2/Search()?searchTerm='o'&$filter=IsLatestVersion")) == \
        [("Demo.Tool", "1.0.0"), ("Serilog", "3.0.0"), ("git", "2.1.0")]
    assert push(proxied, version="2.0.0", repo="both").status_code == 400
    assert "nuget-org" in tc.get(base).text


def test_group_does_not_skip_a_member_it_cannot_ask(proxied):
    tc = proxied.tc
    push(proxied)
    private(proxied, "win")
    assert tc.get("/nuget/both/v3/index.json").status_code == 401
    assert tc.get("/nuget/both/v3/flat/demo.tool/index.json").status_code == 401
    a = basic(proxied.admin)
    assert tc.get("/nuget/both/v3/flat/demo.tool/index.json", headers=a).json()["versions"] == ["1.0.0"]
    assert "private members" in tc.get("/nuget/both/").text
    proxied.up.down = True
    assert tc.get("/nuget/both/v3/flat/git/index.json", headers=a).status_code == 502
    assert len(tc.get("/nuget/both/v3/search?q=", headers=a).json()["data"]) == 1  # a search shows what it can


def test_cli(hosted, capsys):
    from alloy.server import cli

    f = hosted.tmp / "p.nupkg"
    f.write_bytes(nupkg())
    conf = hosted.tmp / "alloy.toml"
    conf.write_text(f'[storage]\ndata_dir = "{hosted.cfg.data_dir}"\n[nuget]\nmax_file_bytes = 5\n')
    run = lambda *a: cli.main(["--config", str(conf), *a])
    run("nuget", "push", "win", str(f))
    run("nuget", "unlist", "win", "Demo.Tool", "1.0.0")
    run("nuget", "list", "win")
    assert "unlisted" in capsys.readouterr().out.splitlines()[-1]
    run("nuget", "unlist", "win", "Demo.Tool", "1.0.0", "--undo")
    run("nuget", "remove", "win", "Demo.Tool", "1.0.0")
    assert hosted.tc.get("/nuget/win/v3/flat/demo.tool/index.json").status_code == 404
    run("repo", "create", "choco", "--type", "proxy", "--format", "nuget", "--upstream", "https://choco.example/api/v2")
    assert re.search(r"choco source add -n=choco -s=\S+/nuget/choco/v2/", capsys.readouterr().out)
