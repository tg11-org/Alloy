"""The two NuGet protocols, as text: V3 (JSON) and V2 (Atom/OData) read into and written from package entries.

No I/O here. An entry is the plain dict nuget.entry_from_nuspec makes, plus `listed`, `published`, `size`, `hash` and
`algo`; from a V2 upstream also `src` (the download URL).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from urllib.parse import quote

ATOM = "http://www.w3.org/2005/Atom"
D = "http://schemas.microsoft.com/ado/2007/08/dataservices"
M = "http://schemas.microsoft.com/ado/2007/08/dataservices/metadata"
UNLISTED = "1900-01-01T00:00:00Z"  # how both protocols say "unlisted" to older clients
NO_DATE = "1970-01-01T00:00:00Z"   # listed, but the upstream didn't say since when

_L = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
VERSION_RE = re.compile(rf"([0-9]{{1,10}})(?:\.([0-9]{{1,10}}))?(?:\.([0-9]{{1,10}}))?(?:\.([0-9]{{1,10}}))?(?:-({_L}))?(?:\+({_L}))?")


class FeedError(ValueError):
    """Text that is not what it should be."""


# --- versions -------------------------------------------------------------------------------------

def _parts(version):
    return VERSION_RE.fullmatch(version) if isinstance(version, str) and len(version) <= 128 else None


def normalize(version) -> str | None:
    """'1.0' -> '1.0.0', '1.02.3.0' -> '1.2.3', '1.0.0+abc' -> '1.0.0'; None if it is no version. As NuGet does it."""
    m = _parts(version)
    if m is None:
        return None
    n = [int(x or 0) for x in m.groups()[:4]]
    return ".".join(str(x) for x in (n if n[3] else n[:3])) + (f"-{m[5]}" if m[5] else "")


def version_key(version: str) -> tuple:
    m = _parts(version)
    if m is None:
        return (), False, ()
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p.lower()) for p in (m[5] or "").split(".") if p)
    return tuple(int(x or 0) for x in m.groups()[:4]), not m[5], ids


def prerelease(version: str) -> bool:
    return "-" in version.partition("+")[0]


def semver2(version: str) -> bool:
    """Would a client from before SemVer 2 support (NuGet 4.3, Chocolatey 1) choke on it?"""
    core, plus, _ = version.partition("+")
    return bool(plus) or "." in core.partition("-")[2]


def latest(entries: list[dict]) -> dict:
    """The highest release, or the highest pre-release if there are only those."""
    return max(entries, key=lambda e: (not prerelease(e["version"]), version_key(e["version"])))


def flag(entries: list[dict]) -> list[dict]:
    """Marks one package's latest release (`latest`) and latest version of any kind (`abslatest`)."""
    live = [e for e in entries if e.get("listed", True)]
    stable = [e for e in live if not prerelease(e["version"])]
    top = max(live, key=lambda e: version_key(e["version"]), default=None)
    top_stable = max(stable, key=lambda e: version_key(e["version"]), default=None)
    for e in entries:
        e["latest"], e["abslatest"] = e is top_stable, e is top
    return entries


# --- XML ------------------------------------------------------------------------------------------

def parse_xml(body: bytes):
    """ElementTree without DTDs, so no entity tricks."""
    enc = "utf-16" if body[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    try:
        text = body.decode(enc)
    except UnicodeDecodeError:
        raise FeedError("not UTF-8 or UTF-16") from None
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise FeedError("it has a DTD")
    try:
        return ET.fromstring(text)
    except (ET.ParseError, ValueError, RecursionError) as e:
        raise FeedError(str(e)) from None


def local(el) -> str:
    return el.tag.rsplit("}", 1)[-1] if isinstance(el.tag, str) else ""


def text_of(el) -> str:
    return "" if el is None else "".join(el.itertext())


def esc(s) -> str:
    s = re.sub("[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]", "", str(s))
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("\r", "&#13;")


# --- V2 (Atom / OData) ----------------------------------------------------------------------------

STRINGS = {"Title": "title", "Authors": "authors", "Description": "description", "Summary": "summary", "Tags": "tags",
           "ProjectUrl": "projectUrl", "IconUrl": "iconUrl", "LicenseUrl": "licenseUrl", "ReleaseNotes": "releaseNotes",
           "Copyright": "copyright", "Language": "language", "MinClientVersion": "minClientVersion"}
STR, BOOL, DATE, LONG = "", "Edm.Boolean", "Edm.DateTime", "Edm.Int64"


def pack_deps(groups: list[dict]) -> str:
    """'id:range:framework|...', with '::framework' for a framework that needs nothing."""
    out = []
    for g in groups:
        out += [f"{d['id']}:{d['range']}:{g['tfm']}" if g["tfm"] else f"{d['id']}:{d['range']}" for d in g["deps"]]
        if not g["deps"] and g["tfm"]:
            out.append(f"::{g['tfm']}")
    return "|".join(out)


def unpack_deps(text: str) -> list[dict]:
    groups: dict[str, list] = {}
    for item in filter(None, text.split("|")):
        name, rng, tfm = (item.split(":", 2) + ["", ""])[:3]
        deps = groups.setdefault(tfm, [])
        if name:
            deps.append({"id": name, "range": rng})
    return [{"tfm": t, "deps": d} for t, d in groups.items()]


def props(e: dict) -> dict[str, tuple[str, object]]:
    """An entry's OData properties: name -> (type, value)."""
    v, when = e["version"], e.get("published") or NO_DATE
    listed = e.get("listed", True)
    out = {"Id": (STR, e["id"]), "Version": (STR, v), "NormalizedVersion": (STR, normalize(v) or v)}
    out |= {k: (STR, e.get(f) or "") for k, f in STRINGS.items()}
    out |= {
        "Dependencies": (STR, pack_deps(e.get("deps") or [])),
        "IsLatestVersion": (BOOL, bool(e.get("latest"))), "IsAbsoluteLatestVersion": (BOOL, bool(e.get("abslatest"))),
        "IsPrerelease": (BOOL, prerelease(v)), "RequireLicenseAcceptance": (BOOL, bool(e.get("requireLicenseAcceptance"))),
        "Created": (DATE, when), "LastUpdated": (DATE, when), "Published": (DATE, when if listed else UNLISTED),
        "DownloadCount": (LONG, e.get("downloads") or 0), "VersionDownloadCount": (LONG, e.get("version_downloads") or 0),
        "PackageSize": (LONG, e.get("size") or 0), "PackageHash": (STR, e.get("hash") or ""),
        "PackageHashAlgorithm": (STR, (e.get("algo") or "SHA512") if e.get("hash") else ""),
    }
    for k, (t, x) in (e.get("extra") or {}).items():
        out.setdefault(k, (t, x))
    return out


def odata_str(s: str) -> str:
    return "'" + s.replace("'", "''") + "'"


def write_entry(e: dict, base: str, top: bool = True) -> str:
    """One <entry>. base: the feed's own URL, without a slash at the end."""
    ps = props(e)
    href = esc(f"{base}/Packages(Id={odata_str(e['id'])},Version={odata_str(e['version'])})")
    ns = f' xmlns="{ATOM}" xmlns:d="{D}" xmlns:m="{M}" xml:base="{esc(base)}/"' if top else ""
    out = [f'<entry{ns}><id>{href}</id><category term="NuGetGallery.OData.V2FeedPackage" '
           'scheme="http://schemas.microsoft.com/ado/2007/08/dataservices/scheme" />'
           f'<link rel="edit" href="{href}" /><link rel="self" href="{href}" /><title type="text">{esc(e["id"])}</title>'
           f'<summary type="text">{esc(e.get("summary") or "")}</summary><updated>{esc(ps["LastUpdated"][1])}</updated>'
           f'<author><name>{esc(e.get("authors") or "")}</name></author><content type="application/zip" '
           f'src="{esc(base)}/package/{esc(quote(e["id"]))}/{esc(quote(normalize(e["version"]) or e["version"]))}" />'
           "<m:properties>"]
    for name, (kind, value) in ps.items():
        attr = f' m:type="{kind}"' if kind else ""
        if value is None or (value == "" and name != "Dependencies"):
            out.append(f'<d:{name}{attr} m:null="true" />')
        else:
            out.append(f"<d:{name}{attr}>{esc(str(value).lower() if isinstance(value, bool) else value)}</d:{name}>")
    out.append("</m:properties></entry>")
    return "".join(out)


XML_HEAD = '<?xml version="1.0" encoding="utf-8"?>\n'


def write_feed(entries: list[dict], base: str, title: str, updated: str, next_url: str | None = None,
               count: int | None = None) -> str:
    out = [XML_HEAD, f'<feed xmlns="{ATOM}" xmlns:d="{D}" xmlns:m="{M}" xml:base="{esc(base)}/">']
    if count is not None:
        out.append(f"<m:count>{count}</m:count>")
    out.append(f'<id>{esc(base)}/{title}</id><title type="text">{title}</title><updated>{updated}</updated>'
               f'<link rel="self" title="{title}" href="{esc(base)}/{title}" />')
    out += [write_entry(e, base, top=False) for e in entries]
    if next_url:
        out.append(f'<link rel="next" href="{esc(next_url)}" />')
    out.append("</feed>")
    return "".join(out)


KNOWN = set(STRINGS) | {"Id", "Version", "NormalizedVersion", "Dependencies", "IsLatestVersion", "IsAbsoluteLatestVersion",
                        "IsPrerelease", "RequireLicenseAcceptance", "Created", "LastUpdated", "Published",
                        "DownloadCount", "VersionDownloadCount", "PackageSize", "PackageHash", "PackageHashAlgorithm"}


def _int(s) -> int:
    try:
        return max(0, int(s))
    except (TypeError, ValueError):
        return 0


def read_v2(body: bytes) -> tuple[list[dict], str | None, int | None]:
    """(entries, next page's URL, total count) from a V2 feed."""
    root = parse_xml(body)
    if local(root) not in ("feed", "entry"):
        raise FeedError("not an Atom feed")
    entries, more, count = [], None, None
    for x in [root] if local(root) == "entry" else root:
        if local(x) == "link" and x.get("rel") == "next":
            more = x.get("href")
        elif local(x) == "count":
            count = _int(text_of(x))
        elif local(x) == "entry":
            entries.append(_read_entry(x))
    return entries, more, count


def _read_entry(x) -> dict:
    parts = {local(c): c for c in x}
    # Services put <m:properties> beside <content> (NuGet does) or inside it.
    ps = parts.get("properties")
    if ps is None and "content" in parts:
        ps = next((c for c in parts["content"] if local(c) == "properties"), None)
    if ps is None:
        raise FeedError("an entry without properties")
    p = {local(c): text_of(c) for c in ps}
    types = {local(c): c.get(f"{{{M}}}type") or "" for c in ps}
    version = p.get("Version", "")
    # Some feeds leave Id out of the properties: it is the entry's title.
    e = {"id": p.get("Id") or text_of(parts.get("title")), "version": version}
    if not e["id"] or normalize(version) is None:
        raise FeedError(f"an entry without an id and version: {e['id']!r} {version!r}")
    e |= {f: p.get(k, "") for k, f in STRINGS.items()}
    if not e["authors"]:
        e["authors"] = ", ".join(text_of(n) for a in x if local(a) == "author" for n in a if local(n) == "name")
    if not e["summary"]:
        e["summary"] = text_of(parts.get("summary"))
    published = p.get("Published") or ""
    e |= {"licenseExpression": "", "requireLicenseAcceptance": p.get("RequireLicenseAcceptance", "").lower() == "true",
          "deps": unpack_deps(p.get("Dependencies", "")), "types": [],
          "listed": not published.startswith("1900") and p.get("Listed", "").lower() != "false",
          "published": iso_z(p.get("Created") if published.startswith("1900") else published),
          "latest": p.get("IsLatestVersion", "").lower() == "true",
          "abslatest": p.get("IsAbsoluteLatestVersion", "").lower() == "true",
          "downloads": _int(p.get("DownloadCount")), "version_downloads": _int(p.get("VersionDownloadCount")),
          "size": _int(p.get("PackageSize")), "hash": p.get("PackageHash", "").strip(),
          "algo": p.get("PackageHashAlgorithm", ""), "src": parts["content"].get("src") if "content" in parts else None,
          # What else the upstream says, such as Chocolatey's moderation status, is passed on.
          "extra": {k: [types[k], v] for k, v in p.items() if k not in KNOWN and re.fullmatch(r"[A-Za-z]\w{0,63}", k, re.A)
                    and re.fullmatch(r"(Edm\.[A-Za-z0-9]+)?", types[k]) and v}}
    return e


def iso_z(when) -> str:
    """A feed's date (with an offset, or none, meaning UTC) as Alloy writes dates; '' stays ''."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", str(when or ""))
    return m[1] + "Z" if m else ""


def service_document(base: str) -> str:
    return (f'{XML_HEAD}<service xmlns="http://www.w3.org/2007/app" xmlns:atom="{ATOM}" xml:base="{esc(base)}/"><workspace>'
            '<atom:title type="text">Default</atom:title><collection href="Packages"><atom:title type="text">Packages'
            "</atom:title></collection></workspace></service>")


def metadata_document() -> str:
    """$metadata. Chocolatey 1 and nuget.exe 2 read it to learn that the feed has Search()."""
    sample = props({"id": "x", "version": "1.0.0"})
    fields = "".join(f'<Property Name="{n}" Type="{t or "Edm.String"}" Nullable="{"false" if t or n in ("Id", "Version") else "true"}" />'
                     for n, (t, _) in sample.items())

    def function(name: str, **params: str) -> str:
        ps = "".join(f'<Parameter Name="{k}" Type="{t}" Mode="In" />' for k, t in params.items())
        return (f'<FunctionImport Name="{name}" ReturnType="Collection(NuGetGallery.OData.V2FeedPackage)" '
                f'EntitySet="Packages" m:HttpMethod="GET">{ps}</FunctionImport>')

    edm = "http://schemas.microsoft.com/ado/2006/04/edm"
    return (f'{XML_HEAD}<edmx:Edmx Version="1.0" xmlns:edmx="http://schemas.microsoft.com/ado/2007/06/edmx"><edmx:DataServices '
            f'm:DataServiceVersion="2.0" m:MaxDataServiceVersion="2.0" xmlns:m="{M}"><Schema Namespace="NuGetGallery.OData" '
            f'xmlns="{edm}"><EntityType Name="V2FeedPackage" m:HasStream="true"><Key><PropertyRef Name="Id" /><PropertyRef '
            f'Name="Version" /></Key>{fields}</EntityType></Schema><Schema Namespace="NuGetGallery" xmlns="{edm}">'
            '<EntityContainer Name="V2FeedContext" m:IsDefaultEntityContainer="true"><EntitySet Name="Packages" '
            'EntityType="NuGetGallery.OData.V2FeedPackage" />'
            + function("Search", searchTerm="Edm.String", targetFramework="Edm.String", includePrerelease="Edm.Boolean",
                       semVerLevel="Edm.String")
            + function("FindPackagesById", id="Edm.String", semVerLevel="Edm.String")
            + "</EntityContainer></Schema></edmx:DataServices></edmx:Edmx>")


# --- OData $filter and $orderby -------------------------------------------------------------------

TOKEN = re.compile(r"\s*(?:(datetime'[^']*'|'(?:[^']|'')*')|(-?[0-9]+(?:\.[0-9]+)?[LlMm]?)|([A-Za-z_]\w*)|([(),]))", re.A)
FUNCTIONS = {
    "tolower": (1, str), "toupper": (1, str), "trim": (1, lambda a: str(a).strip()),
    "startswith": (2, lambda a, b: str(a).startswith(b)), "endswith": (2, lambda a, b: str(a).endswith(b)),
    "substringof": (2, lambda a, b: str(a) in str(b)), "contains": (2, lambda a, b: str(b) in str(a)),
    "indexof": (2, lambda a, b: str(a).find(b)), "length": (1, lambda a: len(str(a))),
    "concat": (2, lambda a, b: f"{a}{b}"),
}
COMPARE = {"eq": lambda a, b: a == b, "ne": lambda a, b: a != b, "gt": lambda a, b: a > b, "ge": lambda a, b: a >= b,
           "lt": lambda a, b: a < b, "le": lambda a, b: a <= b}
MAX_FILTER = 16_000
MAX_DEPTH = 60


def parse_filter(text: str) -> tuple:
    """A syntax tree of an OData filter: ('or'|'and', a, b), ('not', a), ('cmp', op, a, b), ('call', name, args),
    ('field', name), ('value', x)."""
    if len(text) > MAX_FILTER:
        raise FeedError("the $filter is too long")
    tokens, at = [], 0
    text = text.rstrip()
    while at < len(text):
        m = TOKEN.match(text, at)
        if m is None:
            raise FeedError(f"can't read the $filter at {text[at:at + 20]!r}")
        tokens.append((m.lastindex, m[m.lastindex]))
        at = m.end()
    pos, depth = 0, 0

    def peek() -> str:
        return tokens[pos][1] if pos < len(tokens) else ""

    def word() -> str:
        return tokens[pos][1].lower() if pos < len(tokens) and tokens[pos][0] == 3 else ""

    def take(want: str | None = None) -> tuple:
        nonlocal pos
        if pos >= len(tokens) or (want is not None and tokens[pos][1] != want):
            raise FeedError(f"the $filter needs {want or 'more'!r} after {' '.join(t for _, t in tokens[max(0, pos - 3):pos])!r}")
        pos += 1
        return tokens[pos - 1]

    def chain(op: str, inner):
        items = [inner()]
        while word() == op:
            take()
            items.append(inner())
        return items[0] if len(items) == 1 else (op, items)

    def either():
        nonlocal depth
        depth += 1
        if depth > MAX_DEPTH:
            raise FeedError("the $filter is nested too deeply")
        out = chain("or", lambda: chain("and", negation))
        depth -= 1
        return out

    def negation():
        n = 0
        while word() == "not":
            take()
            n += 1
        out = comparison()
        return ("not", out) if n % 2 else out

    def comparison():
        a = primary()
        if word() in COMPARE:
            op = take()[1].lower()
            return ("cmp", op, a, primary())
        return a

    def primary():
        kind, tok = take()
        if tok == "(":
            out = either()
            take(")")
            return out
        if kind == 1:
            is_date = tok.startswith("datetime")
            s = tok[tok.index("'") + 1:-1].replace("''", "'")
            return ("value", iso_z(s) if is_date else s)
        if kind == 2:
            return ("value", float(tok.rstrip("LlMm")))
        if kind == 3:
            low = tok.lower()
            if low in ("true", "false", "null"):
                return ("value", {"true": True, "false": False, "null": None}[low])
            if peek() == "(":
                if low not in FUNCTIONS:
                    raise FeedError(f"the $filter uses {tok}(), which Alloy doesn't have")
                take("(")
                args = [either()]
                while peek() == ",":
                    take()
                    args.append(either())
                take(")")
                if len(args) != FUNCTIONS[low][0]:
                    raise FeedError(f"{tok}() takes {FUNCTIONS[low][0]} argument(s)")
                return ("call", low, args)
            return ("field", tok)
        raise FeedError(f"unexpected {tok!r} in the $filter")

    out = either()
    if pos < len(tokens):
        raise FeedError(f"unexpected {peek()!r} in the $filter")
    return out


def evaluate(node: tuple, ps: dict):
    """The value of a filter for one entry's properties. Text compares without case, as it does on nuget.org."""
    kind = node[0]
    if kind in ("or", "and"):
        return (any if kind == "or" else all)(evaluate(n, ps) for n in node[1])
    if kind == "not":
        return not evaluate(node[1], ps)
    if kind == "value":
        x = node[1]
    elif kind == "field":
        x = ps[node[1]][1] if node[1] in ps else None
        x = None if x == "" else x
    elif kind == "call":
        args = [evaluate(n, ps) for n in node[2]]
        x = FUNCTIONS[node[1]][1](*("" if a is None else str(a) for a in args))
    else:
        a, b = evaluate(node[2], ps), evaluate(node[3], ps)
        try:
            return COMPARE[node[1]](a, b)
        except TypeError:  # null, or a number against text
            return False
    return x.lower() if isinstance(x, str) else x


def filter_ids(node: tuple) -> set[str] | None:
    """The package ids (lower case) a filter is limited to, None if it isn't."""
    if node[0] == "cmp" and node[1] == "eq":
        for a, b in ((node[2], node[3]), (node[3], node[2])):
            if a[0] == "call" and a[1] in ("tolower", "toupper"):
                a = a[2][0]
            if a == ("field", "Id") and b[0] == "value" and isinstance(b[1], str):
                return {b[1].lower()}
    if node[0] == "and":
        return next((ids for ids in map(filter_ids, node[1]) if ids is not None), None)
    if node[0] == "or":
        found = [filter_ids(n) for n in node[1]]
        return None if None in found else set().union(*found)
    return None


def filter_term(node: tuple) -> str:
    """Something to search a V3 upstream for when a filter has no exact id: text the Id must start with or contain."""
    if node[0] == "call" and node[1] in ("startswith", "substringof", "contains"):
        texts = [a[1] for a in node[2] if a[0] == "value" and isinstance(a[1], str)]
        return texts[0] if texts else ""
    if node[0] in ("and", "or"):
        return next((t for t in map(filter_term, node[1]) if t), "")
    return ""


def order(entries: list[dict], orderby: str) -> list[dict]:
    """$orderby over known properties; anything else in it is ignored."""
    out = list(entries)
    for part in reversed(orderby[:500].split(",")):
        name, _, way = part.strip().partition(" ")
        if name not in KNOWN:
            continue

        def key(e):
            if name == "Version":
                return version_key(e["version"])
            v = props(e)[name][1]
            return v.lower() if isinstance(v, str) else v

        out.sort(key=key, reverse=way.strip().lower() == "desc")
    return out


# --- V3 (JSON) ------------------------------------------------------------------------------------

def _s(x) -> str:
    return x if isinstance(x, str) else ""


def _joined(x, sep: str) -> str:
    return sep.join(str(y) for y in x if y) if isinstance(x, list) else _s(x)


def entry_from_v3(leaf: dict) -> dict:
    """From a registration leaf (or a search result, which has most of the same fields)."""
    c = leaf.get("catalogEntry", leaf)
    if not isinstance(c, dict) or not _s(c.get("id")) or normalize(c.get("version")) is None:
        raise FeedError("a version without its catalog entry")
    groups = []
    for g in c.get("dependencyGroups") or []:
        groups.append({"tfm": _s(g.get("targetFramework")),
                       "deps": [{"id": str(d["id"]), "range": _s(d.get("range"))} for d in g.get("dependencies") or []]})
    published = _s(c.get("published"))
    e = {"id": c["id"], "version": c["version"], "authors": _joined(c.get("authors"), ", "), "tags": _joined(c.get("tags"), " "),
         "requireLicenseAcceptance": bool(c.get("requireLicenseAcceptance")), "deps": groups, "types": [], "extra": {},
         "listed": c.get("listed", not published.startswith("1900")) is not False,
         "published": "" if published.startswith("1900") else iso_z(published),
         "hash": _s(c.get("packageHash")), "algo": _s(c.get("packageHashAlgorithm")), "size": _int(c.get("packageSize"))}
    e |= {k: _s(c.get(k)) for k in ("title", "description", "summary", "projectUrl", "iconUrl", "licenseUrl",
                                    "licenseExpression", "minClientVersion", "language", "releaseNotes", "copyright")}
    e |= {k: c[k] for k in ("deprecation", "vulnerabilities") if c.get(k)}  # what `dotnet list package` reports
    return e


def hit_from_v3(x: dict) -> dict:
    e = entry_from_v3(x)
    e["listed"], e["downloads"] = True, _int(x.get("totalDownloads"))
    e["types"] = [str(t["name"]) for t in x.get("packageTypes") or [] if t.get("name")]
    e["all"] = [[v["version"], _int(v.get("downloads"))] for v in x.get("versions") or []]
    e["latest"], e["abslatest"] = not prerelease(e["version"]), True
    return e


def service_index(base: str, push: bool, vulnerabilities: bool) -> dict:
    """base: https://.../nuget/<repo>"""
    v3 = f"{base}/v3"
    res = [(f"{v3}/flat/", "PackageBaseAddress/3.0.0"), (f"{base}/v2/", "LegacyGallery/2.0.0")]
    res += [(f"{v3}/registration/", f"RegistrationsBaseUrl{v}") for v in
            ("", "/3.0.0-beta", "/3.0.0-rc", "/3.4.0", "/3.6.0", "/Versioned")]
    for v in ("", "/3.0.0-beta", "/3.0.0-rc", "/3.5.0"):
        res += [(f"{v3}/search", f"SearchQueryService{v}"), (f"{v3}/autocomplete", f"SearchAutocompleteService{v}")]
    if push:
        res.append((f"{base}/v2/package", "PackagePublish/2.0.0"))
    if vulnerabilities:
        res.append((f"{v3}/vulnerabilities/index.json", "VulnerabilityInfo/6.7.0"))
    return {"version": "3.0.0", "resources": [{"@id": u, "@type": t} for u, t in res]}


def _urls(base: str, e: dict) -> tuple[str, str, str]:
    """(registration index, this version's leaf, its .nupkg)"""
    low, v = e["id"].lower(), quote((normalize(e["version"]) or e["version"]).lower())
    return (f"{base}/v3/registration/{low}/index.json", f"{base}/v3/registration/{low}/{v}.json",
            f"{base}/v3/flat/{low}/{v}/{low}.{v}.nupkg")


def leaf(base: str, e: dict) -> dict:
    index, me, nupkg = _urls(base, e)
    listed = e.get("listed", True)
    published = (e.get("published") or NO_DATE) if listed else UNLISTED
    c = {"@id": f"{me}#catalogEntry", "@type": "PackageDetails", "id": e["id"], "version": e["version"],
         "authors": e.get("authors") or "", "tags": (e.get("tags") or "").split(), "listed": listed,
         "published": published, "packageContent": nupkg,
         "requireLicenseAcceptance": bool(e.get("requireLicenseAcceptance"))}
    c |= {k: e.get(k) or "" for k in ("title", "description", "summary", "projectUrl", "iconUrl", "licenseUrl",
                                      "licenseExpression", "minClientVersion", "language")}
    c["dependencyGroups"] = [
        {"@type": "PackageDependencyGroup", **({"targetFramework": g["tfm"]} if g["tfm"] else {}),
         "dependencies": [{"@type": "PackageDependency", "id": d["id"], "range": d["range"],
                           "registration": f"{base}/v3/registration/{quote(d['id'].lower())}/index.json"} for d in g["deps"]]}
        for g in e.get("deps") or []]
    if e.get("hash"):
        c |= {"packageHash": e["hash"], "packageHashAlgorithm": e.get("algo") or "SHA512", "packageSize": e.get("size") or 0}
    c |= {k: e[k] for k in ("deprecation", "vulnerabilities") if e.get(k)}
    return {"@id": me, "@type": "Package", "catalogEntry": c, "listed": listed, "published": published,
            "packageContent": nupkg, "registration": index}


def registration(base: str, entries: list[dict]) -> dict:
    """The registration index: one page holding every version."""
    index = _urls(base, entries[0])[0]
    lower, upper = normalize(entries[0]["version"]), normalize(entries[-1]["version"])
    return {"@id": index, "@type": ["catalog:CatalogRoot", "PackageRegistration", "catalog:Permalink"], "count": 1,
            "items": [{"@id": f"{index}#page/{lower}/{upper}", "@type": "catalog:CatalogPage", "count": len(entries),
                       "lower": lower, "upper": upper, "parent": index, "items": [leaf(base, e) for e in entries]}]}


def search_result(base: str, e: dict) -> dict:
    index = _urls(base, e)[0]
    versions = e.get("all") or [[e["version"], e.get("downloads") or 0]]
    return {"@id": index, "@type": "Package", "registration": index, "id": e["id"], "version": e["version"],
            **{k: e.get(k) or "" for k in ("description", "summary", "title", "iconUrl", "licenseUrl", "projectUrl")},
            "tags": (e.get("tags") or "").split(), "authors": [a.strip() for a in (e.get("authors") or "").split(",") if a.strip()],
            "totalDownloads": e.get("downloads") or 0, "verified": False,
            "packageTypes": [{"name": t} for t in e.get("types") or ["Dependency"]],
            "versions": [{"version": v, "downloads": n, "@id": _urls(base, {"id": e["id"], "version": v})[1]}
                         for v, n in versions]}


# --- search over hosted packages ------------------------------------------------------------------

def matches(e: dict, text: str) -> bool:
    """Every word somewhere in the id, title, description or tags; `id:x` and `tag:x` look there only."""
    for word in text.lower().split():
        where, _, what = word.partition(":")
        if what and where in ("id", "packageid"):
            ok = what in e["id"].lower()
        elif what and where in ("tag", "tags"):
            ok = what in e["tags"].lower().split()
        else:
            ok = any(word in (e.get(k) or "").lower() for k in ("id", "title", "description", "summary", "tags"))
        if not ok:
            return False
    return True
