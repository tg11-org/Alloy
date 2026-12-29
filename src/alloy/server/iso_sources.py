"""Where Linux distributions publish their install images, and which one is newest (for alloy.server.iso).

Each source lists a distribution's images with the SHA-256 the distribution publishes, newest version first. "Newest"
is decided by version number, never by the order of a list: Ubuntu's SHA256SUMS starts with the oldest point release,
and keeps naming ones that can't be downloaded any more. Pre-releases are left out.

A source only reads small text files, through the `get` it is given: `await get(url)` is the text, or None if the
upstream has no such file.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from urllib.parse import urlsplit

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_RE = re.compile(r"^\d+(\.\d+){0,4}$")
ARCH_ALIASES = {"x86_64": "amd64", "x64": "amd64", "64bit": "amd64", "aarch64": "arm64"}
MAX_SERIES = 6  # how many release directories are searched for the newest image


@dataclass(frozen=True)
class Image:
    distro: str
    edition: str
    arch: str
    version: str
    file: str
    url: str
    sha256: str


def vkey(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in version.split("."))


def in_release(version: str, release: str | None) -> bool:
    """Does `version` belong to `release`? 24.04.5.1 belongs to 24.04 and to 24.04.5, not to 24.0."""
    return not release or version == release or version.startswith(release + ".")


def sums(text: str) -> dict[str, str]:
    """file name -> SHA-256 from the output of sha256sum ("<hash>  name" or "<hash> *name")."""
    out = {}
    for line in text.splitlines():
        h, _, name = line.strip().partition(" ")
        name = name.strip().lstrip("*").removeprefix("./")
        if SHA256_RE.match(h.lower()) and name:
            out[name] = h.lower()
    return out


def dirs(html: str) -> list[str]:
    """Version-numbered directories in a web server's directory listing, newest first."""
    found = {m for m in re.findall(r'href="(?:\./)?([0-9.]+)/"', html) if VERSION_RE.match(m)}
    return sorted(found, key=vkey, reverse=True)


class Source:
    name = ""
    title = ""
    upstreams: dict[str, str] = {}      # mirror name (for a repository's `mirrors`) -> base URL
    editions: dict[str, str] = {}       # edition -> what it is, the default first
    arches: tuple[str, ...] = ("amd64",)
    release_help = ""                   # what ?release= takes
    file_re: re.Pattern = re.compile(r"(?!)")  # groups: version, edition and arch where the name has them

    def parse(self, file: str) -> tuple[str, str, str] | None:
        """(edition, arch, version) of a file name, None if it isn't one of this distribution's images."""
        m = self.file_re.fullmatch(file)
        if not m:
            return None
        g = m.groupdict()
        arch = g.get("arch") or "amd64"
        edition = g.get("edition") or next(iter(self.editions))
        return edition, ARCH_ALIASES.get(arch, arch), g["version"]

    def pick(self, base: str, text: str, edition: str, arch: str, release: str | None) -> list[Image]:
        """The matching images in a checksum file that lives in the directory `base`, newest first."""
        out = []
        for file, digest in sums(text).items():
            p = self.parse(file)
            if p and p[:2] == (edition, arch) and in_release(p[2], release):
                out.append(Image(self.name, edition, arch, p[2], file, f"{base}/{file}", digest))
        return sorted(out, key=lambda i: vkey(i.version), reverse=True)

    async def images(self, get, up: dict[str, str], edition: str, arch: str, release: str | None):
        """Async generator of images, newest first. up: the base URLs to use, by mirror name."""
        raise NotImplementedError
        yield  # pragma: no cover


class Ubuntu(Source):
    name, title = "ubuntu", "Ubuntu"
    upstreams = {"ubuntu": "https://releases.ubuntu.com", "ubuntu-ports": "https://cdimage.ubuntu.com/releases"}
    editions = {"desktop": "Desktop", "server": "Server"}
    arches = ("amd64", "arm64")
    release_help = "24.04, or lts for the newest long-term release"
    file_re = re.compile(r"ubuntu-(?P<version>\d+\.\d+(?:\.\d+){0,2})-(?P<edition>desktop|live-server)-(?P<arch>amd64|arm64)\.iso")

    def parse(self, file):
        p = super().parse(file)
        return p and ("server" if p[0] == "live-server" else p[0], *p[1:])

    async def images(self, get, up, edition, arch, release):
        ports = arch != "amd64"
        root = up["ubuntu-ports" if ports else "ubuntu"]
        if release and release != "lts":
            series, want = [".".join(release.split(".")[:2])], release
        else:
            series, want = [d for d in dirs(await get(root + "/") or "") if re.fullmatch(r"\d\d\.\d\d", d)], None
            if release == "lts":
                series = [s for s in series if s.endswith(".04") and int(s[:2]) % 2 == 0]
        for s in series[:MAX_SERIES]:  # the newest may only have a beta or nothing yet
            base = f"{root}/{s}/release" if ports else f"{root}/{s}"
            for i in self.pick(base, await get(base + "/SHA256SUMS") or "", edition, arch, want):
                yield i


class Debian(Source):
    name, title = "debian", "Debian"
    upstreams = {"debian": "https://cdimage.debian.org/debian-cd"}
    editions = {"netinst": "Small installer (downloads the rest)"}
    arches = ("amd64", "arm64")
    file_re = re.compile(r"debian-(?P<version>\d+(?:\.\d+){1,2})-(?P<arch>amd64|arm64)-(?P<edition>netinst)\.iso")

    async def images(self, get, up, edition, arch, release):
        base = f"{up['debian']}/current/{arch}/iso-cd"
        for i in self.pick(base, await get(base + "/SHA256SUMS") or "", edition, arch, release):
            yield i


class Fedora(Source):
    name, title = "fedora", "Fedora"
    # A JSON list of every image of the supported releases; the images come from the mirror it links to.
    upstreams = {"fedora": "https://fedoraproject.org"}
    editions = {"workstation": "Workstation (live)", "server": "Server (DVD)", "server-netinst": "Server (network installer)"}
    arches = ("amd64", "arm64")
    release_help = "a version number"
    # Fedora-Workstation-Live-43-1.6.x86_64.iso, Fedora-Workstation-Live-x86_64-42-1.1.iso, Fedora-Server-dvd-x86_64-43-1.6.iso
    file_re = re.compile(r"Fedora-(?P<edition>Workstation-Live|Server-dvd|Server-netinst)-(?:(?P<arch1>x86_64|aarch64)-)?"
                         r"(?P<version>\d+)-[0-9.]*[0-9](?:\.(?P<arch2>x86_64|aarch64))?\.iso")
    NAMES = {"Workstation-Live": "workstation", "Server-dvd": "server", "Server-netinst": "server-netinst"}

    def parse(self, file):
        m = self.file_re.fullmatch(file)
        arch = m and (m["arch1"] or m["arch2"])
        return (self.NAMES[m["edition"]], ARCH_ALIASES[arch], m["version"]) if arch else None

    async def images(self, get, up, edition, arch, release):
        try:
            entries = json.loads(await get(up["fedora"] + "/releases.json") or "[]")
        except ValueError:
            entries = []
        found = {}
        for e in entries if isinstance(entries, list) else []:
            link, digest = (str(e.get("link") or ""), str(e.get("sha256") or "").lower()) if isinstance(e, dict) else ("", "")
            file = link.rsplit("/", 1)[-1]
            p = self.parse(file)
            # "45 Beta" lists the same kind of file name as 45, so the entry's own version decides.
            if (p and p[:2] == (edition, arch) and str(e.get("version")) == p[2] and in_release(p[2], release)
                    and SHA256_RE.match(digest) and urlsplit(link).scheme in ("http", "https")):
                found[file] = Image(self.name, edition, arch, p[2], file, link, digest)
        for i in sorted(found.values(), key=lambda i: vkey(i.version), reverse=True):
            yield i


class Arch(Source):
    name, title = "arch", "Arch Linux"
    upstreams = {"arch": "https://geo.mirror.pkgbuild.com/iso"}
    editions = {"base": "Install image"}
    file_re = re.compile(r"archlinux-(?P<version>\d{4}\.\d\d\.\d\d)-(?P<arch>x86_64)\.iso")

    async def images(self, get, up, edition, arch, release):
        base = up["arch"] + "/latest"
        for i in self.pick(base, await get(base + "/sha256sums.txt") or "", edition, arch, release):
            yield i


class Mint(Source):
    name, title = "mint", "Linux Mint"
    upstreams = {"mint": "https://mirrors.edge.kernel.org/linuxmint/stable"}
    editions = {"cinnamon": "Cinnamon", "mate": "MATE", "xfce": "Xfce"}
    release_help = "a version number, such as 22.3"
    file_re = re.compile(r"linuxmint-(?P<version>\d+(?:\.\d+)?)-(?P<edition>cinnamon|mate|xfce)-(?P<arch>64bit)\.iso")

    async def images(self, get, up, edition, arch, release):
        versions = [release] if release else dirs(await get(up["mint"] + "/") or "")
        for v in versions[:MAX_SERIES]:
            base = f"{up['mint']}/{v}"
            for i in self.pick(base, await get(base + "/sha256sum.txt") or "", edition, arch, None):
                yield i


class Alpine(Source):
    name, title = "alpine", "Alpine Linux"
    upstreams = {"alpine": "https://dl-cdn.alpinelinux.org/alpine"}
    editions = {"standard": "Standard", "virt": "Virtual machines", "extended": "Extended"}
    arches = ("amd64", "arm64")
    release_help = "a branch, such as 3.24"
    file_re = re.compile(r"alpine-(?P<edition>standard|virt|extended)-(?P<version>\d+\.\d+\.\d+)-(?P<arch>x86_64|aarch64)\.iso")

    async def images(self, get, up, edition, arch, release):
        theirs = {"amd64": "x86_64", "arm64": "aarch64"}[arch]
        branch = "v" + ".".join(release.split(".")[:2]) if release else "latest-stable"
        text = await get(f"{up['alpine']}/{branch}/releases/{theirs}/latest-releases.yaml") or ""
        out = []
        for entry in re.split(r"(?m)^-\s*$", text):  # a flat list of "key: value" blocks
            f = dict(re.findall(r"(?m)^  (file|branch|sha256): *(\S+)\s*$", entry))
            p = self.parse(f.get("file", ""))
            if (p and p[:2] == (edition, arch) and in_release(p[2], release) and SHA256_RE.match(f.get("sha256", ""))
                    and re.fullmatch(r"v\d+\.\d+", f.get("branch", ""))):
                url = f"{up['alpine']}/{f['branch']}/releases/{theirs}/{f['file']}"
                out.append(Image(self.name, edition, arch, p[2], f["file"], url, f["sha256"]))
        for i in sorted(out, key=lambda i: vkey(i.version), reverse=True):
            yield i


SOURCES: dict[str, Source] = {s.name: s for s in (Ubuntu(), Debian(), Fedora(), Arch(), Mint(), Alpine())}
MIRRORS: dict[str, str] = {k: v for s in SOURCES.values() for k, v in s.upstreams.items()}
