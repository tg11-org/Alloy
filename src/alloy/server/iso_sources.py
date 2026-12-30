"""Where Linux distributions publish their install images, and which one is newest (for alloy.server.iso).

Each source lists a distribution's images with the SHA-256 the distribution publishes, newest version first. "Newest"
is decided by version number, never by the order of a list: Ubuntu's SHA256SUMS starts with the oldest point release,
and keeps naming ones that can't be downloaded any more. Pre-releases are left out.

A source only reads small text files, through the `get` it is given: `await get(url)` is the text, or None if the
upstream has no such file. `await get(url, signature_url)` is a Listing instead: the text, and which of the distribution's
keys signed it. The two URLs are the same for a file that carries its own signature.

Every distribution here signs, in one of two ways. Most sign the list of checksums (`signs = "checksums"`), so the image is
known to be theirs before a byte of it is fetched. Arch and Alpine sign each image itself (`signs = "image"`), which can only
be checked once the image is here; alloy.server.iso does that before it sends the last piece.

The keys are in iso_keys/, as the distributions publish them. What counts are the full fingerprints in `signers` below: a
key in a file that isn't named here is never used. Each was compared with the page or package named next to it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, replace
from functools import cached_property
from pathlib import Path
from urllib.parse import urlsplit

from .pgp_verify import load_keys

SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_RE = re.compile(r"^\d+(\.\d+){0,4}$")
ARCH_ALIASES = {"x86_64": "amd64", "x64": "amd64", "64bit": "amd64", "aarch64": "arm64"}
KEYS = Path(__file__).with_name("iso_keys")
MAX_SERIES = 6  # how many release directories are searched for the newest image


@dataclass(frozen=True)
class Problem:
    """Why something couldn't be verified."""
    why: str
    forged: bool = False  # there is a signature by the right key, and it doesn't match: never use the file


@dataclass(frozen=True)
class Listing:
    """A checksum file: only its signed part, if it is signed."""
    text: str = ""
    signer: str | None = None
    problem: Problem | None = None


@dataclass(frozen=True)
class Image:
    distro: str
    edition: str
    arch: str
    version: str
    file: str
    url: str
    sha256: str
    signer: str | None = None      # fingerprint of the distribution's key that signed this sha256
    problem: Problem | None = None  # why it has none, although this distribution signs its checksums
    sig_url: str | None = None     # a signature over the image itself, for distributions that do it that way


def vkey(version: str) -> tuple[int, ...]:
    return tuple(int(x) for x in version.split("."))


def in_release(version: str, release: str | None) -> bool:
    """Does `version` belong to `release`? 24.04.5.1 belongs to 24.04 and to 24.04.5, not to 24.0."""
    return not release or version == release or version.startswith(release + ".")


def sums(text: str) -> dict[str, str]:
    """file name -> SHA-256 from the output of sha256sum ("<hash>  name", "<hash> *name" or "SHA256 (name) = <hash>")."""
    out = {}
    for line in text.splitlines():
        if m := re.fullmatch(r"SHA256 \((\S+)\) = ([0-9a-f]{64})", line.strip()):
            out[m[1]] = m[2]
            continue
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
    signs = "checksums"                 # or "image"
    signers: dict[str, str] = {}        # fingerprint -> whose key it is
    file_re: re.Pattern = re.compile(r"(?!)")  # groups: version, edition and arch where the name has them

    @cached_property
    def keys(self) -> dict[str, object]:
        return load_keys((KEYS / f"{self.name}.asc").read_text("ascii"), self.signers)

    def parse(self, file: str) -> tuple[str, str, str] | None:
        """(edition, arch, version) of a file name, None if it isn't one of this distribution's images."""
        m = self.file_re.fullmatch(file)
        if not m:
            return None
        g = m.groupdict()
        arch = g.get("arch") or "amd64"
        edition = g.get("edition") or next(iter(self.editions))
        return edition, ARCH_ALIASES.get(arch, arch), g["version"]

    def pick(self, base: str, listing: Listing | None, edition: str, arch: str, release: str | None) -> list[Image]:
        """The matching images in a checksum file that lives in the directory `base`, newest first."""
        out, listing = [], listing or Listing()
        for file, digest in sums(listing.text).items():
            p = self.parse(file)
            if p and p[:2] == (edition, arch) and in_release(p[2], release):
                out.append(Image(self.name, edition, arch, p[2], file, f"{base}/{file}", digest, listing.signer,
                                 listing.problem))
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

    # https://ubuntu.com/tutorials/how-to-verify-ubuntu, and the package ubuntu-keyring
    signers = {"843938DF228D22F7B3742BC0D94AA3F0EFE21092": "Ubuntu CD Image Automatic Signing Key (2012)"}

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
            for i in self.pick(base, await get(base + "/SHA256SUMS", base + "/SHA256SUMS.gpg"), edition, arch, want):
                yield i


class Debian(Source):
    name, title = "debian", "Debian"
    upstreams = {"debian": "https://cdimage.debian.org/debian-cd"}
    editions = {"netinst": "Small installer (downloads the rest)"}
    arches = ("amd64", "arm64")
    file_re = re.compile(r"debian-(?P<version>\d+(?:\.\d+){1,2})-(?P<arch>amd64|arm64)-(?P<edition>netinst)\.iso")

    # https://www.debian.org/CD/verify, and the package debian-keyring (debian-role-keys.gpg)
    signers = {"DF9B9C49EAA9298432589D76DA87E80D6294BE9B": "Debian CD signing key"}

    async def images(self, get, up, edition, arch, release):
        base = f"{up['debian']}/current/{arch}/iso-cd"
        for i in self.pick(base, await get(base + "/SHA256SUMS", base + "/SHA256SUMS.sign"), edition, arch, release):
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
                         r"(?P<version>\d+)-(?P<compose>[0-9.]*[0-9])(?:\.(?P<arch2>x86_64|aarch64))?\.iso")
    NAMES = {"Workstation-Live": "workstation", "Server-dvd": "server", "Server-netinst": "server-netinst"}
    # https://fedoraproject.org/fedora.gpg, linked from https://fedoraproject.org/security/. Fedora has a new key for every
    # release and publishes it about a year ahead: add the next one here and in iso_keys/fedora.asc.
    signers = {"C6E7F081CF80E13146676E88829B606631645531": "Fedora (43)",
               "36F612DCF27F7D1A48A835E4DBFCF71C6D9F90A6": "Fedora (44)",
               "4F50A6114CD5C6976A7F1179655A4B02F577861E": "Fedora (45)",
               "D924B10D3E810DABDD8B56B596E7E91491211FCE": "Fedora (46)"}

    def parse(self, file):
        m = self.file_re.fullmatch(file)
        arch = m and (m["arch1"] or m["arch2"])
        return (self.NAMES[m["edition"]], ARCH_ALIASES[arch], m["version"]) if arch else None

    def checksum_url(self, link: str) -> str:
        """The signed list next to an image: .../Fedora-Server-45-1.4-x86_64-CHECKSUM."""
        base, _, file = link.rpartition("/")
        m = self.file_re.fullmatch(file)
        return (f"{base}/Fedora-{m['edition'].partition('-')[0]}-{m['version']}-{m['compose']}-"
                f"{m['arch1'] or m['arch2']}-CHECKSUM")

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
            url = self.checksum_url(i.url)
            listing = await get(url, url)  # the JSON list isn't signed, so its hash only counts without this one
            signed = sums(listing.text).get(i.file) if listing else None
            if listing is None:
                yield replace(i, problem=Problem("Fedora's signed list of checksums is missing"))
            elif signed is None:
                yield replace(i, problem=listing.problem or Problem("Fedora's signed list of checksums doesn't name it"))
            else:
                yield replace(i, sha256=signed, signer=listing.signer, problem=listing.problem)


class Arch(Source):
    name, title = "arch", "Arch Linux"
    upstreams = {"arch": "https://geo.mirror.pkgbuild.com/iso"}
    editions = {"base": "Install image"}
    file_re = re.compile(r"archlinux-(?P<version>\d{4}\.\d\d\.\d\d)-(?P<arch>x86_64)\.iso")

    signs = "image"
    # https://archlinux.org/download/, and the package archlinux-keyring
    signers = {"3E80CA1A8B89F69CBA57D98A76A5EF9054449A5C": "Pierre Schmitz"}

    async def images(self, get, up, edition, arch, release):
        base = up["arch"] + "/latest"
        for i in self.pick(base, Listing(await get(base + "/sha256sums.txt") or ""), edition, arch, release):
            yield replace(i, sig_url=i.url + ".sig")


class Mint(Source):
    name, title = "mint", "Linux Mint"
    upstreams = {"mint": "https://mirrors.edge.kernel.org/linuxmint/stable"}
    editions = {"cinnamon": "Cinnamon", "mate": "MATE", "xfce": "Xfce"}
    release_help = "a version number, such as 22.3"
    file_re = re.compile(r"linuxmint-(?P<version>\d+(?:\.\d+)?)-(?P<edition>cinnamon|mate|xfce)-(?P<arch>64bit)\.iso")

    # https://linuxmint-installation-guide.readthedocs.io/en/latest/verify.html
    signers = {"27DEB15644C6B3CF3BD7D291300F846BA25BAE09": "Linux Mint ISO Signing Key"}

    async def images(self, get, up, edition, arch, release):
        versions = [release] if release else dirs(await get(up["mint"] + "/") or "")
        for v in versions[:MAX_SERIES]:
            base = f"{up['mint']}/{v}"
            for i in self.pick(base, await get(base + "/sha256sum.txt", base + "/sha256sum.txt.gpg"), edition, arch, None):
                yield i


class Alpine(Source):
    name, title = "alpine", "Alpine Linux"
    upstreams = {"alpine": "https://dl-cdn.alpinelinux.org/alpine"}
    editions = {"standard": "Standard", "virt": "Virtual machines", "extended": "Extended"}
    arches = ("amd64", "arm64")
    release_help = "a branch, such as 3.24"
    file_re = re.compile(r"alpine-(?P<edition>standard|virt|extended)-(?P<version>\d+\.\d+\.\d+)-(?P<arch>x86_64|aarch64)\.iso")

    signs = "image"
    # https://www.alpinelinux.org/downloads/
    signers = {"0482D84022F52DF1C4E7CD43293ACD0907D9495A": "Natanael Copa"}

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
                out.append(Image(self.name, edition, arch, p[2], f["file"], url, f["sha256"], sig_url=url + ".asc"))
        for i in sorted(out, key=lambda i: vkey(i.version), reverse=True):
            yield i


SOURCES: dict[str, Source] = {s.name: s for s in (Ubuntu(), Debian(), Fedora(), Arch(), Mint(), Alpine())}
MIRRORS: dict[str, str] = {k: v for s in SOURCES.values() for k, v in s.upstreams.items()}
