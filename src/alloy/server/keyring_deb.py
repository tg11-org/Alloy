"""Build the `<name>-archive-keyring` .deb that apt clients install to trust a hosted repository.

Publishing a new version of this package is how clients move to a new apt key with no manual step:

  1. `alloy keys add-apt` starts signing every index with the old AND the new key.
  2. `alloy apt keyring-deb --upload tg11:stable` ships a keyring with both keys. Machines that only
     trust the old key install it normally (the index is still signed by the old key).
  3. Much later, `alloy keys retire-apt OLD` drops the old signature. Every machine that ran
     `apt upgrade` in between already has the new key.

The package is plain data (no maintainer scripts), built in pure Python so the server needs no dpkg.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import tarfile
import time
from pathlib import Path

DEFAULT_NAME = "tg11-archive-keyring"


def _ar_member(name: str, data: bytes, mtime: int) -> bytes:
    head = f"{name:<16}{mtime:<12}{0:<6}{0:<6}{0o100644:<8o}{len(data):<10}`\n".encode()
    assert len(head) == 60
    return head + data + (b"\n" if len(data) % 2 else b"")


def _tar_gz(files: dict[str, tuple[bytes, int]], mtime: int) -> bytes:
    """files: archive path -> (content, mode). Directories are added for every parent."""
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", mtime=mtime) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.GNU_FORMAT) as tar:
            dirs: set[str] = set()
            for path in sorted(files):
                parts = path.strip("./").split("/")[:-1]
                for i in range(1, len(parts) + 1):
                    d = "./" + "/".join(parts[:i]) + "/"
                    if d not in dirs:
                        dirs.add(d)
                        ti = tarfile.TarInfo(d)
                        ti.type, ti.mode, ti.mtime, ti.uname, ti.gname = tarfile.DIRTYPE, 0o755, mtime, "root", "root"
                        tar.addfile(ti)
            for path in sorted(files):
                data, mode = files[path]
                ti = tarfile.TarInfo(path)
                ti.size, ti.mode, ti.mtime, ti.uname, ti.gname = len(data), mode, mtime, "root", "root"
                tar.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def sources_file(url: str, suite: str, keyring_path: str, components: str = "main") -> str:
    return (f"Types: deb\nURIs: {url}\nSuites: {suite}\nComponents: {components}\n"
            f"Signed-By: {keyring_path}\n")


def build(out_dir: Path | str, keyring_asc: str, version: str, *, name: str = DEFAULT_NAME,
          keyring_path: str | None = None, sources: str | None = None, sources_path: str | None = None,
          maintainer: str = "TG11 <ops@tg11.org>", fingerprints: list[str] | None = None) -> Path:
    keyring_path = keyring_path or f"/usr/share/keyrings/{name}.asc"
    mtime = int(time.time())
    files = {"." + keyring_path: (keyring_asc.encode(), 0o644)}
    conffiles = []
    if sources is not None:
        sources_path = sources_path or f"/etc/apt/sources.list.d/{name.removesuffix('-archive-keyring')}.sources"
        files["." + sources_path] = (sources.encode(), 0o644)
        conffiles.append(sources_path)
    size_kb = max(1, sum(len(d) for d, _ in files.values()) // 1024)
    control = (f"Package: {name}\nVersion: {version}\nArchitecture: all\nMaintainer: {maintainer}\n"
               f"Installed-Size: {size_kb}\nSection: misc\nPriority: optional\nMulti-Arch: foreign\n"
               f"Description: OpenPGP keys for the {name.removesuffix('-archive-keyring')} apt repository\n"
               f" Installs {keyring_path}, the keyring apt checks this repository's\n"
               f" InRelease files against. During a key rollover it holds both the old and\n"
               f" the new key, so updates keep verifying whichever one signs them.\n"
               + (" .\n Keys:\n" + "".join(f"  {f}\n" for f in fingerprints) if fingerprints else ""))
    md5sums = "".join(f"{hashlib.md5(d, usedforsecurity=False).hexdigest()}  {p.lstrip('./')}\n"
                      for p, (d, _) in sorted(files.items()))
    ctrl = {"./control": (control.encode(), 0o644), "./md5sums": (md5sums.encode(), 0o644)}
    if conffiles:
        ctrl["./conffiles"] = ("".join(c + "\n" for c in conffiles).encode(), 0o644)
    deb = (b"!<arch>\n" + _ar_member("debian-binary", b"2.0\n", mtime)
           + _ar_member("control.tar.gz", _tar_gz(ctrl, mtime), mtime)
           + _ar_member("data.tar.gz", _tar_gz(files, mtime), mtime))
    out = Path(out_dir) / f"{name}_{version.split(':')[-1]}_all.deb"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(deb)
    return out
