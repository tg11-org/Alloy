"""`alloyctl`: pull verified packages, publish, promote."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .. import __version__, metadata as md
from .api import DEFAULT_SERVER, Client, HTTPError


def _split(spec: str) -> tuple[str, str]:
    if "@" in spec:
        name, ref = spec.split("@", 1)
        return name, ref or "stable"
    return spec, "stable"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="alloyctl", description="Alloy client: verified downloads and publishing")
    ap.add_argument("--server", default=None, help=f"default {DEFAULT_SERVER} (or ALLOY_SERVER)")
    ap.add_argument("--token", help="publisher token (or ALLOY_TOKEN)")
    ap.add_argument("--version", action="version", version=f"alloyctl {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("trust", help="pin the server's root of trust (once)")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--root", type=Path, help="root.json obtained out of band")
    g.add_argument("--fingerprint", help="SHA-256 root fingerprint published by the operator")

    p = sub.add_parser("pull", help="download and verify: alloyctl pull misery-pack@stable")
    p.add_argument("spec")
    p.add_argument("-o", "--out", default=".")
    p.add_argument("--file", action="append", help="only this asset (repeatable)")

    p = sub.add_parser("info", help="show a package's verified channels and versions")
    p.add_argument("package")
    p.add_argument("--json", action="store_true")

    p = sub.add_parser("latest", help="verified update check: print the version a channel points at")
    p.add_argument("spec")

    p = sub.add_parser("publish", help="publish a new immutable version")
    p.add_argument("spec", help="package@version")
    p.add_argument("files", nargs="+", type=Path)
    p.add_argument("--repository")
    p.add_argument("--description")
    p.add_argument("--changelog", type=Path, help="markdown file")
    p.add_argument("--readme", type=Path, help="markdown file")
    p.add_argument("--channel", help="also point this channel at the new version")

    p = sub.add_parser("promote", help="move a channel: alloyctl promote misery-pack@1.2.0 stable")
    p.add_argument("spec")
    p.add_argument("channel")

    p = sub.add_parser("delete", help="delete a version no channel points at")
    p.add_argument("spec")

    p = sub.add_parser("apt-key", help="install the apt signing key, verified against the pinned root")
    p.add_argument("-o", "--out", default="/etc/apt/keyrings/alloy.asc")

    p = sub.add_parser("apt-upload", help="upload .deb files to a hosted apt repository")
    p.add_argument("repository")
    p.add_argument("files", nargs="+", type=Path)
    p.add_argument("--dist", required=True)
    p.add_argument("--component", default="main")

    p = sub.add_parser("apt-copy", help="promote: alloyctl apt-copy tg11 mypkg 1.2-1 --from testing --to stable")
    p.add_argument("repository")
    p.add_argument("package")
    p.add_argument("version")
    p.add_argument("--from", dest="source", required=True)
    p.add_argument("--to", dest="dest", required=True)

    args = ap.parse_args(argv)
    import os

    c = Client(args.server or os.environ.get("ALLOY_SERVER") or DEFAULT_SERVER, token=args.token)
    try:
        if args.cmd == "trust":
            r = c.bootstrap(args.root, args.fingerprint)
            print(f"trusting {c.server}: root v{r['root']['version']}, expires {r['root']['expires']}")
        elif args.cmd == "pull":
            name, ref = _split(args.spec)
            for f in c.pull(name, ref, args.out, args.file):
                print(f"verified  {f.path}  {f.sha256}")
        elif args.cmd == "info":
            m = c.manifest(args.package)
            if args.json:
                print(json.dumps(m, indent=2))
            else:
                print(f"{m['name']}  ({m['repository']})  {m['description']}")
                for ch, v in sorted(m["channels"].items()):
                    print(f"  {ch:10} -> {v}")
                for v, info in m["versions"].items():
                    print(f"  {v:16} {info['published']}  {len(info['assets'])} file(s)")
        elif args.cmd == "latest":
            name, ref = _split(args.spec)
            print(c.latest(name, ref))
        elif args.cmd == "publish":
            name, _, version = args.spec.partition("@")
            if not version:
                sys.exit("alloyctl: publish needs package@version")
            r = c.publish(name, version, args.files, repository=args.repository, description=args.description,
                          changelog=args.changelog.read_text() if args.changelog else "",
                          readme=args.readme.read_text() if args.readme else "", channel=args.channel)
            for a in r["assets"]:
                print(f"published {name}@{version}  {a['name']}  {a['sha256']}")
        elif args.cmd == "promote":
            name, _, version = args.spec.partition("@")
            c.promote(name, version, args.channel)
            print(f"{name}:{args.channel} -> {version}")
        elif args.cmd == "delete":
            name, _, version = args.spec.partition("@")
            c.delete(name, version)
            print(f"deleted {name}@{version}")
        elif args.cmd == "apt-key":
            fpr, body = c.apt_key()
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(body)
            out.chmod(0o644)
            print(f"verified apt key {fpr}\nwrote {out}  (use it as Signed-By: {out})")
        elif args.cmd == "apt-upload":
            r = c.apt_upload(args.repository, args.dist, args.files, args.component)
            for p in r["packages"]:
                print(f"{p['status']:9} {p['package']}={p['version']} [{p['architecture']}]  {p['filename']}")
        elif args.cmd == "apt-copy":
            r = c.apt_copy(args.repository, args.package, args.version, args.source, args.dest)
            print(f"copied {r['copied']} file(s) to {args.dest}")
    except (md.MetadataError, HTTPError, OSError) as e:
        sys.exit(f"alloyctl: {e}")


if __name__ == "__main__":
    main()
