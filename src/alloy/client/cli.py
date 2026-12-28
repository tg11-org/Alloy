"""`alloyctl`: pull verified packages, publish, promote."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .. import __version__, formats, metadata as md
from . import bundle
from .api import DEFAULT_SERVER, Client, HTTPError, export_bundle, token_dir


def _split(spec: str) -> tuple[str, str]:
    if "@" in spec:
        name, ref = spec.split("@", 1)
        return name, ref or "stable"
    return spec, "stable"


def _delta_options(p: argparse.ArgumentParser) -> None:
    p.add_argument("--base", action="append", type=Path, default=[], metavar="PATH",
                   help="an older version's file, or a folder with it, to patch from (repeatable; the output folder is "
                        "always checked)")
    p.add_argument("--no-delta", dest="delta", action="store_false",
                   help="download whole files even if the server offers patches")


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="alloyctl", description="Alloy client: verified downloads and publishing")
    ap.add_argument("--server", default=None, help=f"default {DEFAULT_SERVER} (or ALLOY_SERVER)")
    ap.add_argument("--token", help="publisher token (or ALLOY_TOKEN)")
    ap.add_argument("--token-file", help=f"a .altoken file (default: the matching one in {token_dir()})")
    ap.add_argument("--version", action="version", version=f"alloyctl {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("trust", help="pin the server's root of trust (once)")
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--root", type=Path, help=".alroot (or root.json) obtained out of band")
    g.add_argument("--fingerprint", help="SHA-256 root fingerprint published by the operator")

    p = sub.add_parser("pull", help="download and verify: alloyctl pull misery-pack@stable")
    p.add_argument("spec")
    p.add_argument("-o", "--out", default=".")
    p.add_argument("--file", action="append", help="only this asset (repeatable)")
    _delta_options(p)

    p = sub.add_parser("sync", help="make a folder match one verified release: alloyctl sync pkg@stable ./dir")
    p.add_argument("spec", help="package@channel or package@version (an exact version is best for deployments)")
    p.add_argument("dest", type=Path, help="local folder (created if missing)")
    p.add_argument("-n", "--dry-run", action="store_true", help="show what would change, change nothing")
    p.add_argument("--delete", action="store_true",
                   help="also remove files an earlier sync wrote that this release no longer has")
    p.add_argument("--verify", action="store_true", help="hash every local file instead of trusting the sync record")
    _delta_options(p)
    p.add_argument("-v", "--verbose", action="store_true", help="also list unchanged files")
    p.add_argument("-q", "--quiet", action="store_true", help="only print the summary")
    p.add_argument("--json", action="store_true", help="print the plan or result as JSON")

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
    up = p.add_mutually_exclusive_group()
    up.add_argument("--chunked", dest="chunked", action="store_true", default=None,
                    help="upload in resumable chunks (automatic above 64 MiB; needed behind Cloudflare's 100 MB cap)")
    up.add_argument("--no-chunked", dest="chunked", action="store_false", help="send one request, even when large")
    p.set_defaults(chunked=None)
    p.add_argument("--quiet", "-q", action="store_true", help="no upload progress")

    p = sub.add_parser("promote", help="move a channel: alloyctl promote misery-pack@1.2.0 stable")
    p.add_argument("spec")
    p.add_argument("channel")

    p = sub.add_parser("delete", help="delete a version no channel points at")
    p.add_argument("spec")

    p = sub.add_parser("export", help="save a verified release as one offline .alloy bundle")
    p.add_argument("spec", help="package@channel or package@version")
    p.add_argument("-o", "--out", help="default <package>-<version>.alloy")

    for name, text in (("verify", "check an .alloy bundle offline"),
                       ("install", "verify an .alloy bundle offline and extract its files")):
        p = sub.add_parser(name, help=text)
        p.add_argument("bundle", type=Path)
        if name == "install":
            p.add_argument("-o", "--out", default=".")
        p.add_argument("--fingerprint", help="root fingerprint, if this machine has never run `alloyctl trust`")
        p.add_argument("--allow-expired", action="store_true", help="accept expired signed metadata (old USB copies)")

    p = sub.add_parser("token", help="manage .altoken files")
    tsub = p.add_subparsers(dest="tcmd", required=True)
    p = tsub.add_parser("save", help="save a token (from a file or stdin) as a .altoken in ~/.alloy")
    p.add_argument("--name", required=True, help="e.g. misery-build")
    p.add_argument("--from", dest="src", type=Path, help="existing token file (plain or .altoken); default stdin")
    p.add_argument("--out", type=Path, help=f"default {token_dir()}/<name>.altoken")
    p = tsub.add_parser("show", help="show which token alloyctl would use (never prints the secret)")

    p = sub.add_parser("login", help="sign in with your account in a browser and save a personal token")
    p.add_argument("--name", help="token name shown on your account page (default: alloyctl on <this host>)")
    p.add_argument("--out", type=Path, help=f"where to save it (default {token_dir()}/<name>.altoken)")
    p.add_argument("--no-browser", action="store_true", help="only print the link, don't try to open a browser")
    sub.add_parser("logout", help="revoke the token alloyctl uses for this server and delete its file")
    sub.add_parser("whoami", help="show which account, repositories and scopes the current token has")

    p = sub.add_parser("ssh", help="read-only rsync over SSH: set up keys and config")
    ssub = p.add_subparsers(dest="scmd", required=True)
    p = ssub.add_parser("setup", help="make or pick a key, enroll it, write an SSH config with the verified host key")
    p.add_argument("--key", type=Path, help="existing private key to use (default: a new ed25519 key in Alloy's folder)")
    p.add_argument("--alias", default="alloy", help="host alias in the generated SSH config (default alloy)")
    p.add_argument("--name", help="name shown on your Account page")
    p.add_argument("--days", type=int, default=365, choices=(30, 90, 365), help="key lifetime (default 365)")
    p.add_argument("--no-enroll", action="store_true", help="only write the config; enroll the key yourself")
    ssub.add_parser("keys", help="list your enrolled SSH keys")
    p = ssub.add_parser("revoke", help="revoke one of your SSH keys by id")
    p.add_argument("id", type=int)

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

    p = sub.add_parser("snap-download", help="fetch a snap and its assertions through Alloy's snap proxy")
    p.add_argument("name")
    p.add_argument("--repo", default="snapcraft", help="the snap proxy repository (default snapcraft)")
    p.add_argument("--channel", default="stable", help="stable, beta, edge, 8.x/stable ... (default stable)")
    p.add_argument("--arch", help="amd64, arm64 ... (default: this machine's)")
    p.add_argument("-o", "--out", default=".", help="directory to write the .snap and .assert to")

    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    import os

    server = args.server or os.environ.get("ALLOY_SERVER")
    if args.cmd in ("verify", "install") and not server:
        try:
            with bundle._open(args.bundle) as z:
                server = json.loads(z.read("bundle.json"))["server"]
        except (OSError, KeyError, ValueError, md.MetadataError) as e:
            sys.exit(f"alloyctl: {e}")
    c = Client(server or DEFAULT_SERVER, token=args.token, token_file=args.token_file)
    try:
        if args.cmd == "trust":
            r = c.bootstrap(args.root, args.fingerprint)
            print(f"trusting {c.server}: root v{r['root']['version']}, expires {r['root']['expires']}")
        elif args.cmd == "pull":
            name, ref = _split(args.spec)
            for f in c.pull(name, ref, args.out, args.file, bases=args.base, delta=args.delta):
                print(f"verified  {f.path}  {f.sha256}"
                      + (f"  (patched: {_size(f.downloaded)} of {_size(f.size)} downloaded)" if f.downloaded < f.size else ""))
        elif args.cmd == "sync":
            _sync(c, args)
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
                          readme=args.readme.read_text() if args.readme else "", channel=args.channel,
                          chunked=args.chunked, on_progress=None if args.quiet else _progress)
            if not args.quiet and sys.stderr.isatty():
                print(file=sys.stderr)
            for a in r["assets"]:
                print(f"published {name}@{version}  {a['name']}  {a['sha256']}")
        elif args.cmd == "promote":
            name, _, version = args.spec.partition("@")
            c.promote(name, version, args.channel)
            print(f"{name}:{args.channel} -> {version}")
        elif args.cmd == "export":
            name, ref = _split(args.spec)
            out = args.out
            if out is None:
                version = c.resolve(c.manifest(name), ref)
                out = f"{name}-{version}{formats.EXT_BUNDLE}"
            info = export_bundle(c, name, ref, out)
            print(f"wrote {out}: {info['package']}@{info['version']}, {len(info['files'])} file(s), verified")
        elif args.cmd in ("verify", "install"):
            if args.cmd == "verify":
                v = bundle.verify(args.bundle, c.trust, args.fingerprint, args.allow_expired)
            else:
                v, paths = bundle.install(args.bundle, args.out, c.trust, args.fingerprint, args.allow_expired)
            for w in v.warnings:
                print(f"warning: {w}", file=sys.stderr)
            print(f"verified  {v.info['package']}@{v.info['version']}  root v{v.root['version']}  "
                  f"manifest v{v.manifest['version']}  exported {v.info['exported']}")
            for a in v.assets:
                print(f"  {a['sha256']}  {a['name']}")
            if args.cmd == "install":
                for p in paths:
                    print(f"installed {p}")
        elif args.cmd == "token":
            if args.tcmd == "save":
                raw = args.src.read_text(encoding="utf-8-sig") if args.src else sys.stdin.read()
                tok = formats.TokenFile.loads(raw)
                tok.name = tok.name or args.name
                tok.server = tok.server or c.server
                out = args.out or token_dir() / f"{args.name}{formats.EXT_TOKEN}"
                tok.save(out)
                print(f"saved {out} for {tok.server}")
            else:
                print("token found" if c.token else f"no token for {c.server}")
        elif args.cmd == "delete":
            name, _, version = args.spec.partition("@")
            c.delete(name, version)
            print(f"deleted {name}@{version}")
        elif args.cmd == "login":
            _login(c, args)
        elif args.cmd == "whoami":
            w = c.whoami()
            who = f"{w['user']} (personal token)" if w.get("user") else "server token"
            print(f"{c.server}: {w['name']}, {who}")
            print(f"  scopes:       {' '.join(w['scopes'])}")
            if w.get("repositories") is not None:
                print(f"  repositories: {', '.join(w['repositories']) or '(none it may still use)'}")
            print(f"  expires:      {w.get('expires') or 'never'}")
        elif args.cmd == "logout":
            r = c.revoke_current()
            gone = _forget_token_files(c.server, c.token)
            if args.token_file and Path(args.token_file).is_file():
                Path(args.token_file).unlink()
                gone.append(Path(args.token_file))
            print(f"revoked {r['revoked']}" + (f"; deleted {', '.join(str(p) for p in gone)}" if gone else ""))
        elif args.cmd == "ssh":
            _ssh(c, args)
        elif args.cmd == "apt-key":
            fprs, body = c.apt_key()
            out = Path(args.out)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(body)
            out.chmod(0o644)
            for fpr in fprs:
                print(f"verified apt key {fpr}")
            print(f"wrote {out}  (use it as Signed-By: {out})")
        elif args.cmd == "apt-upload":
            r = c.apt_upload(args.repository, args.dist, args.files, args.component)
            for p in r["packages"]:
                print(f"{p['status']:9} {p['package']}={p['version']} [{p['architecture']}]  {p['filename']}")
        elif args.cmd == "snap-download":
            r = c.snap_download(args.name, args.repo, args.channel, args.arch, args.out)
            print(f"verified  {r['snap_path']}  {r['name']} {r['version']} (revision {r['revision']}, {r['channel']}, "
                  f"{r['architecture']})")
            print(f"wrote     {r['assert_path']}")
            print("install with:")
            print(f"  sudo snap ack {r['assert_path']}")
            classic = " --classic" if r.get("confinement") == "classic" else ""
            print(f"  sudo snap install {r['snap_path']}{classic}")
            if r.get("base"):
                print(f"needs base snap {r['base']}: snapd installs it from the store, or fetch it here first with "
                      f"`alloyctl snap-download {r['base']} --repo {args.repo}`")
        elif args.cmd == "apt-copy":
            r = c.apt_copy(args.repository, args.package, args.version, args.source, args.dest)
            print(f"copied {r['copied']} file(s) to {args.dest}")
    except (md.MetadataError, HTTPError, OSError, formats.FormatError, ValueError) as e:  # SyncError is a MetadataError
        sys.exit(f"alloyctl: {e}")


def _progress(name: str, done: int, total: int) -> None:
    pct = 100 * done // total if total else 100
    line = f"uploading {name}: {_size(done)} / {_size(total)} ({pct}%)"
    if sys.stderr.isatty():
        print("\r" + line.ljust(78), end="", file=sys.stderr, flush=True)
    elif done == total:
        print(line, file=sys.stderr)


def _size(n: int) -> str:
    for unit in ("B", "KiB", "MiB", "GiB"):
        if n < 1024 or unit == "GiB":
            return f"{n} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def _sync(c: Client, args) -> None:
    from . import sync

    name, ref = _split(args.spec)
    p = sync.plan(c, name, ref, args.dest, delete=args.delete, verify=args.verify)
    would = "would " if args.dry_run else ""
    labels = {"add": "add", "update": "update", "delete": "delete", "keep": "same",
              "stale": "stale", "extra": "extra"}
    tty = sys.stderr.isatty() and not args.quiet and not args.json
    got = {"n": 0}

    def on_event(kind, a, n):
        if kind == "bytes" and tty:
            got["n"] += n
            print(f"\r  {a.name}: {_size(got['n'])} / {_size(a.size)}", end="", file=sys.stderr, flush=True)
        elif kind in ("start", "restart"):
            got["n"] = 0
        elif kind == "done" and tty and a.kind in ("add", "update"):
            print("\r\033[K", end="", file=sys.stderr, flush=True)

    if not args.json and not args.quiet:
        print(f"{name}@{p.version}" + (f" (from {ref})" if ref != p.version else "") + f" -> {p.dest}")
        for a in p.actions:
            if a.kind == "keep" and not args.verbose:
                continue
            note = f"  ({a.reason})" if a.reason else ""
            size = f"  {_size(a.size)}" if a.kind in ("add", "update") else ""
            print(f"  {would if a.kind in ('add', 'update', 'delete') else ''}{labels[a.kind]:7} {a.name}{size}{note}")
    if not args.dry_run:
        sync.apply(c, p, on_event, bases=args.base, delta=args.delta)
    if args.json:
        print(json.dumps({"package": name, "ref": ref, "version": p.version, "dest": str(p.dest),
                          "dry_run": args.dry_run,
                          "actions": [{"action": a.kind, "name": a.name, "size": a.size, "sha256": a.sha256,
                                       "downloaded": a.downloaded, "reason": a.reason} for a in p.actions]}, indent=2))
        return
    counts = {k: len(p.of(k)) for k in labels}
    parts = [f"{counts['add']} added", f"{counts['update']} updated", f"{counts['keep']} unchanged"]
    if counts["delete"]:
        parts.append(f"{counts['delete']} deleted")
    if counts["stale"]:
        parts.append(f"{counts['stale']} stale (kept; --delete removes them)")
    if counts["extra"]:
        parts.append(f"{counts['extra']} other file(s) left alone")
    print(("dry run: " if args.dry_run else "") + ", ".join(parts) + "; "
          + (f"{_size(p.download_bytes)} to download" if args.dry_run else f"{_size(p.downloaded_bytes)} downloaded, "
             f"{_size(p.download_bytes)} verified" if p.downloaded_bytes < p.download_bytes
             else f"{_size(p.download_bytes)} downloaded and verified"))


def _ssh(c: Client, args) -> None:
    from . import ssh

    if args.scmd == "setup":
        r = ssh.setup(c, key=args.key, alias=args.alias, name=args.name, days=args.days, enroll=not args.no_enroll)
        svc = r.service
        print(f"service   {svc.get('user')}@{svc['host']} (port {svc.get('port', 22)}"
              + (", through Cloudflare Access" if svc.get("proxy") == "cloudflared" else "") + ")")
        for fp in svc.get("host_key_fingerprints", []):
            print(f"host key  {fp}  (verified: signed by {c.server}'s timestamp key under your pinned root)")
        print(f"key       {r.key}")
        if r.enrolled:
            print(f"enrolled  {r.enrolled['fingerprint']} as {r.enrolled['name']!r}, expires {r.enrolled['expires'][:10]}")
        if r.note:
            print(f"note      {r.note}")
        print(f"wrote     {r.config}\n          {r.known_hosts}")
        if svc.get("proxy") == "cloudflared":
            print("needs     cloudflared on PATH; the first connection opens a browser for Cloudflare Access")
        print("try:")
        print(f"  rsync -av --list-only -e 'ssh -F \"{r.config}\"' {r.alias}:")
        print(f"  rsync -avP -e 'ssh -F \"{r.config}\"' {r.alias}:example-pkg/stable/ ./example-pkg/")
    elif args.scmd == "keys":
        r = c.ssh_keys()
        for k in r["keys"]:
            print(f"{k['id']:4}  {k['state']:8} {k['type']} {k['fingerprint']}  {k['name']}  expires {(k['expires'] or 'never')[:10]}")
        if not r["keys"]:
            print("no SSH keys enrolled")
    elif args.scmd == "revoke":
        r = c.ssh_key_revoke(args.id)
        print(f"revoked {r['fingerprint']}")


def _login(c: Client, args) -> None:
    import re
    import socket
    import webbrowser

    name = args.name or f"alloyctl on {socket.gethostname()}"[:64]

    def show(start):
        print(f"Open {start['verification_uri']} and enter the code:\n\n    {start['user_code']}\n")
        print(f"(direct link: {start['verification_uri_complete']})")
        if not args.no_browser:
            try:
                webbrowser.open(start["verification_uri_complete"])
            except Exception:  # a headless box has no browser; the link above is enough
                pass
        print("Waiting for you to approve it in the browser...", flush=True)

    info = c.login(name, on_code=show)
    out = args.out or token_dir() / (re.sub(r"[^A-Za-z0-9._-]+", "-", info["name"]).strip("-") + formats.EXT_TOKEN)
    formats.TokenFile(info["token"], c.server, info["name"], info["scopes"]).save(out)
    print(f"signed in as {info['user']}: token {info['name']!r} for {', '.join(info['repositories'])}"
          f" ({' '.join(info['scopes'])}), expires {info.get('expires') or 'never'}")
    print(f"saved {out}")
    others = [p for p in _matching_token_files(c.server) if p.resolve() != Path(out).resolve()]
    if others:
        print(f"note: {', '.join(str(p) for p in others)} also hold(s) a token for {c.server}; alloyctl will ask you to"
              f" pick one with --token-file until only one is left (alloyctl logout --token-file OLD removes one)")


def _matching_token_files(server: str) -> list[Path]:
    d = token_dir()
    out = []
    for p in sorted(d.glob("*" + formats.EXT_TOKEN)) if d.is_dir() else []:
        try:
            tf = formats.TokenFile.load(p)
        except (OSError, formats.FormatError):
            continue
        if tf.server and tf.server.rstrip("/") == server:
            out.append(p)
    return out


def _forget_token_files(server: str, token: str | None) -> list[Path]:
    gone = []
    for p in _matching_token_files(server):
        try:
            if formats.TokenFile.load(p).token == token:
                p.unlink()
                gone.append(p)
        except (OSError, formats.FormatError):
            pass
    return gone


if __name__ == "__main__":
    main()
