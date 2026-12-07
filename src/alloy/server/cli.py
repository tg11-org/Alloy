"""`alloy`: server administration."""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import shutil
import sqlite3
import sys
from pathlib import Path

from .. import config as config_mod, crypto, formats, metadata as md
from ..keys import HybridKey


def _repo(args):
    from .service import Repository

    return Repository(config_mod.load(args.config))


def cmd_init(args):
    cfg = config_mod.load(args.config)
    for d in (cfg.data_dir, cfg.blob_dir, cfg.key_dir):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(cfg.key_dir, 0o700)
    repo = _repo(args)
    if not repo.db.connect().execute("SELECT 1 FROM repositories WHERE name='raw'").fetchone():
        repo.create_repository("raw", "hosted", "raw")
    print(f"initialised {cfg.data_dir}")


def _extra(args) -> bytes | None:
    if not getattr(args, "extra_entropy", None):
        return None
    with open(args.extra_entropy, "rb") as f:
        data = f.read(args.extra_bytes)
    if len(data) < 32:
        sys.exit("extra entropy source gave fewer than 32 bytes")
    return data


def _algs(args):
    algs = tuple(a.strip() for a in args.algorithms.split(",") if a.strip())
    for a in algs:
        crypto.get(a)
    return algs


def cmd_keys_generate(args):
    hk = HybridKey.generate(args.role, _algs(args), _extra(args))
    hk.save(args.out, include_private=True)
    out = Path(args.out)
    pub = out.with_suffix(".pub") if out.suffix in (formats.EXT_KEY, ".key") else Path(str(out) + ".pub")
    hk.public_only().save(pub, include_private=False)
    print(f"private: {args.out} (keep offline for root)\npublic:  {pub}")
    for k in hk.keys:
        print(f"  {k.alg:20} {k.keyid}")


def cmd_keys_generate_online(args):
    cfg = config_mod.load(args.config)
    cfg.key_dir.mkdir(parents=True, exist_ok=True)
    for role in ("release", "timestamp"):
        path = cfg.key_dir / f"{role}{formats.EXT_KEY}"
        existing = [p for p in (path, cfg.key_dir / f"{role}.key") if p.exists()]
        if existing and not args.force:
            print(f"{existing[0]} exists, keeping it")
            continue
        for old in existing:
            old.rename(old.with_name(f"{old.name}.old-{md.utcnow():%Y%m%d%H%M%S}"))
        hk = HybridKey.generate(role, _algs(args), _extra(args))
        hk.save(path, include_private=True)
        hk.public_only().save(cfg.key_dir / f"{role}.pub", include_private=False)
        print(f"{role}: {path}")
    print("Copy the .pub files to the offline machine and run `alloy root create` there.")


def cmd_root_create(args):
    roots = [HybridKey.load(p) for p in args.root_key]
    holders = {
        "root": [r.public_only() for r in roots],
        "release": [HybridKey.load(p).public_only() for p in args.release_pub],
        "timestamp": [HybridKey.load(p).public_only() for p in args.timestamp_pub],
    }
    signed = md.build_root(args.version, md.utcnow() + dt.timedelta(days=args.expires_days), holders)
    signers = list(roots) + [HybridKey.load(p) for p in (args.old_root_key or [])]
    env = md.sign("root", signed, signers)
    _write_root(Path(args.out), env)
    print(f"wrote root v{args.version} to {args.out}, expires {signed['expires']}")
    print("root fingerprint (pin this in clients):", md.root_fingerprint(env))


def _write_root(path: Path, env: dict) -> None:
    """.alroot (with magic header) unless the caller asked for a legacy .json file."""
    body = md.dumps(env)
    path.write_bytes(body if path.suffix == ".json" else formats.dump_root(body))


def cmd_root_sign(args):
    env = formats.load_root(args.file)
    md.add_signatures(env, "root", [HybridKey.load(p) for p in args.key])
    _write_root(Path(args.file), env)
    print(f"{len(env['signatures'])} signatures on {args.file}")


def cmd_root_import(args):
    v = _repo(args).import_root(formats.load_root(args.file))
    print(f"imported root v{v}; all manifests re-signed")


def cmd_repo_create(args):
    _repo(args).create_repository(args.name, args.type, args.format)
    print(f"created {args.type} repository {args.name}")


def cmd_token_create(args):
    from . import auth

    repo = _repo(args)
    with repo.db.connect() as conn:
        token = auth.create_token(conn, args.name, args.scope)
        repo.audit(conn, "cli", "token.create", args.name, {"scopes": args.scope})
    if args.out:
        cfg = config_mod.load(args.config)
        formats.TokenFile(token, cfg.public_url, args.name, list(args.scope)).save(args.out)
        print(f"wrote {args.out} (only readable by you; keep it out of git)")
        return
    print(token)
    print("Shown once. Store it in the publisher's secret store, or use --out FILE.altoken.", file=sys.stderr)


def cmd_token_list(args):
    for r in _repo(args).db.connect().execute("SELECT * FROM tokens ORDER BY id"):
        state = "revoked" if r["revoked"] else "active"
        print(f"{r['id']:4}  {r['name']:24} {state:8} {r['scopes']}  last used {r['last_used'] or 'never'}")


def cmd_token_revoke(args):
    repo = _repo(args)
    with repo.db.connect() as conn:
        n = conn.execute("UPDATE tokens SET revoked=1 WHERE id=?", (args.id,)).rowcount
        if n:
            repo.audit(conn, "cli", "token.revoke", str(args.id), {})
    print("revoked" if n else "no such token")


def cmd_package_delete(args):
    if not args.yes:
        sys.exit(f"this deletes {args.name} and every version of it; re-run with --yes")
    versions = _repo(args).delete_package(args.name)
    print(f"deleted {args.name} ({len(versions)} versions)")


def cmd_resign(args):
    done = _repo(args).resign_if_needed(force=args.force)
    print("re-signed: " + (", ".join(done) if done else "nothing needed"))


def cmd_prune(args):
    removed = _repo(args).prune(args.keep)
    print("\n".join(removed) if removed else "nothing to prune")


def cmd_audit(args):
    rows = _repo(args).db.connect().execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (args.limit,))
    for r in rows:
        print(f"{r['ts']}  {r['actor']:22} {r['action']:18} {r['target']}  {r['detail']}  {r['ip'] or ''}")


def cmd_backup(args):
    cfg = config_mod.load(args.config)
    dest = Path(args.dest)
    (dest / "blobs").mkdir(parents=True, exist_ok=True)
    src = sqlite3.connect(cfg.db_path)
    out = sqlite3.connect(dest / "alloy.db")
    with out:
        src.backup(out)
    out.close()
    src.close()
    copied = 0
    for p in (cfg.blob_dir / "sha256").rglob("*"):
        if p.is_file():
            t = dest / "blobs" / p.relative_to(cfg.blob_dir)
            if not t.exists():
                t.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(p, t)
                copied += 1
    if args.include_keys:
        shutil.copytree(cfg.key_dir, dest / "keys", dirs_exist_ok=True)
        os.chmod(dest / "keys", 0o700)
    print(f"backup at {dest}: database + {copied} new blobs" + (" + online keys" if args.include_keys else ""))


def cmd_restore(args):
    cfg = config_mod.load(args.config)
    src = Path(args.src)
    if cfg.db_path.exists() and not args.force:
        sys.exit(f"{cfg.db_path} exists; pass --force to overwrite")
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src / "alloy.db", cfg.db_path)
    for wal in ("-wal", "-shm"):
        p = Path(str(cfg.db_path) + wal)
        if p.exists():
            p.unlink()
    shutil.copytree(src / "blobs", cfg.blob_dir, dirs_exist_ok=True)
    if (src / "keys").exists():
        shutil.copytree(src / "keys", cfg.key_dir, dirs_exist_ok=True)
    # Verify every blob against its recorded hash.
    from .service import Repository

    repo = Repository(cfg)
    bad = []
    for a in repo.db.connect().execute("SELECT DISTINCT sha256 FROM assets"):
        p = repo.storage.path(a["sha256"])
        if not p.is_file() or crypto.sha256_hex(p.read_bytes()) != a["sha256"]:
            bad.append(a["sha256"])
    if bad:
        sys.exit(f"restore finished but {len(bad)} blobs are missing or corrupt: {bad[:5]}")
    print("restore verified: database and every blob hash match")


def cmd_serve(args):
    import uvicorn

    from .app import create_app

    cfg = config_mod.load(args.config)
    uvicorn.run(create_app(cfg), host=args.host or cfg.host, port=args.port or cfg.port,
                proxy_headers=True, forwarded_allow_ips=",".join(cfg.trusted_proxies), workers=1)


def main(argv=None):
    ap = argparse.ArgumentParser(prog="alloy", description="Alloy repository server")
    ap.add_argument("-c", "--config", help="path to alloy.toml")
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("init", help="create the data directory and the default 'raw' repository").set_defaults(fn=cmd_init)

    def keyopts(p):
        p.add_argument("--algorithms", default=",".join(crypto.DEFAULT_ALGORITHMS))
        p.add_argument("--extra-entropy", help="device or file to MIX into os.urandom (e.g. a USB TRNG)")
        p.add_argument("--extra-bytes", type=int, default=64)

    keys = sub.add_parser("keys").add_subparsers(dest="sub", required=True)
    p = keys.add_parser("generate", help="generate a hybrid key file (use for root, on an offline machine)")
    p.add_argument("--role", default="root")
    p.add_argument("--out", required=True, help="e.g. root.alkey")
    keyopts(p)
    p.set_defaults(fn=cmd_keys_generate)
    p = keys.add_parser("generate-online", help="generate this server's release and timestamp keys")
    p.add_argument("--force", action="store_true", help="rotate: replace existing keys (needs a new root)")
    keyopts(p)
    p.set_defaults(fn=cmd_keys_generate_online)

    root = sub.add_parser("root").add_subparsers(dest="sub", required=True)
    p = root.add_parser("create", help="build and sign root metadata (.alroot), offline")
    p.add_argument("--root-key", action="append", required=True, help="new root private key file(s)")
    p.add_argument("--old-root-key", action="append", help="previous root key(s), when rotating")
    p.add_argument("--release-pub", action="append", required=True)
    p.add_argument("--timestamp-pub", action="append", required=True)
    p.add_argument("--version", type=int, default=1)
    p.add_argument("--expires-days", type=int, default=365)
    p.add_argument("--out", default="root" + formats.EXT_ROOT, help="root.alroot (default) or legacy root.json")
    p.set_defaults(fn=cmd_root_create)
    p = root.add_parser("sign", help="add signatures to a .alroot (or root.json)")
    p.add_argument("file")
    p.add_argument("--key", action="append", required=True)
    p.set_defaults(fn=cmd_root_sign)
    p = root.add_parser("import", help="install a signed .alroot (or root.json) on this server")
    p.add_argument("file")
    p.set_defaults(fn=cmd_root_import)

    repo = sub.add_parser("repo").add_subparsers(dest="sub", required=True)
    p = repo.add_parser("create")
    p.add_argument("name")
    p.add_argument("--type", default="hosted")
    p.add_argument("--format", default="raw")
    p.set_defaults(fn=cmd_repo_create)

    tok = sub.add_parser("token").add_subparsers(dest="sub", required=True)
    p = tok.add_parser("create")
    p.add_argument("--name", required=True)
    p.add_argument("--scope", action="append", required=True, help="e.g. publish:misery-* (repeatable)")
    p.add_argument("--out", help="write a .altoken file instead of printing the token")
    p.set_defaults(fn=cmd_token_create)
    tok.add_parser("list").set_defaults(fn=cmd_token_list)
    p = tok.add_parser("revoke")
    p.add_argument("id", type=int)
    p.set_defaults(fn=cmd_token_revoke)

    pk = sub.add_parser("package").add_subparsers(dest="sub", required=True)
    p = pk.add_parser("delete", help="remove a package with all versions and channels (admin)")
    p.add_argument("name")
    p.add_argument("--yes", action="store_true")
    p.set_defaults(fn=cmd_package_delete)

    p = sub.add_parser("resign", help="re-sign metadata close to expiry")
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_resign)
    p = sub.add_parser("prune", help="delete old versions no channel points at")
    p.add_argument("--keep", type=int)
    p.set_defaults(fn=cmd_prune)
    p = sub.add_parser("audit")
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(fn=cmd_audit)
    p = sub.add_parser("backup")
    p.add_argument("dest")
    p.add_argument("--include-keys", action="store_true")
    p.set_defaults(fn=cmd_backup)
    p = sub.add_parser("restore")
    p.add_argument("src")
    p.add_argument("--force", action="store_true")
    p.set_defaults(fn=cmd_restore)
    p = sub.add_parser("serve")
    p.add_argument("--host")
    p.add_argument("--port", type=int)
    p.set_defaults(fn=cmd_serve)

    args = ap.parse_args(argv)
    from .service import AlloyError

    try:
        args.fn(args)
    except (AlloyError, md.MetadataError, ValueError, FileNotFoundError, FileExistsError) as e:
        sys.exit(f"alloy: {e}")


if __name__ == "__main__":
    main()
