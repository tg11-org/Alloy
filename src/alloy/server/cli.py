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
from .service import DEFAULT_UPSTREAMS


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
    if args.next:
        repo = _repo(args)
        for role in ("release", "timestamp"):
            path = repo.online_key_path(role, "next")
            if path.exists() and not args.force:
                print(f"{path} exists, keeping it")
                continue
            hk = HybridKey.generate(role, _algs(args), _extra(args))
            if path.exists():
                path.rename(path.with_name(f"{path.name}.old-{md.utcnow():%Y%m%d%H%M%S}"))
            hk.save(path, include_private=True)
            hk.public_only().save(cfg.key_dir / f"{role}.next.pub", include_private=False)
            print(f"{role} (next): {path}")
        print("Nothing changes yet. Copy release.next.pub and timestamp.next.pub to the offline machine and run\n"
              "  alloy root renew --previous root-vN.alroot --root-key root.alkey "
              "--release-pub release.next.pub --timestamp-pub timestamp.next.pub\n"
              "then `alloy root import` it here and `alloy keys activate-online`.")
        return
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


def cmd_keys_activate_online(args):
    """Switch to the .next online keys once the imported root lists them (zero-downtime rollover)."""
    repo = _repo(args)
    root = repo.current_root()
    if root is None:
        sys.exit("alloy: no root imported yet")
    stamp = f"{md.utcnow():%Y%m%d%H%M%S}"
    pending = []
    for role in ("release", "timestamp"):
        nxt = repo.online_key_path(role, "next")
        if not nxt.exists():
            continue
        ids = {k.keyid for k in HybridKey.load(nxt).keys}
        if not ids <= set(root["signed"]["roles"][role]["keyids"]):
            sys.exit(f"alloy: root v{root['signed']['version']} does not list the next {role} key yet; "
                     "import a root that does first (`alloy root renew --release-pub ... --timestamp-pub ...`)")
        pending.append((role, nxt))
    if not pending:
        sys.exit("alloy: no next keys; run `alloy keys generate-online --next` first")
    cfg = repo.cfg
    for role, nxt in pending:
        cur = repo.online_key_path(role)
        if cur.exists():
            cur.rename(cur.with_name(f"{cur.name}.old-{stamp}"))
        pub = cfg.key_dir / f"{role}.pub"
        if pub.exists():
            pub.rename(pub.with_name(f"{role}.pub.old-{stamp}"))
        nxt.rename(cfg.key_dir / f"{role}{formats.EXT_KEY}")
        npub = cfg.key_dir / f"{role}.next.pub"
        if npub.exists():
            npub.rename(pub)
        print(f"{role}: now signing with the new key (old one kept as *.old-{stamp})")
    repo.resign_if_needed(force=True)
    print("Re-signed everything. Later, drop the old keys from the root:\n"
          f"  alloy root renew ... --drop-pub release.pub.old-{stamp} --drop-pub timestamp.pub.old-{stamp}\n"
          "(use --revoke-pub instead if the old keys may have leaked).")


def cmd_keys_add_apt(args):
    repo = _repo(args)
    k = repo.apt.add_key(args.uid, extra_entropy=_extra(args))
    active = repo.apt.signing_keys()
    print(f"new apt key: {k.fingerprint}")
    print("every index is now signed by: " + ", ".join(x.fingerprint for x in active))
    print(f"public keyring (all active keys): {repo.cfg.key_dir / 'apt.asc'}")
    print("Next: certify it in a new root (alloy root renew --apt-key apt.asc), import that root, then publish\n"
          "the keyring package: alloy apt keyring-deb --upload stable. Retire the old key months later.")


def cmd_keys_retire_apt(args):
    repo = _repo(args)
    k = repo.apt.retire_key(args.fingerprint)
    print(f"retired apt key {k.fingerprint}; indexes re-signed with: "
          + ", ".join(x.fingerprint for x in repo.apt.signing_keys()))
    print("Optionally drop it from the root too: alloy root renew ... --drop-apt-key " + k.fingerprint)


def cmd_keys_status(args):
    repo = _repo(args)
    root = repo.current_root()
    if root is None:
        print("root: none imported")
        return
    r = root["signed"]
    left = md.parse_iso(r["expires"]) - md.utcnow()
    print(f"root v{r['version']}  expires {r['expires']} ({left.days} days)"
          + ("  hash-linked to v%d" % r["previous"]["version"] if r.get("previous") else ""))
    warning = repo.root_expiry_warning()
    if warning:
        print(f"  WARNING: {warning}")
    for role in ("root", "release", "timestamp"):
        print(f"  {role:10} threshold {r['roles'][role].get('threshold', 1)}, keys "
              + ", ".join(k[:12] for k in r["roles"][role]["keyids"]))
    for role in ("release", "timestamp"):
        for slot in ("", "next"):
            p = repo.online_key_path(role, slot)
            if p.exists():
                ids = {k.keyid for k in HybridKey.load(p).keys}
                listed = ids <= set(r["roles"][role]["keyids"])
                print(f"  {role} {'(next) ' if slot else ''}key on disk: "
                      f"{'listed in root' if listed else 'NOT listed in root'}  ({p.name})")
    certified = set((r.get("openpgp") or {}).get("apt") or [])
    for i, k in enumerate(repo.apt.signing_keys()):
        print(f"  apt key {k.fingerprint} {'primary' if i == 0 else 'extra  '} "
              f"{'certified' if k.fingerprint in certified else 'NOT certified by root'}")
    for f in sorted(certified - {k.fingerprint for k in repo.apt.signing_keys()}):
        print(f"  apt key {f} certified by root but not active here")
    if r.get("revoked_keyids"):
        print("  revoked: " + ", ".join(k[:12] for k in r["revoked_keyids"]))


def _pub_keyids(paths) -> list[str]:
    return [k.keyid for p in paths or [] for k in HybridKey.load(p).keys]


def cmd_root_renew(args):
    prev = formats.load_root(args.previous)
    md.check_type(prev, "root")
    signers = [HybridKey.load(p) for p in args.root_key]
    new_root = [HybridKey.load(p) for p in args.new_root_key or []]
    add = {
        "release": [HybridKey.load(p).public_only() for p in args.release_pub or []],
        "timestamp": [HybridKey.load(p).public_only() for p in args.timestamp_pub or []],
    }
    add_apt = []
    if args.apt_key:
        from ..openpgp import split_certificates

        for p in args.apt_key:
            add_apt += [f for f, _ in split_certificates(Path(p).read_bytes())]
    signed = md.next_root(
        prev, md.utcnow() + dt.timedelta(days=args.expires_days), add=add,
        replace_root=[k.public_only() for k in new_root] or None,
        drop_keyids=_pub_keyids(args.drop_pub), revoke_keyids=_pub_keyids(args.revoke_pub),
        add_openpgp={"apt": add_apt} if add_apt else None, drop_openpgp=args.drop_apt_key or [])
    env = md.sign("root", signed, signers + new_root)
    md.verify_root_update(prev["signed"], env)  # same check every client makes
    out = Path(args.out or f"root-v{signed['version']}{formats.EXT_ROOT}")
    _write_root(out, env)
    print(f"wrote root v{signed['version']} to {out}, expires {signed['expires']}, hash-linked to v{prev['signed']['version']}")
    for use, fprs in (signed.get("openpgp") or {}).items():
        for f in fprs:
            print(f"  certifies {use} key {f}")
    for role in ("root", "release", "timestamp"):
        print(f"  {role:10} " + ", ".join(k[:12] for k in signed["roles"][role]["keyids"]))
    if signed.get("revoked_keyids"):
        print("  revoked: " + ", ".join(k[:12] for k in signed["revoked_keyids"]))
    print("Copy it to the server and run `alloy root import`. Clients follow by themselves.")


def cmd_apt_keyring_deb(args):
    from . import keyring_deb
    from ..openpgp import armor

    repo = _repo(args)
    root = repo.current_root()
    certified = set(((root or {}).get("signed", {}).get("openpgp") or {}).get("apt") or [])
    keys = repo.apt.signing_keys()
    if not keys:
        sys.exit("alloy: no apt signing key; run `alloy keys generate-apt`")
    use = [k for k in keys if k.fingerprint in certified] if certified else keys
    for k in keys:
        if k not in use:
            print(f"leaving out {k.fingerprint}: not certified by the current root yet")
    if not use:
        sys.exit("alloy: none of the active apt keys is certified by the current root")
    keyring_path = args.keyring_path or f"/usr/share/keyrings/{args.name}.asc"
    sources = None
    if not args.no_sources:
        sources = keyring_deb.sources_file(f"{repo.cfg.public_url}/apt/{args.repo}", args.suite, keyring_path)
    version = args.version
    if version is None:
        today = md.utcnow().strftime("%Y.%m.%d")
        rows = repo.db.connect().execute(
            "SELECT p.version FROM apt_packages p JOIN repositories r ON r.id=p.repository_id "
            "WHERE r.name=? AND p.package=?", (args.repo, args.name)).fetchall()
        n = [int(v.split("-")[-1]) for (v,) in rows if v.startswith(today + "-") and v.split("-")[-1].isdigit()]
        version = f"{today}-{max(n, default=0) + 1}"
    out = keyring_deb.build(args.out, armor("PUBLIC KEY BLOCK", b"".join(k.certificate() for k in use)), version,
                            name=args.name, keyring_path=keyring_path, sources=sources,
                            sources_path=args.sources_path, fingerprints=[k.fingerprint for k in use])
    print(f"built {out} with keys: " + ", ".join(k.fingerprint for k in use))
    for dist in args.upload or []:
        from .service import Upload

        with open(out, "rb") as f:
            res = repo.apt.upload(_cli_principal(), args.repo, dist, "main", [Upload(out.name, f)])
        for r in res:
            print(f"{r['status']:9} {r['package']}={r['version']} -> {args.repo}/{dist}")


def cmd_root_create(args):
    roots = [HybridKey.load(p) for p in args.root_key]
    holders = {
        "root": [r.public_only() for r in roots],
        "release": [HybridKey.load(p).public_only() for p in args.release_pub],
        "timestamp": [HybridKey.load(p).public_only() for p in args.timestamp_pub],
    }
    openpgp = None
    if args.apt_key:
        from ..openpgp import certificate_fingerprint

        openpgp = {"apt": [certificate_fingerprint(Path(p).read_bytes()) for p in args.apt_key]}
        for f in openpgp["apt"]:
            print(f"certifying apt signing key {f}")
    previous = None
    if args.previous:
        prev = formats.load_root(args.previous)
        if prev["signed"]["version"] != args.version - 1:
            sys.exit(f"alloy: --previous is root v{prev['signed']['version']}, expected v{args.version - 1}")
        previous = md.root_link(prev)
    signed = md.build_root(args.version, md.utcnow() + dt.timedelta(days=args.expires_days), holders,
                           openpgp=openpgp, previous=previous)
    signers = list(roots) + [HybridKey.load(p) for p in (args.old_root_key or [])]
    env = md.sign("root", signed, signers)
    _write_root(Path(args.out), env)
    print(f"wrote root v{args.version} to {args.out}, expires {signed['expires']}")
    if args.version == 1:
        print("root fingerprint (pin this in clients):", md.root_fingerprint(env))
    else:
        print("clients that trust an earlier root move to this one by themselves after `alloy root import`")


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
    config = {}
    if args.upstream:
        config["upstream"] = args.upstream
    if args.arch:
        config["architectures"] = args.arch
    for k in ("origin", "label", "description"):
        if getattr(args, k):
            config[k] = getattr(args, k)
    if args.type == "group":
        config["members"] = args.member or []
    elif args.type == "proxy" and args.format in DEFAULT_UPSTREAMS:
        config.setdefault("upstream", DEFAULT_UPSTREAMS[args.format])
        if args.max_file_mb is not None and args.format != "snap":
            config["max_file_bytes"] = int(args.max_file_mb * 1024**2)
        if args.format == "pypi" and args.files_upstream:
            config["files_upstream"] = args.files_upstream
        if args.format in ("github", "docker"):
            if args.allow:
                config["allow"] = args.allow
            if args.token_file:
                config["token_file"] = args.token_file
        if args.format == "docker":
            if bool(args.username) != bool(args.token_file):
                raise SystemExit("a registry login needs both --username and --token-file")
            if args.username:
                config["username"] = args.username
            if args.token_service:
                config["token_service"] = args.token_service.lower()
    if args.format == "iso":
        if args.max_file_mb is not None:
            config["max_file_bytes"] = int(args.max_file_mb * 1024**2)
        if args.allow:
            config["allow"] = args.allow
        if args.mirror:
            config["mirrors"] = dict(m.partition("=")[::2] for m in args.mirror)
    _repo(args).create_repository(args.name, args.type, args.format, config=config)
    print(f"created {args.type} {args.format} repository {args.name}")
    if args.format == "apt":
        cfg = config_mod.load(args.config)
        print(f"  {cfg.public_url}/apt/{args.name}")
    if args.format == "snap":
        cfg = config_mod.load(args.config)
        print(f"  alloyctl snap-download <snap> --repo {args.name}   ({cfg.public_url}/snap/{args.name}/)")
    if args.format == "hf":
        cfg = config_mod.load(args.config)
        print(f"  export HF_ENDPOINT={cfg.public_url}/hf/{args.name}")
    if args.format == "npm":
        cfg = config_mod.load(args.config)
        print(f"  npm config set registry {cfg.public_url}/npm/{args.name}/")
        if args.type == "hosted":
            print(f"  npm login --registry {cfg.public_url}/npm/{args.name}/   (any user name, an Alloy token as password)")
    if args.format == "cargo":
        cfg = config_mod.load(args.config)
        print(f"  how to point cargo at it: {cfg.public_url}/cargo/{args.name}/")
    if args.format == "nuget":
        cfg = config_mod.load(args.config)
        print(f"  dotnet nuget add source {cfg.public_url}/nuget/{args.name}/v3/index.json --name {args.name}")
        print(f"  choco source add -n={args.name} -s={cfg.public_url}/nuget/{args.name}/v2/")
    if args.format == "go":
        cfg = config_mod.load(args.config)
        print(f"  go env -w GOPROXY={cfg.public_url}/go/{args.name},direct")
    if args.format == "maven":
        cfg = config_mod.load(args.config)
        print(f"  how to point Maven and Gradle at it: {cfg.public_url}/maven/{args.name}/")
    if args.format == "conda":
        cfg = config_mod.load(args.config)
        print(f"  conda create -n test --override-channels -c {cfg.public_url}/conda/{args.name} python")
        print(f"  how to make it the default: {cfg.public_url}/conda/{args.name}/")
    if args.format == "docker":
        host = config_mod.load(args.config).public_url.partition("://")[2]
        print(f"  docker pull {host}/{args.name}/<image>:<tag>")
        if args.type == "hosted":
            print(f"  docker login {host}   (any user name, an Alloy token as the password)")
            print(f"  docker push {host}/{args.name}/<image>:<tag>")
    if args.format == "github":
        cfg = config_mod.load(args.config)
        print(f"  {cfg.public_url}/github/{args.name}/<owner>/<project>/releases/download/<tag>/<asset>")
    if args.format == "iso":
        cfg = config_mod.load(args.config)
        print(f"  curl -fLOJ {cfg.public_url}/iso/{args.name}/{(args.allow or ['ubuntu'])[0]}/<edition>/latest.iso   (editions: "
              f"{cfg.public_url}/iso/{args.name}/)")
    if args.format == "pypi":
        cfg = config_mod.load(args.config)
        print(f"  pip install --index-url {cfg.public_url}/pypi/{args.name}/simple/ <package>")
        if args.type == "hosted":
            print(f"  twine upload --repository-url {cfg.public_url}/pypi/{args.name}/ -u __token__ -p alloy_... dist/*")


def cmd_repo_list(args):
    from . import orgs

    conn = _repo(args).db.connect()
    for r in conn.execute("SELECT * FROM repositories ORDER BY name"):
        owner = orgs.owner_label(conn, r)
        print(f"{r['name']:20} {r['type']:7} {r['format']:5} {r['visibility']:8} {owner:16} {r['config']}")


def _user_id(conn, username: str) -> int:
    rows = conn.execute("SELECT id FROM users WHERE username=?", (username,)).fetchall()
    if not rows:
        sys.exit(f"no user {username!r}: they need to sign in once first (see `alloy user list`)")
    if len(rows) > 1:
        sys.exit(f"more than one user is called {username!r}")
    return rows[0]["id"]


def _repo_row(conn, name: str):
    r = conn.execute("SELECT * FROM repositories WHERE name=?", (name,)).fetchone()
    if r is None:
        sys.exit(f"no repository {name}")
    return r


def _audit(conn, action: str, target: str, detail: dict) -> None:
    conn.execute("INSERT INTO audit (ts, actor, action, target, detail) VALUES (?,?,?,?,?)",
                 (md.iso(md.utcnow()), "cli", action, target, json.dumps(detail, sort_keys=True)))


def cmd_repo_set(args):
    with _repo(args).db.connect() as conn:
        r = _repo_row(conn, args.name)
        detail = {}
        if args.owner is not None:
            from . import orgs
            from .service import AlloyError

            try:
                detail["owner"] = orgs.set_repo_owner(conn, r, args.owner, "cli")
            except AlloyError as e:
                sys.exit(str(e))
        if args.visibility:
            conn.execute("UPDATE repositories SET visibility=? WHERE id=?", (args.visibility, r["id"]))
            detail["visibility"] = args.visibility
        if not detail:
            sys.exit("nothing to change: give --owner and/or --visibility")
        _audit(conn, "repository.update", args.name, detail)
    print(f"{args.name}: " + ", ".join(f"{k}={v}" for k, v in detail.items()))
    if args.visibility == "private":
        print("note: package names in a private raw repository still appear in the signed timestamp.json")
        print("note: a cache in front of this server (Cloudflare) may still hold files from when it was public; purge it")
    _repo(args).refresh_export(strict=True)


def cmd_repo_member(args):
    with _repo(args).db.connect() as conn:
        r = _repo_row(conn, args.name)
        uid = _user_id(conn, args.username)
        if args.role == "remove":
            conn.execute("DELETE FROM repository_members WHERE repository_id=? AND user_id=?", (r["id"], uid))
        else:
            conn.execute("INSERT INTO repository_members (repository_id, user_id, role) VALUES (?,?,?)"
                         " ON CONFLICT(repository_id, user_id) DO UPDATE SET role=excluded.role",
                         (r["id"], uid, args.role))
        _audit(conn, "repository.member", args.name, {"user": args.username, "role": args.role})
    print(f"{args.name}: {args.username} -> {args.role}")


def cmd_webhook(args):
    from . import webhooks
    from .service import AlloyError

    rp = _repo(args)
    try:
        with rp.db.connect() as conn:
            r = _repo_row(conn, args.repository)
            if args.sub == "list":
                hooks = webhooks.list_hooks(conn, r["id"])
                if not hooks:
                    print(f"{r['name']}: no webhooks")
                for h in hooks:
                    state = "active" if h["active"] else f"disabled ({h['disabled_reason'] or 'by hand'})"
                    print(f"{h['id']:>4}  {h['kind']:<7} {state:<8} events={','.join(h['events'])}"
                          f" packages={h['packages'] or '*'} last={h['last_status'] or '-'}  {h['url_masked']}")
            elif args.sub == "add":
                made = webhooks.create(conn, rp.cfg, r, args.url, args.event or None, args.packages or "",
                                       args.kind, args.secret, args.name or "", "cli")
                print(f"webhook {made['id']} added to {r['name']} ({made['kind']}, events {','.join(made['events'])})")
                if made["secret"]:
                    print(f"signing secret (shown once): {made['secret']}")
                print("the running server sends it within a few seconds; try `alloy webhook test`")
            elif args.sub == "remove":
                webhooks.delete(conn, r, args.id, "cli")
                print(f"webhook {args.id} removed")
            elif args.sub in ("enable", "disable"):
                webhooks.update(conn, r, args.id, active=args.sub == "enable", actor="cli")
                print(f"webhook {args.id} {args.sub}d")
            elif args.sub == "test":
                did = webhooks.ping(conn, rp.cfg, r, args.id, "cli")
                print(f"test delivery {did} queued; the running server sends it within a few seconds")
            elif args.sub == "deliveries":
                webhooks.get_hook(conn, r["id"], args.id)
                for d in webhooks.deliveries(conn, args.id, args.limit):
                    print(f"{d['id']:>6}  {d['created']}  {d['status']:<9} tries={d['attempts']}"
                          f" answer={d['response_status'] or '-'}  {d['summary']}  {d['error'] or ''}")
    except AlloyError as e:
        sys.exit(str(e))


def cmd_repo_group(args):
    from .service import AlloyError

    try:
        out = _repo(args).set_group_members(args.name, args.members)
    except AlloyError as e:
        sys.exit(str(e))
    print(f"{args.name}: " + " -> ".join(out))


def _orgs_call(args, fn):
    from . import orgs
    from .service import AlloyError

    try:
        with _repo(args).db.connect() as conn:
            return fn(conn, orgs)
    except AlloyError as e:
        sys.exit(str(e))


def cmd_org_create(args):
    _orgs_call(args, lambda conn, orgs: orgs.create_org(conn, args.name, args.display_name or "",
                                                         args.description or "", args.owner))
    print(f"created organization {args.name}" + (f" (owner {args.owner})" if args.owner else ""))


def cmd_org_list(args):
    conn = _repo(args).db.connect()
    from . import orgs

    for o in conn.execute("SELECT * FROM organizations ORDER BY name"):
        people = ", ".join(f"{m['username']}({m['role']})" for m in orgs.members(conn, o["id"])) or "-"
        repos = ", ".join(r["name"] for r in conn.execute(
            "SELECT name FROM repositories WHERE org_id=? ORDER BY name", (o["id"],))) or "-"
        print(f"{o['name']:20} people: {people}  repositories: {repos}")


def cmd_org_member(args):
    _orgs_call(args, lambda conn, orgs: orgs.set_member(conn, orgs.org_row(conn, args.name), args.username,
                                                         args.role, "cli"))
    print(f"{args.name}: {args.username} -> {args.role}")


def cmd_org_delete(args):
    _orgs_call(args, lambda conn, orgs: orgs.delete_org(conn, orgs.org_row(conn, args.name), "cli"))
    print(f"deleted organization {args.name}")


def cmd_user_list(args):
    for u in _repo(args).db.connect().execute("SELECT * FROM users ORDER BY username"):
        flags = ",".join(f for f, on in (("admin", u["is_admin"]), ("disabled", u["disabled"])) if on) or "-"
        print(f"{u['username']:20} {flags:15} {u['email']:30} last sign-in {u['last_login'] or 'never'}")


def cmd_user_set(args):
    with _repo(args).db.connect() as conn:
        uid = _user_id(conn, args.username)
        detail = {}
        if args.admin is not None:
            conn.execute("UPDATE users SET is_admin=? WHERE id=?", (int(args.admin == "on"), uid))
            detail["admin"] = args.admin
        if args.disabled is not None:
            conn.execute("UPDATE users SET disabled=? WHERE id=?", (int(args.disabled == "on"), uid))
            if args.disabled == "on":
                conn.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
            detail["disabled"] = args.disabled
        if not detail:
            sys.exit("nothing to change: give --admin and/or --disabled")
        _audit(conn, "user.update", args.username, detail)
    print(f"{args.username}: " + ", ".join(f"{k}={v}" for k, v in detail.items()))


def cmd_support_list(args):
    conn = _repo(args).db.connect()
    where = "" if args.all else "WHERE status='open'"
    rows = conn.execute(f"SELECT * FROM support_messages {where} ORDER BY id DESC LIMIT ?", (args.limit,)).fetchall()
    if not rows:
        print("no open support messages" if not args.all else "no support messages")
    for r in rows:
        print(f"#{r['id']}  {r['created']}  [{r['status']}] {r['category']}  {r['email']}  from {r['from_page'] or '-'}"
              f"  ip {r['ip'] or '-'}  v{r['alloy_version']}")
        if not args.short:
            for line in r["message"].splitlines() or [""]:
                print("    " + line)
            print()


def cmd_support_close(args):
    with _repo(args).db.connect() as conn:
        status = "open" if args.reopen else "closed"
        n = conn.execute(f"UPDATE support_messages SET status=? WHERE id IN ({','.join('?' * len(args.ids))})",
                         (status, *args.ids)).rowcount
        if args.delete:
            n = conn.execute(f"DELETE FROM support_messages WHERE id IN ({','.join('?' * len(args.ids))})",
                             tuple(args.ids)).rowcount
            status = "deleted"
        _audit(conn, "support." + status, ",".join(map(str, args.ids)), {})
    print(f"{n} message(s) {status}")


def cmd_keys_generate_apt(args):
    repo = _repo(args)
    k = repo.apt.generate_key(args.uid, force=args.force, extra_entropy=_extra(args))
    print(f"apt signing key: {repo.apt.key_path}\npublic:          {repo.cfg.key_dir / 'apt.asc'}")
    print(f"fingerprint:     {k.fingerprint}")
    print("Copy apt.asc to the offline machine and certify it in a new root: docs/keys.md, 'apt signing key'.")


def _cli_principal():
    from .auth import Principal

    return Principal(0, "cli", ["admin"])


def _dist_metadata(path: Path) -> tuple[str, str, str, str]:
    """(name, version, requires_python, summary) from a wheel's METADATA or an sdist's PKG-INFO."""
    import email.parser
    import tarfile
    import zipfile

    from .pypi import wheel_metadata

    raw = None
    if path.name.endswith(".whl"):
        raw = wheel_metadata(path)
    elif path.name.endswith(".tar.gz"):
        with tarfile.open(path) as t:
            for m in t.getmembers():
                if m.isfile() and m.name.count("/") == 1 and m.name.endswith("/PKG-INFO"):
                    raw = t.extractfile(m).read()
                    break
    elif path.name.endswith(".zip"):
        with zipfile.ZipFile(path) as z:
            for n in z.namelist():
                if n.count("/") == 1 and n.endswith("/PKG-INFO"):
                    raw = z.read(n)
                    break
    if raw is None:
        sys.exit(f"alloy: {path.name}: no METADATA/PKG-INFO found")
    m = email.parser.BytesParser().parsebytes(raw, headersonly=True)
    return m.get("Name", ""), m.get("Version", ""), m.get("Requires-Python", ""), m.get("Summary", "")


def cmd_pypi_upload(args):
    from .service import Upload

    repo = _repo(args)
    for p in map(Path, args.files):
        name, version, requires_python, summary = _dist_metadata(p)
        with open(p, "rb") as f:
            r = repo.pypi.upload(_cli_principal(), args.repo, {"name": name, "version": version,
                                 "requires_python": requires_python, "summary": summary}, Upload(p.name, f))
        print(f"{r['status']:9} {r['project']}=={r['version']}  {r['filename']}")


def cmd_pypi_list(args):
    repo = _repo(args)
    r = repo.repository(args.repo)
    for x in repo.db.connect().execute(
            "SELECT project, version, filename, size, yanked FROM pypi_files WHERE repository_id=? ORDER BY project, id",
            (r["id"],)):
        y = "" if x["yanked"] is None else f"  [yanked{': ' + x['yanked'] if x['yanked'] else ''}]"
        print(f"{x['project']:24} {x['version']:14} {x['filename']}{y}")


def cmd_pypi_remove(args):
    n = _repo(args).pypi.remove(_cli_principal(), args.repo, args.project, args.version, args.filename)
    print(f"removed {n} file(s) of {args.project} {args.version} from {args.repo}")


def cmd_pypi_yank(args):
    n = _repo(args).pypi.yank(args.repo, args.project, args.version, None if args.undo else (args.reason or ""))
    print(f"{'un-yanked' if args.undo else 'yanked'} {n} file(s) of {args.project} {args.version}")


def cmd_apt_upload(args):
    from .service import Upload

    files = [open(p, "rb") for p in args.files]
    try:
        res = _repo(args).apt.upload(_cli_principal(), args.repo, args.dist, args.component,
                                     [Upload(Path(p).name, f) for p, f in zip(args.files, files)])
    finally:
        for f in files:
            f.close()
    for r in res:
        print(f"{r['status']:9} {r['package']}={r['version']} [{r['architecture']}]  {r['filename']}")


def cmd_apt_remove(args):
    n = _repo(args).apt.remove(_cli_principal(), args.repo, args.dist, args.package, args.version, args.arch)
    print(f"removed {n} package file(s) from {args.repo}/{args.dist}")


def cmd_apt_copy(args):
    n = _repo(args).apt.copy(_cli_principal(), args.repo, args.source, args.dist, args.package, args.version)
    print(f"copied {n} file(s) of {args.package}={args.version} from {args.source} to {args.dist}")


def cmd_apt_list(args):
    repo = _repo(args)
    r = repo.repository(args.repo)
    for d in repo.apt.dists(r["id"]):
        print(f"{d['dist']}  (generated {d['generated']})")
        for p in d["packages"]:
            print(f"  {p['package']:30} {p['version']:20} {p['architecture']:8} {p['component']}")


def cmd_cache_stats(args):
    from .apt import AptProxy

    for s in AptProxy(_repo(args)).stats():
        print(f"{s['name']:20} {s['files']:7} files {s['bytes'] / 1024**3:8.2f} GiB  last used {s['last_access'] or 'never'}")


def cmd_cache_prune(args):
    from .apt import AptProxy

    max_bytes = int(args.max_gb * 1024**3) if args.max_gb is not None else None
    n, freed = AptProxy(_repo(args)).prune(max_bytes, args.unused_days)
    print(f"dropped {n} cached files, {freed / 1024**2:.1f} MiB")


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
    conn = _repo(args).db.connect()
    now = md.iso(md.utcnow())
    users = {u["id"]: u["username"] for u in conn.execute("SELECT id, username FROM users")}
    repos = {r["id"]: r["name"] for r in conn.execute("SELECT id, name FROM repositories")}
    for r in conn.execute("SELECT * FROM tokens ORDER BY id"):
        state = "revoked" if r["revoked"] else ("expired" if r["expires"] and r["expires"] <= now else "active")
        owner = f"user:{users.get(r['user_id'], '?')}" if r["user_id"] is not None else "server"
        where = ""
        if r["repositories"]:
            where = " in " + ",".join(repos.get(i, f"#{i}") for i in json.loads(r["repositories"]))
        print(f"{r['id']:4}  {r['name']:24} {state:8} {owner:16} {r['scopes']}{where}"
              f"  expires {r['expires'] or 'never'}  last used {r['last_used'] or 'never'}")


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


def cmd_export_build(args):
    repo = _repo(args)
    if repo.cfg.export_dir is None:
        sys.exit("export is off: set [export] dir (and repositories) in alloy.toml")
    name = repo.refresh_export(force=args.force, strict=True)
    print(f"published {repo.cfg.export_dir}/current -> {name}" if name else "export tree already up to date")


def cmd_export_status(args):
    from . import export

    repo = _repo(args)
    if repo.cfg.export_dir is None:
        print("export: off")
        return
    info = export.current_info(repo.cfg.export_dir)
    print(f"export dir:   {repo.cfg.export_dir}")
    print(f"repositories: {', '.join(repo.cfg.export_repositories) or '(none)'}")
    if info is None:
        print("current:      (not built yet; run `alloy export build`)")
    else:
        print(f"built:        {info['built']}")
        print(f"packages:     {', '.join(info['packages']) or '(none)'}")


def cmd_export_clear(args):
    from . import export

    repo = _repo(args)
    if repo.cfg.export_dir is None:
        sys.exit("export is off: nothing to clear")
    export.clear(repo.cfg.export_dir)
    print(f"removed every generation under {repo.cfg.export_dir}")


def cmd_sshkeys_list(args):
    repo = _repo(args)
    conn = repo.db.connect()
    rows = conn.execute("SELECT k.id, k.name, k.key_type, k.fingerprint, k.expires, k.revoked, u.username "
                        "FROM ssh_keys k JOIN users u ON u.id=k.user_id ORDER BY k.id").fetchall()
    for r in rows:
        state = "revoked" if r["revoked"] else ("expired" if r["expires"] and r["expires"] <= md.iso(md.utcnow()) else "active")
        print(f"{r['id']:4}  {r['username']:16} {state:8} {r['fingerprint']}  {r['name']}  expires {(r['expires'] or 'never')[:10]}")
    if not rows:
        print("no SSH keys enrolled")


def cmd_sshkeys_revoke(args):
    from . import sshkeys

    repo = _repo(args)
    with repo.db.connect() as conn:
        r = sshkeys.revoke(conn, None, args.id, actor="cli", audit=repo.audit, any_user=True)
    n = repo.write_ssh_keys(strict=True)
    print(f"revoked {r['fingerprint']}" + (f"; authorized_keys now has {n} key(s)" if n is not None else ""))


def cmd_sshkeys_write(args):
    repo = _repo(args)
    if repo.cfg.ssh_authorized_keys is None:
        sys.exit("set [export] ssh_authorized_keys in alloy.toml first")
    n = repo.write_ssh_keys(strict=True)
    print(f"wrote {repo.cfg.ssh_authorized_keys}: {n} key(s)")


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
    # Until a pass finds nothing new: `alloy storage pack` may be turning whole files into patches and back meanwhile.
    more = True
    while more:
        more = False
        for kind in ("sha256", "packed"):
            for p in sorted((cfg.blob_dir / kind).rglob("*")):
                t = dest / "blobs" / p.relative_to(cfg.blob_dir)
                if t.exists() or p.suffix == ".tmp" or not p.is_file():
                    continue
                t.parent.mkdir(parents=True, exist_ok=True)
                part = t.with_name(t.name + ".part")
                try:
                    shutil.copy2(p, part)
                except FileNotFoundError:  # packed or deleted just now
                    continue
                os.replace(part, t)
                copied += p.name != ".lock"
                more = True
    if args.include_keys:
        shutil.copytree(cfg.key_dir, dest / "keys", dirs_exist_ok=True)
        os.chmod(dest / "keys", 0o700)
    print(f"backup at {dest}: database + {copied} new blobs" + (" + online keys" if args.include_keys else ""))
    if cfg.storage.backend == "s3":
        print("  note: blobs live in the S3 bucket; this backup holds only the local cache of them. Back up the "
              "bucket with your provider's tools (R2/B2 versioning or replication).")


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
    from .storage import StorageUnavailable

    repo = Repository(cfg)
    bad = []
    for a in repo.db.connect().execute("SELECT DISTINCT sha256 FROM assets"):
        p = repo.storage.path(a["sha256"])
        if p.is_file():
            if crypto.sha256_hex(p.read_bytes()) != a["sha256"]:
                bad.append(a["sha256"])
        elif packed := repo.storage.packed.find(a["sha256"]):
            try:
                for base, patch in packed[:1]:
                    repo.storage.packed.run(a["sha256"], patch, repo.storage.path(base)).unlink()
            except StorageUnavailable as e:
                print(e, file=sys.stderr)
                bad.append(a["sha256"])
        elif not repo.storage.exists(a["sha256"]):  # S3: only in the bucket is fine
            bad.append(a["sha256"])
    if bad:
        sys.exit(f"restore finished but {len(bad)} blobs are missing or corrupt: {bad[:5]}")
    print("restore verified: database and every blob hash match")


def cmd_npm(args):
    from .auth import Principal

    repo = _repo(args)
    conn = repo.db.connect()
    r = _repo_row(conn, args.repo)
    if r["format"] != "npm" or r["type"] != "hosted":
        sys.exit(f"{args.repo} is not a hosted npm repository")
    if args.sub == "list":
        for p in repo.npm.summary(r["id"]):
            print(f"{p['package']:40} latest {p['latest']:14} {p['versions']:4} versions  {p['updated'][:10]}")
    elif args.sub == "remove":
        repo.npm.remove(Principal(0, "cli", ["admin"]), args.repo, args.package, args.version)
        print(f"removed {args.package}@{args.version} from {args.repo}")


def cmd_cargo(args):
    from .auth import Principal

    repo = _repo(args)
    r = _repo_row(repo.db.connect(), args.repo)
    if r["format"] != "cargo" or r["type"] != "hosted":
        sys.exit(f"{args.repo} is not a hosted Cargo repository")
    who = Principal(0, "cli", ["admin"])
    if args.sub == "list":
        for c in repo.cargo.summary(r["id"]):
            print(f"{c['name']:40} latest {c['latest']:14} {c['versions']:4} versions  {c['updated'][:10]}"
                  + ("  yanked" if c["yanked"] else ""))
    elif args.sub == "yank":
        repo.cargo.yank(who, args.repo, args.crate, args.version, not args.undo)
        print(f"{'unyanked' if args.undo else 'yanked'} {args.crate} {args.version} in {args.repo}")
    elif args.sub == "remove":
        repo.cargo.remove(who, args.repo, args.crate, args.version)
        print(f"removed {args.crate} {args.version} from {args.repo}")


def cmd_docker(args):
    from .auth import Principal

    repo = _repo(args)
    r = _repo_row(repo.db.connect(), args.repo)
    if r["format"] != "docker" or r["type"] != "hosted":
        sys.exit(f"{args.repo} is not a hosted Docker repository")
    if args.sub == "list":
        for i in repo.docker.images(r["id"]):
            for t in i["tags"]:
                print(f"{i['name'] + ':' + t['tag']:50} {t['size'] / 1024**2:9.1f} MiB  {t['updated'][:10]}  {t['digest']}")
            if not i["tags"]:
                print(f"{i['name']:50} no tags, {i['size'] / 1024**2:.1f} MiB")
    elif args.sub == "remove":
        image, at, ref = args.image.partition("@")
        if not at:
            image, _, ref = args.image.rpartition(":")
        if not image or not ref:
            sys.exit("name one tag (app:1.0) or digest (app@sha256:...)")
        repo.docker.remove(Principal(0, "cli", ["admin"]), args.repo, image, ref)
        print(f"removed {args.image} from {args.repo}")
    elif args.sub == "prune":
        gone = repo.docker.prune(args.repo, args.days, args.dry_run)
        for g in gone:
            print(("would remove " if args.dry_run else "removed ") + g)
        print(f"{len(gone)} manifests without a tag for {args.days:g} days")


def cmd_nuget(args):
    from .auth import Principal

    repo = _repo(args)
    r = _repo_row(repo.db.connect(), args.repo)
    if r["format"] != "nuget" or r["type"] != "hosted":
        sys.exit(f"{args.repo} is not a hosted NuGet repository")
    who = Principal(0, "cli", ["admin"])
    if args.sub == "list":
        for p in repo.nuget.summary(r["id"]):
            print(f"{p['name']:40} latest {p['latest']:14} {p['versions']:4} versions  {p['updated'][:10]}"
                  + ("  unlisted" if p["unlisted"] else ""))
    elif args.sub == "push":
        for path in args.file:
            with open(path, "rb") as f:
                done = repo.nuget.publish(who, args.repo, f)
            print(f"pushed {done['id']} {done['version']} to {args.repo}")
    elif args.sub == "unlist":
        repo.nuget.set_listed(who, args.repo, args.package, args.version, args.undo)
        print(f"{'listed' if args.undo else 'unlisted'} {args.package} {args.version} in {args.repo}")
    elif args.sub == "remove":
        repo.nuget.remove(who, args.repo, args.package, args.version)
        print(f"removed {args.package} {args.version} from {args.repo}")


def cmd_storage(args):
    repo = _repo(args)
    st = repo.storage
    if args.sub == "status":
        for k, v in st.status().items():
            print(f"{k:18} {v}")
        return
    if args.sub in ("pack", "unpack", "check"):
        return _storage_packing(args, repo)
    if st.kind != "s3":
        sys.exit("only for [storage] backend = \"s3\"")
    if args.sub == "push":
        up, checked = st.push()
        st.flush_pending()  # push uploaded everything, queued files included
        print(f"{checked} local blobs checked, {up} uploaded to {st.bucket}")
    elif args.sub == "prune-local":
        n, freed = st.prune_local()
        print(f"dropped {n} local copies ({freed} bytes); the bucket keeps them")


def _storage_packing(args, repo):
    import signal

    from .. import delta
    from .packing import Packer

    packer = Packer(repo)
    if not delta.available():
        sys.exit("packing needs the zstandard package: pip install zstandard")
    if hasattr(os, "geteuid") and os.geteuid() != repo.cfg.data_dir.stat().st_uid:
        sys.exit(f"run this as the user that owns {repo.cfg.data_dir}, or the server can't read what it writes")
    # A stop request (systemd) ends the run in an orderly way.
    signal.signal(signal.SIGTERM, lambda *_: sys.exit("stopped"))
    if args.sub == "check":
        n, bad = packer.check(lambda sha, why: print(f"{sha}: {why}", flush=True))
        print(f"{n} files checked, {bad} problems")
        sys.exit(1 if bad else 0)
    if args.sub == "unpack":
        n, failed = packer.unpack_all(lambda sha, why: print(f"{sha}: {why or 'whole again'}", flush=True))
        print(f"{n} files unpacked, {failed} failed")
        sys.exit(1 if failed else 0)
    if not repo.cfg.packing.enabled:
        sys.exit("packing is off: set enabled = true under [packing] in alloy.toml")

    def show(a, base, size):
        what = f"{a['size']} -> {size} bytes ({100 * size / a['size']:.0f}%)" if size else "not worth it"
        print(f"{a['package']} {a['version']}  {a['name']} from {base['version']}: {what}", flush=True)

    r = packer.pack(show, args.max_minutes * 60)
    if any(r.values()):
        print(f"{r['packed']} packed ({r['saved']} bytes saved), {r['skipped']} not worth it, {r['failed']} failed, "
              f"{r['unpacked']} made whole again" + ("; out of time, the next run goes on" if r["out_of_time"] else ""))
    if r["failed"]:
        sys.exit(1)


def cmd_delta(args):
    from .. import delta

    repo = _repo(args)
    store = repo.deltas
    if args.sub == "status":
        for k, v in store.status().items():
            print(f"{k:18} {v}")
        return
    if args.sub == "clear":
        print(f"removed {store.clear()} files from {store.dir}")
        return
    if not store.cfg.enabled:
        sys.exit("deltas are off: set enabled = true under [deltas] in alloy.toml")
    if not delta.available():
        sys.exit("deltas need the zstandard package: pip install zstandard")

    def show(pair, size):
        what = f"{size} of {pair['size']} bytes ({100 * size / pair['size']:.0f}%)" if size else "not worth it"
        print(f"{pair['package']} {pair['from_version']} -> {pair['version']}  {pair['name']}: {what}", flush=True)

    r = store.build(show)
    if r.get("busy"):
        print("another build is running")
        return
    if any(r.values()):
        print(f"{r['built']} built, {r['skipped']} not worth it, {r['failed']} failed, {r['removed']} old ones removed")
    if r["failed"]:
        sys.exit(1)


def cmd_serve(args):
    import uvicorn

    from .app import create_app

    cfg = config_mod.load(args.config)
    uvicorn.run(create_app(cfg), host=args.host or cfg.host, port=args.port or cfg.port,
                proxy_headers=True, forwarded_allow_ips=",".join(cfg.trusted_proxies), workers=1)


def build_parser() -> argparse.ArgumentParser:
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
    p.add_argument("--next", action="store_true",
                   help="generate the NEXT keys for a rollover without touching the ones in use")
    keyopts(p)
    p.set_defaults(fn=cmd_keys_generate_online)
    p = keys.add_parser("activate-online", help="switch to the --next online keys once the root lists them")
    p.set_defaults(fn=cmd_keys_activate_online)
    p = keys.add_parser("status", help="root expiry and which keys are in use, pending and certified")
    p.set_defaults(fn=cmd_keys_status)
    p = keys.add_parser("add-apt", help="roll in a new apt key: sign with it alongside the current one(s)")
    p.add_argument("--uid", default="Alloy apt signing key (alloy.tg11.org)")
    p.add_argument("--extra-entropy", help="device or file to MIX into os.urandom")
    p.add_argument("--extra-bytes", type=int, default=64)
    p.set_defaults(fn=cmd_keys_add_apt)
    p = keys.add_parser("retire-apt", help="stop signing with an apt key (after clients have its successor)")
    p.add_argument("fingerprint")
    p.set_defaults(fn=cmd_keys_retire_apt)
    p = keys.add_parser("generate-apt", help="generate this server's OpenPGP key for signing hosted apt repositories")
    p.add_argument("--uid", default="Alloy apt signing key (alloy.tg11.org)")
    p.add_argument("--force", action="store_true", help="rotate: replace the existing key and re-sign every dist")
    p.add_argument("--extra-entropy", help="device or file to MIX into os.urandom")
    p.add_argument("--extra-bytes", type=int, default=64)
    p.set_defaults(fn=cmd_keys_generate_apt)

    root = sub.add_parser("root").add_subparsers(dest="sub", required=True)
    p = root.add_parser("create", help="build and sign root metadata (.alroot), offline")
    p.add_argument("--root-key", action="append", required=True, help="new root private key file(s)")
    p.add_argument("--old-root-key", action="append", help="previous root key(s), when rotating")
    p.add_argument("--release-pub", action="append", required=True)
    p.add_argument("--timestamp-pub", action="append", required=True)
    p.add_argument("--apt-key", action="append",
                   help="OpenPGP public key (apt.asc from `alloy keys generate-apt`) to certify for apt; repeatable")
    p.add_argument("--version", type=int, default=1)
    p.add_argument("--previous", help="root N-1 file: record its hash in this root (prefer `root renew`)")
    p.add_argument("--expires-days", type=int, default=365)
    p.add_argument("--out", default="root" + formats.EXT_ROOT, help="root.alroot (default) or legacy root.json")
    p.set_defaults(fn=cmd_root_create)
    p = root.add_parser("renew", help="root N+1 from root N: new expiry, optional key changes, hash-linked (offline)")
    p.add_argument("--previous", required=True, help="the current root (.alroot or root-vN.json)")
    p.add_argument("--root-key", action="append", required=True, help="current root private key file(s)")
    p.add_argument("--new-root-key", action="append", help="replace the root key: new private key file(s)")
    p.add_argument("--release-pub", action="append", help="add a release key (e.g. release.next.pub)")
    p.add_argument("--timestamp-pub", action="append", help="add a timestamp key")
    p.add_argument("--drop-pub", action="append", help="remove a key (its .pub) from every role")
    p.add_argument("--revoke-pub", action="append",
                   help="remove AND revoke a key: never trusted again, not even for old bundles (leaked keys)")
    p.add_argument("--apt-key", action="append", help="certify the apt key(s) in this .asc too")
    p.add_argument("--drop-apt-key", action="append", help="stop certifying an apt key fingerprint")
    p.add_argument("--expires-days", type=int, default=365)
    p.add_argument("--out", help="default root-vN.alroot")
    p.set_defaults(fn=cmd_root_renew)
    p = root.add_parser("sign", help="add signatures to a .alroot (or root.json)")
    p.add_argument("file")
    p.add_argument("--key", action="append", required=True)
    p.set_defaults(fn=cmd_root_sign)
    p = root.add_parser("import", help="install a signed .alroot (or root.json) on this server")
    p.add_argument("file")
    p.set_defaults(fn=cmd_root_import)

    repo = sub.add_parser("repo").add_subparsers(dest="sub", required=True)
    p = repo.add_parser("create", help="e.g. `repo create ubuntu --type proxy --format apt --upstream http://archive.ubuntu.com/ubuntu`")
    p.add_argument("name")
    p.add_argument("--type", default="hosted", choices=("hosted", "proxy", "group"))
    p.add_argument("--format", default="raw", choices=("raw", "apt", "hf", "pypi", "snap", "github", "npm", "cargo", "nuget", "docker", "go", "maven", "conda", "iso"),
                   help="hf = Hugging Face Hub proxy; pypi = Python packages (pip index); snap = Snap Store proxy;"
                        " github = GitHub Releases proxy; npm = npm registry; cargo = Rust crates;"
                        " nuget = NuGet and Chocolatey packages; docker = container images;"
                        " go = Go module proxy; maven = Maven repository proxy (Maven, Gradle); conda = Conda channel proxy (conda, mamba, pixi);"
                        " iso = Linux install images")
    p.add_argument("--upstream", help="proxy: upstream base URL, or ppa:OWNER/NAME for a Launchpad PPA (apt)")
    p.add_argument("--arch", action="append", help="hosted apt: architectures always indexed (default amd64, arm64)")
    p.add_argument("--origin")
    p.add_argument("--label")
    p.add_argument("--description")
    p.add_argument("--max-file-mb", type=float, help="hf/pypi/github/npm/cargo/nuget/docker/go/maven/conda/iso proxy: cache files up to this size (default 512; iso 8192); bigger ones redirect upstream")
    p.add_argument("--files-upstream", help="pypi proxy: where the index's files live (default https://files.pythonhosted.org)")
    p.add_argument("--allow", action="append",
                   help="github/docker proxy: only mirror these projects or images (OWNER/NAME, shell-style globs allowed);"
                        " iso proxy: only these distributions, e.g. ubuntu; repeat")
    p.add_argument("--mirror", action="append", metavar="NAME=URL",
                   help="iso proxy: get a distribution from another mirror, e.g. debian=https://mirror.example/debian-cd; repeat")
    p.add_argument("--username", help="docker proxy: user name for the upstream registry, with --token-file")
    p.add_argument("--token-service", metavar="HOST",
                   help="docker proxy: host of the registry's token service, if it is on another site than the registry"
                        " (the login is sent only to the registry's own site or this host)")
    p.add_argument("--token-file", help="github proxy: file holding a GitHub token, for the API's higher rate limit;"
                                        " docker proxy: file holding the access token of --username")
    p.add_argument("--member", action="append", help="group: a member repository; repeat, in lookup order")
    p.set_defaults(fn=cmd_repo_create)
    repo.add_parser("list").set_defaults(fn=cmd_repo_list)
    p = repo.add_parser("set", help="change a repository's owner or visibility")
    p.add_argument("name")
    p.add_argument("--owner", help="username (after their first sign-in), org:NAME for an organization, or none")
    p.add_argument("--visibility", choices=("public", "private"))
    p.set_defaults(fn=cmd_repo_set)
    p = repo.add_parser("member", help="let a signed-in user see (read) or publish to (write) a repository")
    p.add_argument("name")
    p.add_argument("username")
    p.add_argument("role", choices=("read", "write", "admin", "remove"))
    p.set_defaults(fn=cmd_repo_member)
    p = repo.add_parser("group", help="set a group repository's members, in lookup order")
    p.add_argument("name")
    p.add_argument("members", nargs="+")
    p.set_defaults(fn=cmd_repo_group)

    wh = sub.add_parser("webhook", help="post to Discord, Slack or a URL when something is published").add_subparsers(
        dest="sub", required=True)
    p = wh.add_parser("list")
    p.add_argument("repository")
    p = wh.add_parser("add", help="e.g. `webhook add huefox https://discord.com/api/webhooks/...`")
    p.add_argument("repository")
    p.add_argument("url")
    p.add_argument("--event", action="append", choices=("publish", "promote", "delete", "yank"),
                   help="repeat for several (default: publish and promote)")
    p.add_argument("--packages", help="package glob, e.g. misery-* (default: every package)")
    p.add_argument("--kind", choices=("discord", "slack", "json"), help="default: picked from the URL")
    p.add_argument("--secret", help="HMAC secret for X-Alloy-Signature-256 (json: generated if left out)")
    p.add_argument("--name", help="a label, e.g. #releases")
    for name in ("remove", "enable", "disable", "test", "deliveries"):
        p = wh.add_parser(name)
        p.add_argument("repository")
        p.add_argument("id", type=int)
        if name == "deliveries":
            p.add_argument("--limit", type=int, default=20)
    for p in wh.choices.values():
        p.set_defaults(fn=cmd_webhook)

    org = sub.add_parser("org", help="organizations: people who own repositories together").add_subparsers(dest="sub", required=True)
    p = org.add_parser("create")
    p.add_argument("name")
    p.add_argument("--owner", help="first owner (a username, after their first sign-in)")
    p.add_argument("--display-name")
    p.add_argument("--description")
    p.set_defaults(fn=cmd_org_create)
    org.add_parser("list").set_defaults(fn=cmd_org_list)
    p = org.add_parser("member", help="owner = manage + admin in its repos, maintainer = write, member = read")
    p.add_argument("name")
    p.add_argument("username")
    p.add_argument("role", choices=("owner", "maintainer", "member", "remove"))
    p.set_defaults(fn=cmd_org_member)
    p = org.add_parser("delete", help="only once it owns no repositories")
    p.add_argument("name")
    p.set_defaults(fn=cmd_org_delete)

    user = sub.add_parser("user", help="people who signed in with TG11-Accounts").add_subparsers(dest="sub", required=True)
    user.add_parser("list").set_defaults(fn=cmd_user_list)
    p = user.add_parser("set")
    p.add_argument("username")
    p.add_argument("--admin", choices=("on", "off"))
    p.add_argument("--disabled", choices=("on", "off"), help="on also ends their sessions")
    p.set_defaults(fn=cmd_user_set)

    support = sub.add_parser("support", help="messages sent through the /support form").add_subparsers(dest="sub", required=True)
    p = support.add_parser("list", help="newest first; open ones unless --all")
    p.add_argument("--all", action="store_true")
    p.add_argument("--short", action="store_true", help="one line each, without the message")
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(fn=cmd_support_list)
    p = support.add_parser("close", help="mark messages handled (or --reopen, or --delete them)")
    p.add_argument("ids", nargs="+", type=int)
    p.add_argument("--reopen", action="store_true")
    p.add_argument("--delete", action="store_true", help="remove them for good, e.g. on a deletion request")
    p.set_defaults(fn=cmd_support_close)

    pypi = sub.add_parser("pypi", help="hosted Python repositories").add_subparsers(dest="sub", required=True)
    p = pypi.add_parser("upload", help="add wheels / sdists (name and version are read from their metadata)")
    p.add_argument("repo")
    p.add_argument("files", nargs="+")
    p.set_defaults(fn=cmd_pypi_upload)
    p = pypi.add_parser("list")
    p.add_argument("repo")
    p.set_defaults(fn=cmd_pypi_list)
    p = pypi.add_parser("remove", help="delete a version's files for good (all of them unless --filename)")
    p.add_argument("repo")
    p.add_argument("project")
    p.add_argument("version")
    p.add_argument("--filename")
    p.set_defaults(fn=cmd_pypi_remove)
    p = pypi.add_parser("yank", help="hide a version from resolvers unless pinned exactly (PEP 592)")
    p.add_argument("repo")
    p.add_argument("project")
    p.add_argument("version")
    p.add_argument("--reason")
    p.add_argument("--undo", action="store_true", help="un-yank")
    p.set_defaults(fn=cmd_pypi_yank)

    apt = sub.add_parser("apt", help="hosted apt repositories").add_subparsers(dest="sub", required=True)
    p = apt.add_parser("upload", help="add .deb files to a distribution")
    p.add_argument("repo")
    p.add_argument("files", nargs="+")
    p.add_argument("--dist", required=True)
    p.add_argument("--component", default="main")
    p.set_defaults(fn=cmd_apt_upload)
    p = apt.add_parser("remove", help="remove a package (all versions unless --version)")
    p.add_argument("repo")
    p.add_argument("package")
    p.add_argument("--dist", required=True)
    p.add_argument("--version")
    p.add_argument("--arch")
    p.set_defaults(fn=cmd_apt_remove)
    p = apt.add_parser("copy", help="promote package=version from one dist to another")
    p.add_argument("repo")
    p.add_argument("package")
    p.add_argument("version")
    p.add_argument("--from", dest="source", required=True)
    p.add_argument("--to", dest="dist", required=True)
    p.set_defaults(fn=cmd_apt_copy)
    p = apt.add_parser("list")
    p.add_argument("repo")
    p.set_defaults(fn=cmd_apt_list)
    p = apt.add_parser("keyring-deb", help="build the archive-keyring .deb with every certified apt key")
    p.add_argument("--repo", default="tg11", help="hosted apt repository the sources file points at")
    p.add_argument("--suite", default="stable")
    p.add_argument("--name", default="tg11-archive-keyring")
    p.add_argument("--version", help="default YYYY.MM.DD-N, N one past what the repository has today")
    p.add_argument("--keyring-path", help="default /usr/share/keyrings/<name>.asc")
    p.add_argument("--sources-path", help="default /etc/apt/sources.list.d/<name minus -archive-keyring>.sources")
    p.add_argument("--no-sources", action="store_true", help="ship only the keyring, no .sources file")
    p.add_argument("--out", default=".")
    p.add_argument("--upload", action="append", metavar="DIST", help="also upload it to this dist (repeatable)")
    p.set_defaults(fn=cmd_apt_keyring_deb)

    cache = sub.add_parser("cache", help="proxy repository cache").add_subparsers(dest="sub", required=True)
    cache.add_parser("stats").set_defaults(fn=cmd_cache_stats)
    p = cache.add_parser("prune")
    p.add_argument("--max-gb", type=float)
    p.add_argument("--unused-days", type=int)
    p.set_defaults(fn=cmd_cache_prune)

    tok = sub.add_parser("token").add_subparsers(dest="sub", required=True)
    p = tok.add_parser("create")
    p.add_argument("--name", required=True)
    p.add_argument("--scope", action="append", required=True, help="read|publish|promote|delete:<package glob>, or admin; e.g. publish:misery-* (repeatable)")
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
    ex = sub.add_parser("export", help="read-only tree of public releases for rsync/SFTP").add_subparsers(
        dest="sub", required=True)
    p = ex.add_parser("build", help="rebuild now (also happens on publish, promote, delete and hourly)")
    p.add_argument("--force", action="store_true", help="rebuild even if nothing changed")
    p.set_defaults(fn=cmd_export_build)
    ex.add_parser("status", help="what the export holds").set_defaults(fn=cmd_export_status)
    ex.add_parser("clear", help="remove the whole tree (e.g. after turning export off)").set_defaults(fn=cmd_export_clear)
    sk = sub.add_parser("ssh-keys", help="SSH keys people enrolled for the read-only rsync service").add_subparsers(
        dest="sub", required=True)
    sk.add_parser("list").set_defaults(fn=cmd_sshkeys_list)
    p = sk.add_parser("revoke", help="revoke a key by id (takes effect on the next connection)")
    p.add_argument("id", type=int)
    p.set_defaults(fn=cmd_sshkeys_revoke)
    sk.add_parser("write", help="rewrite the service's authorized_keys file now").set_defaults(fn=cmd_sshkeys_write)
    p = sub.add_parser("audit")
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(fn=cmd_audit)
    npm = sub.add_parser("npm", help="hosted npm repositories").add_subparsers(dest="sub", required=True)
    p = npm.add_parser("list")
    p.add_argument("repo")
    p.set_defaults(fn=cmd_npm)
    p = npm.add_parser("remove", help="delete one published version for good (npm unpublish isn't served)")
    p.add_argument("repo")
    p.add_argument("package")
    p.add_argument("version")
    p.set_defaults(fn=cmd_npm)
    cargo = sub.add_parser("cargo", help="hosted Cargo (Rust crate) repositories").add_subparsers(
        dest="sub", required=True)
    p = cargo.add_parser("list")
    p.add_argument("repo")
    p.set_defaults(fn=cmd_cargo)
    p = cargo.add_parser("yank", help="stop new builds from picking a version (same as cargo yank)")
    p.add_argument("repo")
    p.add_argument("crate")
    p.add_argument("version")
    p.add_argument("--undo", action="store_true")
    p.set_defaults(fn=cmd_cargo)
    p = cargo.add_parser("remove", help="delete one published version for good; builds locked to it break")
    p.add_argument("repo")
    p.add_argument("crate")
    p.add_argument("version")
    p.set_defaults(fn=cmd_cargo)
    docker = sub.add_parser("docker", help="hosted Docker image repositories").add_subparsers(dest="sub", required=True)
    p = docker.add_parser("list")
    p.add_argument("repo")
    p.set_defaults(fn=cmd_docker)
    p = docker.add_parser("remove", help="delete a tag, or an image and all its tags by digest")
    p.add_argument("repo")
    p.add_argument("image", help="app:1.0 or app@sha256:...")
    p.set_defaults(fn=cmd_docker)
    p = docker.add_parser("prune", help="delete images that have had no tag for a while (what `latest` used to be)")
    p.add_argument("repo")
    p.add_argument("--days", type=float, default=30)
    p.add_argument("--dry-run", action="store_true", help="only show what would go")
    p.set_defaults(fn=cmd_docker)
    nuget = sub.add_parser("nuget", help="hosted NuGet and Chocolatey repositories").add_subparsers(
        dest="sub", required=True)
    p = nuget.add_parser("list")
    p.add_argument("repo")
    p.set_defaults(fn=cmd_nuget)
    p = nuget.add_parser("push", help="publish .nupkg files on the server itself")
    p.add_argument("repo")
    p.add_argument("file", nargs="+")
    p.set_defaults(fn=cmd_nuget)
    p = nuget.add_parser("unlist", help="hide a version from searches and from `latest` (same as nuget delete)")
    p.add_argument("repo")
    p.add_argument("package")
    p.add_argument("version")
    p.add_argument("--undo", action="store_true")
    p.set_defaults(fn=cmd_nuget)
    p = nuget.add_parser("remove", help="delete one published version for good; projects locked to it break")
    p.add_argument("repo")
    p.add_argument("package")
    p.add_argument("version")
    p.set_defaults(fn=cmd_nuget)
    storage = sub.add_parser("storage", help="blob storage (local disk or an S3/R2 bucket)").add_subparsers(
        dest="sub", required=True)
    storage.add_parser("status", help="backend, bucket and local cache size").set_defaults(fn=cmd_storage)
    storage.add_parser("push", help="S3: upload every local blob the bucket lacks (after switching to S3)"
                       ).set_defaults(fn=cmd_storage)
    storage.add_parser("prune-local", help="S3: trim local copies to local_cache_bytes now").set_defaults(fn=cmd_storage)
    p = storage.add_parser("pack", help="keep files of old versions as patches (run it from a timer)")
    p.add_argument("--max-minutes", type=float, default=0, help="start no new file after this long (default: no limit)")
    p.set_defaults(fn=cmd_storage)
    storage.add_parser("unpack", help="make every packed file whole again").set_defaults(fn=cmd_storage)
    storage.add_parser("check", help="read every stored file, rebuild every packed one, and compare the hashes"
                       ).set_defaults(fn=cmd_storage)
    dl = sub.add_parser("delta", help="patches between versions, so alloyctl downloads only what changed"
                        ).add_subparsers(dest="sub", required=True)
    dl.add_parser("build", help="build missing patches and drop old ones (run it from a timer)").set_defaults(fn=cmd_delta)
    dl.add_parser("status", help="how many there are and what they take").set_defaults(fn=cmd_delta)
    dl.add_parser("clear", help="delete them all; published files are not touched").set_defaults(fn=cmd_delta)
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

    return ap


def main(argv=None):
    args = build_parser().parse_args(argv)
    from .service import AlloyError

    try:
        args.fn(args)
    except (AlloyError, md.MetadataError, ValueError, FileNotFoundError, FileExistsError) as e:
        sys.exit(f"alloy: {e}")


if __name__ == "__main__":
    main()
