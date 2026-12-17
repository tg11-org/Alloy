# ADR 1: How clients synchronize releases (HTTPS sync, rsync, SFTP)

* **Status:** accepted for option A (shipped in 0.10.0 as `alloyctl sync`); options B and C are proposals,
  not implemented, and need the server owner's approval before any SSH change.
* **Date:** 2026-12-17

## Context

People want to publish once to Alloy and then bring one release or channel of a package to many machines,
updating them incrementally: `rsync`-style, with dry runs, verification and opt-in deletion. Many of them
already use `rsync`, `scp` and `sftp` daily and would like those tools to work too.

What Alloy has today:

* An HTTPS API behind the existing web front end. Package manifests are signed (TUF-style root, release and
  timestamp roles; Ed25519 plus SLH-DSA). Every asset in a manifest has a name, size and SHA-256, and each
  version is immutable. Channels (`stable`, `testing`, ...) point at versions.
* Assets are flat file names (the server only accepts names like `app.bin`, never paths), stored by content
  hash in a private blob store that is never exposed directly.
* Reads of a private package need a signed-in browser session or an API token that may act on that package.
* No SSH access for clients of any kind. The server's administrative SSH access is deliberately narrow and
  must not change as a side effect of this work.

## Options

### A. Native, manifest-aware sync over the existing HTTPS API

`alloyctl sync pkg@ref ./dir` verifies the signed manifest, pins the channel to one version, compares the
folder file by file (size, then SHA-256, with a local record to skip re-hashing), downloads only missing or
changed files to temporary names, checks them, and renames them into place. Deletion is opt-in and limited to
files a previous sync wrote.

* **Security:** no new listener, account or credential type; uses existing TLS, tokens and ACLs. Integrity
  comes from the signed manifest, end to end, independent of the transport.
* **Consistency:** one manifest, one version, immutable file URLs: a channel move mid-transfer cannot mix
  releases.
* **Efficiency:** whole-file granularity. A changed file is downloaded in full; there is no rolling-checksum
  delta. Fine for releases made of many files or of files that change wholesale (archives, binaries).
* **Clients:** needs `alloyctl` (Python 3.10+). Standard `rsync`/`sftp` cannot use it.
* **Server impact:** none. A client-only release.

### B. `rrsync -ro` through the existing `sshd`, scoped with `Match User`

A dedicated unprivileged account (e.g. `alloy-sync`) whose `authorized_keys` entries carry
`restrict,command="rrsync -ro <export root>"`, plus a `Match User` block disabling forwarding and TTYs. Alloy
writes a sanitized, per-release export tree (hard links or copies of public files only) that the account can
read and nothing else.

* **Security:** changes the shared, sensitive `sshd` that administrators rely on. Any mistake in `Match`
  ordering, `AllowUsers`/`AllowGroups`, or key options can lock out the owner or widen access. Needs effective
  config checks (`sshd -T -C user=...,host=...,addr=...`) for every principal, a held-open admin session and
  console recovery during the change.
* **Authorization:** one Unix account cannot enforce per-user Alloy ACLs. Without extra machinery it is only
  safe for packages that are public anyway. Per-key exports (a forced command per key, each pointing at a
  different export root) work but must be generated and revoked from Alloy's database.
* **Efficiency:** real rsync delta transfer, any stock `rsync` client.
* **Integrity:** rsync's own checks only; clients must still verify against the signed manifest (e.g. run
  `alloyctl sync --verify` afterwards, or a `SHA256SUMS` file signed by Alloy) to get the same guarantees as A.

### C. A separate SSH service bound to loopback, reached only through an access-controlled tunnel

A second `sshd` (own config, host key, port on `127.0.0.1`, own systemd unit) that only serves the restricted
export, published through the existing tunnel under its own hostname and its own access policy. The admin
`sshd` is untouched.

* **Security:** the strongest separation of B's options. Its own rollback boundary (stop one unit), no
  change to admin access, no public port. The tunnel's access policy is the network gate; the service still
  needs its own key authorization and forced commands. Clients need the tunnel client (e.g. `cloudflared
  access ssh`) as a `ProxyCommand`.
* **Authorization and integrity:** as B. Per-client keys mapped to per-package exports; no shared private key.
* **SFTP:** a second `Match User` (or a third instance) with `ForceCommand internal-sftp -R` and a
  `ChrootDirectory` can offer read-only browsing. It cannot share an account with the `rrsync` forced command.
* **Cost:** most moving parts: an export builder, key enrolment and revocation in Alloy, a host key that
  clients pin explicitly, one more service to monitor.

## Decision

1. **Ship A now** (`alloyctl sync`). It meets the core needs (verified, incremental at file level, dry run,
   opt-in delete, private packages) with no server change at all.
2. **If stock `rsync`/`sftp` access is still wanted, prefer C over B**, so the administrative `sshd` is never
   edited. Limit the first export to public packages. Nothing in C is applied until the server owner has
   reviewed the discovery results and the exact change set, and approved it.
3. Do not describe A as rsync delta sync. If byte-level deltas become important, the better long-term fit is
   content-defined chunking in Alloy's own storage and download API, which also helps the HTTPS path.

## Consequences

* Clients that want verified deployments use `alloyctl sync`; scripts get `--json` and `--dry-run`.
* Read requests from `alloyctl` now send the client's token when one is configured, so `pull`, `export` and
  `sync` work for private packages (previously only browser sessions could read them in practice).
* Private reads still need a token that may publish, promote or delete the package. A read-only token scope
  (`read:<glob>`) is a sensible follow-up so deploy machines do not hold write rights.
* Whole-file transfer only; no resume inside one large file yet (HTTP `Range` is a possible follow-up).
