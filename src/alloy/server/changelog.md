## 0.33.1 — 2027-01-02

- Behind Apache, a big upload with a wrong or expired token got `502` instead of Alloy's own message. It now gets `413` and
  the reason.

## 0.33.0 — 2027-01-01

**The proxies leave room on the disk.**

- Proxies keep `[proxy] min_free_bytes` (15 GiB, or a tenth of a small disk) free. With less, downloads still work, but no
  copy of them is kept until there is room again. Running downloads count too.
- New limits: `[proxy] max_files` (200,000 cached files), and `[proxy] max_file_bytes` (2 GiB) for apt and snap. Bigger files
  are passed on without keeping a copy.
- Unfinished files of downloads that a restart cut off are deleted.
- Rate limits and the support form's hourly limit treat an IPv6 /64 network as one visitor.
- Requests without a valid token can send at most 1 MiB as a form and 16 MiB otherwise (`413`).

The new settings have defaults, so no configuration change is needed. No database change.

## 0.32.0 — 2027-01-01

**Conda, mamba and pixi.** A Conda proxy at `/conda/<repo>/` caches conda-forge, bioconda or any other channel for conda, mamba,
micromamba and pixi. Put its address in `~/.condarc` or `pixi.toml`; the repository's page shows the lines to copy. What was
installed through Alloy once can be installed again while the channel is down. It reads the new sharded indexes as well as
whole ones, and works with private repositories and read-only tokens. It is a proxy only: publishing your own conda packages to
Alloy is not possible yet. See the "Conda, mamba and pixi" guide.

No database change.

## 0.31.0 — 2027-01-01

**A stats page.** `/stats` shows downloads per day, how much of what the proxies were asked for came from the cache, how
much each repository keeps, and what was published lately, for the last 7, 30 or 90 days. You see the repositories you can read.
Site admins also see the server: free disk space, each cache against its limit, memory, and the latest errors, such as an
upstream that doesn't answer.

Alloy now counts downloads for every kind of repository, not only its own packages. It counts per repository and day, without IP
addresses or who asked. Downloads that Cloudflare answers by itself don't reach Alloy and aren't counted. The privacy policy
says so too (version 1.1).

Database: two new tables (schema 15), filled with the download counts that were already there. Going back to an older version
works; it ignores them.

## 0.30.3 — 2027-01-01

Fixes from trying more package tools against Alloy.

- **npm, scopes behind Apache:** with `deploy/apache-alloy.conf`, Apache itself answered `404` for packages with a scope
  (`@scope/name`), because npm asks for them with `%2f`. The file now has `AllowEncodedSlashes NoDecode` and `nocanon`; an
  installed copy needs the same two changes.
- **npm, private repositories:** `npm login` works, and a token with only `publish:` can publish, as with twine.
- **npm, groups:** a group's package documents give tarball addresses at the group instead of its member, so Yarn 1 can
  install from a private group. A version that the hosted member doesn't have is never taken from a public package of the same name.
- **Hugging Face:** when a model got a new commit that left a file as it was, Alloy kept naming the old commit for that file.
  Clients that fetch single files then stayed at the old version.
- **GitHub releases:** tags with a slash, such as `cli/v2.0.0`, work.
- **ISOs, GitHub source archives:** `curl -OJ` saves the first download under its real name too, not only later ones.
- **alloyctl:** `snap-download` sends its token, so it works with a private snap repository.

## 0.30.2 — 2027-01-01

**Gradle builds keep working while the upstream is down.** Gradle looks for a jar with every plugin, and most plugins are
only a pointer to another package without one. Alloy passed an unreachable upstream on as an error, so a build stopped even
with everything it needed in Alloy's cache. Alloy now remembers which files a release doesn't have and keeps answering "not
found". The guides also have corrected token instructions for Yarn 2+, `dotnet nuget push` to a private repository, and
Maven tokens limited to some packages.

No database change.

## 0.30.1 — 2026-12-30

**Pages fit your screen.** Long names, versions, links and hashes now wrap instead of pushing a page wider than a phone.
On phones, the package lists, a version's downloads and the file listings show each name on its own line with the details
under it. On larger screens, SHA-256 sums, descriptions and the token, audit and repository tables of the admin pages fit
next to each other, so the last columns are no longer out of sight.

No database change.

## 0.30.0 — 2026-12-30

**Linux ISOs: the distribution's signature is checked.** Alloy now comes with the OpenPGP keys of Ubuntu, Debian, Fedora, Arch,
Linux Mint and Alpine, and hands out an image only if the distribution signed it: the list of checksums, or for Arch and Alpine
the image itself, before the last piece is sent. The page of an ISO proxy shows who signed each image that is kept, `latest.json`
has a `signature`, and downloads carry `X-Alloy-Signature`. An image that can't be verified is an error with the reason;
`[iso] require_signatures = false` hands it out marked as unverified instead. The "Linux ISOs" guide lists the keys and where
their fingerprints come from. No database change.

## 0.29.6 — 2026-12-30

**A tighter service and pinned dependencies.** For people who run their own server; Alloy itself behaves the same.
`deploy/alloy.service` now takes away what Alloy doesn't need (capabilities, devices, kernel settings, uncommon system
calls). `deploy/requirements.lock` lists the exact versions and file hashes of the server's dependencies; the install
script uses it, and the tests on Python 3.10 run against it. Both are opt-in for an existing install: see "Install" in the
server guide.

## 0.29.5 — 2026-12-30

**Stricter checks on what comes from outside.** A round of small hardening changes:

- Personal tokens are tied to their owner by account id everywhere (SSH keys and webhooks went by user name).
- Webhooks check the address they actually connect to, not only the name beforehand.
- A Docker proxy's registry login is sent only to the registry's own site, or to the host set with the new
  `--token-service` option of `alloy repo create`. If your registry's token service is on another site, add that option.
- Hosted apt refuses a control file that has a field twice. The npm audit endpoint forwards only the audit paths.
- The Sign out button carries the same form token as other forms.
- `alloyctl` checks file names from `snap-download` answers and the SSH details it writes to a config file.

No database change.

## 0.29.4 — 2026-12-30

**Debian proxies show a Debian example.** The page of an apt proxy for Debian or Debian's security updates now shows Debian's
own suites, components and keyring, where it used to show Ubuntu's.

## 0.29.3 — 2026-12-30

**Tidier answers for files, and leaner caches.** Files that Alloy stores or proxies are now always sent as files: text is
shown as plain text and everything else is downloaded, whatever the file's name or the type its upstream gave it. This covers
the Maven, Hugging Face, PyPI, apt and Docker proxies, and every file answer carries `X-Content-Type-Options: nosniff` and a
restrictive `Content-Security-Policy`. Package managers are not affected.

The signed timestamp now lists the packages of public repositories; packages of a private repository are listed for those
who may read them. `alloyctl` 0.29.3 sends its token when it fetches the timestamp, so update it if you pull packages from a
private repository. Public packages work with every version.

The Hugging Face proxy keeps one copy of a file whatever the query string of the request, and all proxy caches make room as
soon as they pass `[proxy] max_cache_bytes` rather than at the next hourly pass. No new settings and no database change.

## 0.29.2 — 2026-12-30

**Short-lived tokens.** A personal token can now expire after 1 hour, 1 day or 7 days, for tests and one-offs, both on the
account page and when approving `alloyctl login`. Token lists show the time a token expires (UTC), not only the date.

## 0.29.1 — 2026-12-30

**Tables stay inside their boxes.** On the account page a token for many repositories pushed the table and its Revoke buttons
past the edge and broke scopes mid-word. Repository lists now wrap and each scope stays whole, there and on the admin pages.
On a narrow screen a wide table scrolls inside its box, and the top menu wraps, so pages no longer scroll sideways.

## 0.29.0 — 2026-12-30

**Your own Docker images.** `docker push alloy.tg11.org/<repo>/<image>:<tag>` stores an image on Alloy, and `docker pull` gets it
back. Docker, Podman, skopeo, crane and regctl all work, multi-platform images and signatures (the registry's referrers
list) included. Pushing needs `docker login` with a token that may publish the image; private repositories stay private.
Layers go to the same storage as every other package, S3 or R2 included, and equal ones are stored once.

Through Cloudflare a single request may have at most 100 MB, and Docker and Podman send each layer as one request, so bigger layers
need `regctl`, which sends them in pieces. The "Docker images" guide shows how.

Create a repository with `alloy repo create images --type hosted --format docker`. `alloy docker list`, `remove` and `prune`
manage what is in it. New setting: `[docker] min_free_bytes`. The database gets four new tables (schema 14).

## 0.28.0 — 2026-12-29

**Linux ISOs.** `/iso/<repo>/ubuntu/desktop/latest.iso` is the newest Ubuntu desktop image; Debian, Fedora, Arch, Linux Mint
and Alpine work the same way, and `?release=24.04` or `?arch=arm64` narrow it down. The newest image is found by version
number and has to be downloadable: Ubuntu's list still names point releases it has withdrawn. Alloy checks each image
against the distribution's SHA-256 before the download completes, keeps a copy for the next machine, and lets
interrupted downloads continue. Images have a disk limit of their own (`[iso]`, 20 GiB by default), so they never push
out cached packages; what doesn't fit is a redirect to the distribution. Create one with
`alloy repo create iso --type proxy --format iso`. See the "Linux ISOs" guide. No schema change.

## 0.27.0 — 2026-12-29

**Go modules.** `go env -w GOPROXY=https://alloy.tg11.org/go/<repo>,direct` and go gets its modules through Alloy, which
keeps each version after the first download. `go.mod` and `go.sum` stay the same. Go's checksum database is reachable
through the same address, so a machine that only reaches Alloy can still check new modules, and Go toolchains download
through it too.

**Maven and Gradle.** A Maven proxy at `/maven/<repo>/` caches Maven Central, the Gradle Plugin Portal or any other Maven
repository. Maven needs one `<mirror>` in `settings.xml`, Gradle one `maven(...)` line. Files are checked against the
upstream's SHA-1 before they are kept, version lists always fit their checksums, and what is cached keeps working while
the upstream is down or limits requests.

Both are proxies only: publishing your own Go modules or Maven artifacts to Alloy is not possible yet. Each repository's
page shows the settings to copy. No schema change; `alloyctl` is unaffected.

## 0.26.0 — 2026-12-29

**Docker images.** `docker pull alloy.tg11.org/<repo>/<image>` now pulls through Alloy from Docker Hub, ghcr.io or any other
registry, and Alloy keeps the layers. The next pull is quick, works while the upstream is down, and doesn't count
against Docker Hub's pull limit; neither do checks for a new version. It works with Docker, Podman and containerd,
and private repositories take `docker login` with an Alloy token. Layers over 512 MiB go to the client straight from the upstream.
All Docker repositories together keep at most 20 GiB (`[docker] max_cache_bytes`). Images can't be pushed to Alloy.
Make a repository with `alloy repo create docker-hub --type proxy --format docker`. No schema change.

## 0.24.0 — 2026-12-28

**Old versions can take far less disk space.** With `[packing] enabled = true`, the files of old raw-package versions are
kept as patches from a newer version and rebuilt, byte for byte, when somebody downloads one. The newest version, versions
on a channel and those of the last week stay whole. In our tests 38 archives of two real programs went from 368 MB to
65 MB. The new `alloy storage pack` does the work from a timer (`deploy/alloy-pack.timer`);
`alloy storage unpack` undoes it and `alloy storage check` verifies every stored file. A whole file is only removed
after its patch has rebuilt it with the right hash. Off by default. On a server that
mirrors a bucket, only the local copies are packed and the bucket keeps whole files. Read "Less disk space for old
versions" in the server guide first: `alloy.service` changed too. No schema change; `alloyctl` is
unaffected.

## 0.23.0 — 2026-12-28

**Read-only tokens.** A token can now have `read:<package glob>`, such as `read:tg11-*`: it downloads the matching
packages from private repositories and can't publish, promote, delete, or manage webhooks and SSH keys. That is the
token to leave on a machine that only installs things. Make one on the Account page (tick only "read") for your own
repositories and for private ones shared with you, with `alloyctl login`, or as an admin with `alloy token create`. The
limit holds in every format. In a group, a package the token may not read is "not found" rather than replaced by a public
package of the same name. Tokens without a `read:` scope work as before.

**Private apt, snap and Hugging Face repositories take tokens.** They could only be used from a signed-in browser. For
apt, put the token in `/etc/apt/auth.conf.d/`; see "Read-only tokens" in the accounts guide. An apt repository's signed
index names all of its packages, so a token for some of them can still see the other names.

**Alloy tokens stay here.** The Hugging Face proxy passed any `Authorization` header on to the Hub, an Alloy token
included. It now passes on only tokens that aren't Alloy's. No schema change.

## 0.22.2 — 2026-12-28

**Patches for more files.** `alloy delta build` looks quickly whether two files have enough in common before it spends a
minute on them, and that look gave up on some rebuilt programs that do shrink well: a 7.8 MB zip that can be a 1.7 MB
patch got none. It now judges them correctly. File pairs that were rejected before are tried again on the next run.

## 0.22.1 — 2026-12-28

**Cancelled downloads no longer hold on to memory.** When a client dropped a proxied download partway, or a file was too
big to cache, Alloy closed the upstream connection but could keep several megabytes of it in memory until much later.
Many of those in a row could take a server with a small memory limit to that limit. They are now freed at once, for
every proxy format. The server guide explains how to read the memory figure `systemctl status` shows, which includes
the system's file cache.

## 0.22.0 — 2026-12-28

**Smaller update downloads.** When an older version of a file is already on the machine, `alloyctl pull` and `alloyctl
sync` can download just the difference and rebuild the new file from it. The result is checked against the signed
manifest like any other download, and if anything doesn't fit, the whole file is downloaded instead. A 47 MB zip of a
recompiled program became a 5.7 MB download in our tests; formats with their own compression inside (AppImage, Flatpak,
snap, .deb) gain nothing. `--base PATH` names an older copy kept somewhere else, `--no-delta` turns it off. Servers
offer this only when switched on: `[deltas] enabled = true` and a timer for the new `alloy delta build` (also `alloy
delta status|clear`; see `deploy/alloy-deltas.timer`). It covers raw packages; published files, signatures and
storage are not changed. `alloyctl` now needs the `zstandard` package. No schema change.

## 0.21.1 — 2026-12-28

**Private files stay out of shared caches.** Downloads and indexes from private repositories were marked `public`, or
not marked at all, so a cache in front of Alloy such as Cloudflare could keep a file that someone with access had
downloaded and hand it to others without asking Alloy. Everything from a private repository, from a group with a
private member, or fetched from Hugging Face with a Hub token is now `private`, for every format, and errors are
`no-store`. Public files are cached as before. **If your server is behind a cache and has private repositories**, purge
that cache once after upgrading. Purge it too when you make a public repository private; see "Behind Cloudflare or
another cache" in the server guide.

## 0.21.0 — 2026-12-28

**Windows packages: NuGet and Chocolatey.** Package feeds at `/nuget/<repo>/`. A proxy caches nuget.org or the
Chocolatey Community Repository: version lists for a few minutes, packages for good once they match the upstream's hash.
Hosted repositories take `dotnet nuget push`, `nuget push` and `choco push`, with immutable versions, unlisting, webhooks
and private repositories (an Alloy token as password). A group serves them from one URL, each package from the first
member that has it, and never skips a member it can't read or reach. Every repository speaks both NuGet protocols, V3 for
`dotnet` and Visual Studio and V2 for Chocolatey, whichever its upstream has. nuget.org's vulnerability list comes along,
so `dotnet restore` still warns. `alloy nuget push|list|unlist|remove`. With rate limits on, reads under `/nuget/` share
the larger limits that `/cargo/` has. Schema 13 (a new table).

## 0.20.0 — 2026-12-26

**Proxies stay off internal addresses.** An upstream could send a proxy to an address inside your network, with a
redirect or with the download URL in a Cargo registry's `config.json`. Proxies of every format now refuse to connect
to private, loopback, link-local and other non-public addresses, whether written out or behind a host name.
**If you proxy a registry on your own network**, list it before upgrading: `allow_private = ["nexus.lan",
"10.0.0.0/8"]` under `[proxy]` in `alloy.toml`. Upstreams on the internet need no change.

## 0.19.0 — 2026-12-26

**Rust crates.** A Cargo registry at `/cargo/<repo>/`. A proxy caches crates.io: point `[source.crates-io]
replace-with` at it and every dependency comes through Alloy, while `Cargo.toml` and `Cargo.lock` stay as they are.
Index files are kept for a few minutes, crates for good once they match the index's SHA-256. Hosted repositories take
`cargo publish`, `cargo yank` and `cargo search`, with immutable versions, webhooks and private repositories (`cargo
login` with an Alloy token). A group serves both from one URL, each crate from the first member that has it, and
never skips a member it can't read or reach. `alloy cargo list|yank|remove`. With rate limits on, reads under `/cargo/`
have a separate count with four times the usual limits, because cargo fetches every dependency at once. Schema 12 (a
new table).

## 0.18.0 — 2026-12-20

**Webhooks.** A repository's owners and admins can have Alloy post to Discord, Slack or their own URL when
something happens in it, like GitHub's repository webhooks: open **Webhooks** on the repository's Browse page
(`/repos/<name>/webhooks`), paste a Discord channel webhook URL, and every publish shows up in the channel as a
message with the version, files, who published it and a link. Events: publish, promote (a channel, npm dist-tag or
apt distribution moved), delete and yank, for every hosted format (raw, apt, Python, npm), optionally only for
packages matching a glob. A wheel and its sdist, or one .deb per architecture, become one message. Your own URL gets
a JSON body signed with `X-Alloy-Signature-256` (HMAC-SHA256, like GitHub's). Failed deliveries are retried with
backoff for about 7 hours; the page shows recent deliveries with a redeliver button, and a Discord webhook that was
deleted on Discord's side is switched off. Webhooks only go to public addresses. Also `alloy webhook
list|add|test|remove|enable|disable|deliveries` and `/v1/repositories/<name>/webhooks`. Schema 11 (new tables).

## 0.17.1 — 2026-12-18

**HEAD requests work.** Every page and download now answers `HEAD` (`curl -I`, link checkers, download managers
asking for a file's size) instead of `405 Method Not Allowed`. A `HEAD` for a file a proxy hasn't cached yet
fetches it into the cache, as a `GET` would.

**The server as a fallback for S3/R2.** While the bucket is unreachable, publishing still works: the file stays on
the server's disk and is uploaded when the bucket is back (`s3_fallback`, on by default; `alloy storage status`
shows the queue). `local_cache_bytes = 0` keeps every file on the server too, so downloads never depend on the bucket.

## 0.17.0 — 2026-12-18

**npm repositories.** A registry at `/npm/<repo>/` for npm, pnpm, Yarn and Bun: hosted repositories take
`npm publish` (`npm login` with an Alloy token as the password, or `_authToken` in `.npmrc`), with immutable
versions, `npm dist-tag` (needs the promote right) and `npm deprecate`; a proxy caches registry.npmjs.org (package
documents for a few minutes, tarballs for good); a group serves both from one URL, each package from the first
member that has it, so a private name can't be taken over from the public registry. `npm audit` and `npm search`
work through it. Token scopes now accept npm scopes (`publish:@tg11/*`). `alloy npm list|remove`.

## 0.16.0 — 2026-12-18

**S3 and Cloudflare R2 storage.** `[storage] backend = "s3"` keeps published files in an S3-compatible bucket
(R2, B2, AWS) instead of the server's disk. Local disk becomes a cache of recently served files, trimmed to
`local_cache_bytes`; other downloads redirect to the bucket, and clients still check every hash. `alloy storage
status|push|prune-local`; `pip install 'tg11-alloy[s3]'`. **`alloyctl` no longer sends its token to another host
when a download redirects** (it used to pass it along, which also broke presigned URLs).

## 0.15.0 — 2026-12-18

**Rate limits.** With `[ratelimit] enabled = true`, Alloy limits reads per client IP (1,200 a minute, bursts of 600)
or per API token (3,000 a minute), writes to 60 a minute, and sign-in, `alloyctl login` and the support form to 10 a
minute per IP. Over the limit is a `429` with `Retry-After`. Admin tokens, `exempt_ips` and health checks are never
limited, and requests without a real client IP are let through with a warning. Off by default.

## 0.14.0 — 2026-12-18

**GitHub Releases proxy.** A new `github` proxy format caches release downloads: put
`https://alloy.tg11.org/github/<repo>` where a URL says `https://github.com`. Assets up to 512 MiB are kept after the
first download, and only once they match the SHA-256 digest GitHub publishes for them; bigger ones redirect to
GitHub. `releases/latest/download/<file>` redirects to the newest tag, source archives of tags are cached too, and
the GitHub API's release JSON is served (cached, with download links pointing at Alloy) for update checkers.
`alloy repo create github --type proxy --format github [--allow OWNER/*] [--token-file F]`. See the new GitHub guide.

## 0.13.0 — 2026-12-17

**Big releases get through Cloudflare.** Cloudflare drops any request over 100 MB, so publishing a ~280 MB release
in one request failed with an SSL "EOF" error. `alloyctl publish` now uploads releases over 64 MiB in resumable
32 MiB chunks (`POST /v1/uploads`, `PUT /v1/uploads/<id>?offset=N`) and then publishes them with
`POST /v1/packages/<p>/versions/<v>/from-uploads`. The server checks each file's size and SHA-256 first. `--chunked`
and `--no-chunked` override the choice, and a progress line shows while uploading. `alloyctl` also checks package,
version, file and channel names before uploading anything, and suggests a lowercase name when one is wrong.

## 0.12.0 — 2026-12-17

**rsync over SSH, read-only.** A separate, locked-down sshd (`deploy/alloy-sshd/`, 127.0.0.1:2222 behind
Cloudflare Access) serves the export tree with `rrsync -ro`. Shells, uploads, forwarding, SFTP and paths outside the
export are all refused. People add their own SSH public keys under **SSH keys for rsync** on the Account page, or
with `alloyctl ssh setup`. That command makes a key, enrolls the public half, and writes a separate SSH config whose
host key comes from Alloy's signed timestamp, so there's no trust-on-first-use. Keys expire and can be revoked, and
revoking takes effect on the next connection. `alloy ssh-keys list|revoke|write` on the server. See the new rsync
guide.

## 0.11.0 — 2026-12-17

**Export tree for rsync.** With `[export] dir` and `repositories` set, Alloy keeps a read-only folder of public
releases (`<package>/<channel>/`, `<package>/versions/<version>/`, with `.SHA256SUMS`), made of hard links to its
blobs and swapped in atomically on every change. It is the groundwork for read-only `rsync` access; no SSH service
ships with it. `alloy export build|status|clear`.

## 0.10.0 — 2026-12-17

**`alloyctl sync`.** Keeps a local folder identical to one verified release: `alloyctl sync example-pkg@stable ./dir`.
The channel is pinned to one version up front, only missing or changed files are downloaded, each is checked against
the signed manifest before it replaces the old one, and `--dry-run` shows the plan. `--delete` is opt-in and only
removes files an earlier sync wrote and nobody changed since. It runs over the same HTTPS API as `pull`; it is not
rsync delta transfer.

**Private packages from `alloyctl`.** `pull`, `export` and `sync` now send your token when reading package manifests
and files, so a token that may act on a private package can download it too.

## 0.9.0 — 2026-12-16

**Launchpad PPAs.** An apt proxy now takes `--upstream ppa:OWNER/NAME`, the same spelling as
`add-apt-repository`. Alloy serves the PPA's signing key at `/apt/<repo>/key.asc`, fetched from
keyserver.ubuntu.com and served only if it matches the fingerprint Launchpad lists for the PPA; the repository's
page shows the `.sources` entry to use.

**Snap packages.** A new `snap` proxy format caches snaps from the Snap Store: the `.snap` file and the signed
assertions snapd needs to install it. `alloyctl snap-download NAME` fetches both (checking the file against the
store's sha3-384), then `snap ack` and `snap install` as usual; snapd still verifies everything against
Canonical's keys.

## 0.8.0 — 2026-12-13

**Python packages.** A new `pypi` repository format: Alloy is now a package index for pip, uv and Poetry (PEP 503 HTML
and PEP 691 JSON, with PEP 658 metadata and PEP 592 yanking). Hosted repositories take `twine upload` and
`uv publish`; a proxy caches PyPI (index pages for 5 minutes, files up to 512 MiB, bigger files redirect to PyPI's
file host); a group serves several from one URL, answering each project from the first member that has it so a
private name can't be taken over by an upload to PyPI. `alloy pypi upload|list|yank|remove` on the server.
`tg11-alloy` itself installs from `https://alloy.tg11.org/pypi/pip/simple/`; PyPI stays the main way to get it.

## 0.7.1 — 2026-12-10

**Install page.** `/install` lists every way to install Alloy: pip from git (pinned or not), pipx and uv, a downloaded
zip, a clone, the server, and PyPI once it is published. The home page shows the one-line install, and the header and
footer link Install and Docs.

**Documentation site.** A Sphinx site in `docs/` for Read the Docs: installing, a quickstart, publishing, apt,
Hugging Face, accounts, a reference for every `alloyctl` and `alloy` command, the Python API, the HTTP API, file
formats, running a server and the key ceremony. The header's Docs link is the `docs_url` server setting.

## 0.7.0 — 2026-12-10

**Admin panel.** `/admin`, for site admins only: an overview, users (make or remove admins, disable an account,
sign someone out everywhere, revoke their tokens), organizations, repositories (create any kind, change owner,
visibility and members), server and personal tokens, the audit log with a filter, and support messages. Every
change goes to the audit log; you can't remove your own admin or disable yourself from the panel.

**Organizations.** A small group that owns repositories together, like a GitHub or GitLab org. Owners manage the
organization on `/orgs/<name>` and are admins of its repositories, maintainers may publish there, members may see
private ones. Also `alloy org create|list|member|delete` and `alloy repo set NAME --owner org:NAME`.

**Group repositories.** One URL in front of several apt or Hugging Face repositories, asked in order; the first
that has a file answers. For apt that means one source entry for your hosted suites and the Ubuntu mirror.
Members someone can't read are skipped for them.

## 0.6.0 — 2026-12-08

**Site pages.** About, FAQ, Guidelines, Terms of Service, Privacy Policy, Third-Party Services, Status, Changelog and
Contact / Support pages, linked from every page's footer. Terms, Privacy and Guidelines start at version 1.0.

**Support form.** `/support` takes a message from anyone, signed in or not, with the page it was sent from and the
Alloy version attached. Messages are stored on the server only (no mail service), listed with `alloy support list`
and closed with `alloy support close`. Hidden honeypot fields and a per-address hourly limit keep spam out.

**Status page.** `/status` checks the database, the signing root's expiry and the freshness of the signed timestamp,
the three things that decide whether clients can update.

## 0.5.0 — 2026-12-08

**Personal tokens.** Signed-in users make their own tokens on the Account page, limited to chosen scopes,
repositories and an expiry. A personal token can never do more than its owner currently may.

**alloyctl login.** `alloyctl login` signs the CLI in through the browser with a short code on `/cli/activate`;
`alloyctl whoami` and `alloyctl logout` go with it.

## 0.4.0 — 2026-12-08

**Hugging Face proxy.** `export HF_ENDPOINT=https://alloy.tg11.org/hf/huggingface` and `hf download`,
`transformers` and vLLM go through Alloy. Repository info, file lists and small files are cached; model weights are
handed out as a redirect to the Hub's CDN so they never fill the server's disk.

## 0.3.0 — 2026-12-07

**Sign-in with TG11 Accounts.** OpenID Connect sign-in, repository owners, members and private visibility.

**Browse.** `/browse/` lists every file Alloy holds, including what the apt proxies have cached so far.

**apt sources.** Every generated deb822 source says `Enabled: yes`; a `tg11-archive-keyring` package carries every
certified apt key.

**Key rollover.** Old online and apt keys keep verifying while new ones roll in, and the newest key verifies older
artifacts. The root is renewed yearly with `alloy root renew`.

## 0.2.0 — 2026-12-07

**apt repositories.** Proxies for Ubuntu and Debian mirrors (upstream signatures untouched) and hosted repositories
for TG11's own `.deb` files, signed with an Ed25519 OpenPGP key that the offline root certifies.

**File formats.** `.alloy` signed offline bundles (`alloyctl export`, `verify`, `install`), `.alroot`, `.alkey` and
`.altoken`.

**Code colours.** Code blocks on package pages are highlighted, with a choice of colour themes in the footer.

## 0.1.0 — 2026-12-07

**First release.** Hosted raw repositories with immutable versions and channels, manifests signed with Ed25519 and
SLH-DSA under a TUF-style offline root, scoped tokens, an audit log, download pages, and the verifying `alloyctl`
client. Live at alloy.tg11.org.
