# Running a server

alloy.tg11.org is one Alloy server; you can run your own. It is a small FastAPI application with SQLite and files on
disk, and needs Python 3.10 or newer.

## Install

```console
$ python3 -m venv /opt/alloy/venv
$ /opt/alloy/venv/bin/pip install "tg11-alloy[server]"
```

The `deploy/` folder of the repository has the files TG11 uses: a systemd unit (`alloy.service`), an Apache reverse
proxy (`apache-alloy.conf`) and `install-tg11.sh`.

With your own Apache configuration, keep `AllowEncodedSlashes NoDecode` and the `nocanon` after `ProxyPass`. Without them
Apache answers `404` to `%2F` in an address, and npm can't install packages with a scope (`@scope/name`). nginx needs
nothing for this, as long as `proxy_pass` has no path after the port.

To install the exact dependency versions Alloy is tested with, checked against their file hashes, use the lock file
from a clone instead:

```console
$ /opt/alloy/.venv/bin/pip install --require-hashes -r /opt/alloy/deploy/requirements.lock
$ /opt/alloy/.venv/bin/pip install --no-deps /opt/alloy
```

The unit runs Alloy as its own user with no capabilities, no devices and a limited set of system calls, and lets it
write only below `/var/lib/alloy` and outside `/usr`, `/boot` and `/etc`. After changing the unit:
`sudo cp /opt/alloy/deploy/alloy.service /etc/systemd/system/ && sudo systemctl daemon-reload && sudo systemctl restart alloy`.
`systemd-analyze security alloy` shows what is on.

## Set up

```console
$ cp alloy.example.toml /etc/alloy/alloy.toml      # then edit public_url and friends
$ alloy init
$ alloy keys generate-online
$ # the root ceremony happens on an offline machine: see "Keys and the root ceremony"
$ alloy root import root.alroot
$ alloy token create --name misery-build --scope 'publish:misery-*' --scope 'promote:misery-*' --out misery-build.altoken
$ alloy serve
```

The root key never touches the server; {doc}`keys` walks through the ceremony, renewals and rotation.
The server re-signs metadata hourly once it passes half its lifetime, so `timestamp.json` never goes stale while the
service runs.

## Configuration

`alloy.toml` is read from `/etc/alloy/alloy.toml`, or from `-c PATH`. Every setting has a default; the example file
lists them all with comments:

```{literalinclude} ../alloy.example.toml
:language: toml
```

## Proxies and internal addresses

A proxy goes where its upstream sends it: redirects, and for Cargo the download URL in the upstream's `config.json`.
So that a hostile upstream can't use Alloy to reach your network, proxies of every format refuse to connect to
private, loopback, link-local (cloud metadata) and other non-public addresses. Host names are checked too, on every
new connection. A refused request counts as an unreachable upstream: clients get the last good copy if there is one,
else a `502`, and the server log says which host was refused.

To proxy a registry on your own network, list it in `alloy.toml` and restart:

```toml
[proxy]
allow_private = ["10.0.0.5", "192.168.1.0/24", "nexus.lan"]   # addresses, CIDR ranges or host names
```

This applies to all proxies, so list as little as you can. A listed host name is trusted wherever it points. If the
server reaches the internet through `HTTP_PROXY`/`HTTPS_PROXY`, that proxy makes the connections and has to do this
filtering itself.

## Day-to-day administration

| Task | Command |
|---|---|
| Repositories | `alloy repo create`, `alloy repo list`, `alloy repo set NAME --owner org:NAME`, `alloy repo member` |
| Organizations | `alloy org create`, `alloy org list`, `alloy org member`, `alloy org delete` |
| Users | `alloy user list`, `alloy user set` |
| apt | `alloy apt upload`, `alloy apt copy`, `alloy apt remove`, `alloy apt list`, `alloy keys generate-apt` |
| npm | `alloy npm list REPO`, `alloy npm remove REPO PACKAGE VERSION` |
| Rust crates | `alloy cargo list REPO`, `alloy cargo yank REPO CRATE VERSION [--undo]`, `alloy cargo remove REPO CRATE VERSION` |
| NuGet, Chocolatey | `alloy nuget push REPO FILE...`, `alloy nuget list REPO`, `alloy nuget unlist REPO PACKAGE VERSION [--undo]`, `alloy nuget remove REPO PACKAGE VERSION` |
| Docker images | `alloy docker list REPO`, `alloy docker remove REPO IMAGE:TAG`, `alloy docker prune REPO [--days 30] [--dry-run]` |
| Proxy cache | `alloy cache stats`, `alloy cache prune` |
| Tokens | `alloy token create`, `alloy token list`, `alloy token revoke` |
| Packages | `alloy package delete NAME --yes`, `alloy prune --keep N` |
| Signing | `alloy resign`, `alloy keys status` |
| Export tree (rsync) | `alloy export build`, `alloy export status`, `alloy export clear` |
| rsync SSH keys | `alloy ssh-keys list`, `alloy ssh-keys revoke ID`, `alloy ssh-keys write` |
| Audit log | `alloy audit` |
| Backups | `alloy backup DIR [--include-keys]`, `alloy restore DIR` |
| Object storage | `alloy storage status`, `alloy storage push`, `alloy storage prune-local` |
| Old versions as patches | `alloy storage pack`, `alloy storage unpack`, `alloy storage check` |
| Patches between versions | `alloy delta build`, `alloy delta status`, `alloy delta clear` |
| Support messages | `alloy support list`, `alloy support close ID` |

Every option is in the {doc}`command-line reference <cli>`.

## How much memory Alloy uses

The memory figure in `systemctl status alloy` (and `MemoryCurrent`) counts the system's file cache for files Alloy has
read or written, next to Alloy's own memory. A busy proxy writes gigabytes to its cache, so that figure climbs to
`MemoryMax` and stays near it. That is harmless: the kernel drops cached files when Alloy needs the room. To see what
Alloy itself holds, look at the `anon` line:

```sh
grep -E '^(anon|file) ' /sys/fs/cgroup/system.slice/alloy.service/memory.stat
```

About 100 MB of `anon` is normal, more while many large package indexes are fetched at once. If `anon` itself keeps
climbing toward the limit, please report it.

## Object storage (S3, Cloudflare R2)

By default every published file lives under `/var/lib/alloy/blobs/`. With `[storage] backend = "s3"`, files go to an
S3-compatible bucket instead, and local disk only keeps a cache of the most recently served ones
(`local_cache_bytes`, 10 GiB). Cloudflare R2 suits Alloy well: it charges nothing for downloads.

    pip install 'tg11-alloy[server,s3]'

```toml
[storage]
backend = "s3"
s3_bucket = "alloy-blobs"
s3_endpoint = "https://<account id>.r2.cloudflarestorage.com"
s3_access_key_id = "..."
s3_secret_access_key_file = "/etc/alloy/s3-secret"
```

Every upload is written to the bucket before the publish succeeds. A download is sent from local disk if the file
is there; otherwise the client gets a redirect to the bucket (a presigned URL valid for an hour, or `s3_public_url`
for a public bucket or custom domain). Clients still check every file against the hash in the signed manifest, the
apt index or the pip index, so the bucket is not trusted with integrity. `alloyctl` 0.16.0 and later drop their
Alloy token on a redirect to another host; older versions send it along, which presigned URLs refuse, so set
`s3_redirect = false` until clients are upgraded (Alloy then fetches the file into its cache and sends it).

Moving an existing server: set the options, restart, run `alloy storage push` (uploads every local blob the bucket
lacks), and check `alloy storage status`. The local copies are trimmed to `local_cache_bytes` once an hour, least
recently used first, and only after the bucket is confirmed to hold them; files the export tree hard-links stay.
With `local_cache_bytes = 0` nothing is trimmed.
`alloy backup` then only copies the local cache: back up the bucket with the provider's own tools.

**When the bucket is down.** Downloads are sent from local disk whenever the file is there, so with
`local_cache_bytes = 0` (keep every file locally: the server is a full mirror of the bucket) they never depend on
the bucket. Publishing keeps working too (`s3_fallback = true`, the default): a file that can't be uploaded stays on
local disk, is listed in `blobs/pending-upload`, and is uploaded on the next hourly pass or by `alloy storage push`.
A queued file is never dropped from local disk before it is in the bucket. `alloy storage status` shows how many
are waiting. With `s3_fallback = false`, a publish fails with 503 while the bucket is unreachable.

The proxy caches (apt, Hugging Face, PyPI, GitHub, npm, Cargo, NuGet, Docker, Go, Maven, Conda, ISO) stay on local disk.

## Smaller updates (patches between versions)

With patches on, `alloyctl` 0.22 and later download only the difference when an older version of a file is already on
the machine. Off by default. To turn it on, set this in `alloy.toml`, restart, and install the timer that builds them:

```toml
[deltas]
enabled = true
```

    sudo cp /opt/alloy/deploy/alloy-deltas.{service,timer} /etc/systemd/system/
    sudo systemctl daemon-reload && sudo systemctl enable --now alloy-deltas.timer

Every ten minutes the timer runs `alloy delta build`, which looks for new versions of raw packages and builds what is
missing: for the newest version and every version a channel points at, a patch from each of the `from_versions` (3)
versions before it and from older versions a channel still points at. Files are paired by name, ignoring version
numbers in it (`app-1.2.zip`, `app-1.3.zip`).

**What gains, and what doesn't.** Zip and gzip files are unpacked before they are compared, so a rebuilt program
inside one shrinks well; uncompressed files work too. AppImage, Flatpak, snap, .deb, .xz and .zst files compress
their contents in ways that can't be reproduced exactly, so they usually gain nothing, and neither do zip and gzip files
made by a compressor other than zlib (GNU `gzip` is one). Such pairs are noticed quickly and not tried again. A patch
is only kept if it is at most 70% of the whole file (`max_ratio`).

**Cost.** Patches live in `/var/lib/alloy/deltas/`, on top of the published files: this saves download traffic, not
storage (for that, see the next section). Building one takes about a minute for 100 MB of contents, and about six times the contents' size in memory,
which is why it runs in its own unit with its own limit and files over 128 MiB unpacked are skipped
(`max_unpacked_bytes`; raise `MemoryMax` in the unit along with it).

**Safety.** Patches are a cache. Published files, the bucket, the export tree and signed metadata are only read, so
`alloy delta clear` or turning the option off is always safe. Each patch is tried out before it is offered, and the
client checks the rebuilt file against the signed manifest. Deleting a version deletes its patches, and private
packages' patches need the same access as the files.

## Less disk space for old versions

Every version of a package is kept as whole files, though a new release usually differs little from the last. With
packing on, Alloy keeps the files of old raw-package versions as patches from a newer version and rebuilds them when
somebody downloads one. Clients notice nothing but a wait before such a download starts: names, sizes, hashes and
signatures stay the same, and any client works. Off by default.

**With a bucket** ([S3 or R2](#object-storage-s3-cloudflare-r2)), this is only for servers that keep a full mirror on
local disk (`local_cache_bytes = 0`), and it shrinks that mirror. The bucket keeps every file whole. Downloads of packed
files come from the bucket, and the server rebuilds them itself only while the bucket is unreachable. A file is packed
only once the bucket has it.

```toml
[packing]
enabled = true
```

    sudo cp /opt/alloy/deploy/alloy.service /opt/alloy/deploy/alloy-pack.{service,timer} /etc/systemd/system/
    sudo systemctl daemon-reload && sudo systemctl restart alloy && sudo systemctl enable --now alloy-pack.timer

Once a day the timer runs `alloy storage pack`. The first run may stop after 45 minutes; the next one goes on. By
hand, run it as the `alloy` user. `alloy storage status` shows how many files are packed and what they take.

**What stays whole:** the newest version of a package, every version a channel points at, versions younger than
`after_days` (7), everything in the rsync export tree, and files that don't shrink to half (`max_ratio`): the same
formats that gain nothing above (AppImage, Flatpak, snap, .deb, .xz). One more old version per file stays whole once
newer ones follow, because the patches build on it. If a channel moves back to a packed version, the next run makes it
whole again.

**What a download costs.** Rebuilding takes several seconds for a 50 MB archive, and memory for the contents of both
files: about 260 MB for one with 116 MB inside. It happens in a separate process, one at a time, and the result is
kept for `keep_rebuilt_hours` (24) after its last use. While several are waiting, or if memory runs out, Alloy answers
503 and the client can try again. `OOMPolicy=continue` in `alloy.service` keeps the server running in that case, so
install the new unit file before turning packing on.

**Safety.** Without a bucket, these patches are the only copy of the file, so a whole file is removed only after its patch, read back
from disk, has rebuilt it with the right SHA-256. Every later rebuild is checked too, so a damaged file is an error,
never a wrong download. But several versions now depend on one whole file: keep backups (`alloy backup` includes
patches), and run `alloy storage check` now and then, which reads every whole file and rebuilds every packed one.

Rebuilding a zip or gzip needs a zlib that compresses exactly like the one that packed it. The ordinary zlib
of Debian and Ubuntu does; Pythons built with zlib-ng don't. After changing Python or the system, run
`alloy storage check`. If it reports a different zlib, nothing is lost: go back to a Python with the ordinary zlib.

**Going back.** Turning the option off only stops new packing. `alloy storage unpack` makes every file whole again. Do
that before installing an Alloy older than 0.24.

(cache-room)=
## Disk space of the proxies

All proxies together keep up to `[proxy] max_cache_bytes` (40 GiB) in up to `max_files` (200,000) files, and the files unused
for longest go first. ISO images have limits of their own ({doc}`iso`).

The proxies also leave `min_free_bytes` (15 GiB) of the disk free, or a tenth of the disk if that is less. Downloads that are
still running count with their full size. While less is free, downloads work as always, but no copy of them is kept, and
each small document that a proxy needs to work takes the place of files that weren't used lately. The log says so once an
hour: `the disk is short of space`. Once there is room again, the proxies go on keeping copies by themselves.

What a download left behind when the server was stopped is deleted within two hours of the next start.

A request without a valid token may send at most 1 MiB as a form and 16 MiB otherwise; more is answered with `413`.

## Rate limits

`[ratelimit] enabled = true` turns on per-client limits, kept in memory by the one server process. Reads are limited
per client IP (1,200 a minute, bursts of 600; an IPv6 /64 network counts as one client), or per API token for requests that carry a valid one (3,000 a minute);
reads under `/cargo/`, `/nuget/`, `/go/`, `/maven/` and `/conda/` have a separate count with four times those limits, because
these build tools fetch every dependency at once; writes to 60 a minute per IP or token (`docker push` with a valid token: 3,000, since each layer takes at least three); sign-in, `alloyctl login` and the support form to 10 a minute per IP. Admin
tokens, `exempt_ips`, `/static/` and `/healthz` are never limited. Over the limit, Alloy answers
`429 Too Many Requests` with a `Retry-After` header; pip, npm, apt and `alloyctl` all retry.

Before turning it on behind Cloudflare and Apache, make sure Alloy sees real client IPs: `trusted_proxies` must list
the address Apache connects from, so the `CF-Connecting-IP` header is believed. A request that arrives from a trusted
proxy without that header is not limited (otherwise every visitor would share one bucket), and Alloy logs a warning
the first time it happens.

## Behind Cloudflare or another cache

A cache in front of Alloy answers without asking Alloy, so it must only keep what everyone may read. Alloy says which
answers those are in `Cache-Control`: public repositories' files are `public`; everything from a private repository, or
from a group with a private member, is `private`, pages are `private`, and errors are `no-store`. Don't add a rule that
overrides this ("Cache Everything" with an edge TTL, for example). In Cloudflare, set Browser Cache TTL to "Respect
Existing Headers", or it can raise the short lifetimes Alloy gives to indexes such as apt's `Packages.gz`.

Alloy can't take back what a cache already holds. Purge it for Alloy's host name after you make a public repository
private, and after deleting a file that people must no longer get. Versions before 0.21.1 marked private files as
cacheable, so purge once after upgrading from them if you have private repositories.

## Export tree for rsync and SFTP

With `[export] dir` set, Alloy keeps a read-only copy of the public releases of the listed repositories at
`<dir>/current`: `<package>/<channel>/` and `<package>/versions/<version>/`, each with `.SHA256SUMS` and
`.alloy-release.json`. It is rebuilt on every publish, promote and delete, after a repository's visibility
changes, and hourly as a backstop. Each rebuild is a new folder swapped in atomically, so a transfer never mixes
two releases. Private repositories are never exported; when a package leaves the export, older copies are removed
at once.

The tree holds hard links to Alloy's blobs, never the blob store or database itself. Keep it inside the data dir
(`/var/lib/alloy/export`) so hard links work under the service's sandbox. It is served by a separate, restricted
SSH service; see {doc}`rsync`. A client can check an rsync copy against the signed manifest with
`alloyctl sync <package>@<version> <folder> --verify --dry-run`.

## Other guides

- {doc}`apt` for proxy and hosted apt repositories
- {doc}`pypi` for Python repositories (hosted, PyPI proxy, group)
- {doc}`huggingface` for the Hugging Face proxy
- {doc}`admin` for the admin panel, organizations and group repositories
- {doc}`accounts` for sign-in with TG11 Accounts, owners, members and private repositories
