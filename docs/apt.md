# apt repositories

Alloy serves two kinds of apt repository under `/apt/<name>/`, so a machine can point its sources at
`https://alloy.tg11.org/apt/...` for both mirrored and TG11-built packages.

| Kind | What it does | Who signs the indexes |
|---|---|---|
| **proxy** | Pull-through cache of an upstream mirror (Ubuntu, Debian, a PPA...) | upstream, passed through untouched |
| **hosted** | Your own `.deb` files; Alloy writes `Packages`, `Release`, `InRelease`, `Release.gpg` | Alloy's apt key (OpenPGP Ed25519) |

A **group** (one URL merging hosted and proxied indexes) comes next. The URL layout is already the same for
every kind, so a group can take over a name later without clients changing anything but the suite list.

## Proxy

    alloy repo create ubuntu          --type proxy --format apt --upstream http://archive.ubuntu.com/ubuntu
    alloy repo create ubuntu-security --type proxy --format apt --upstream http://security.ubuntu.com/ubuntu
    alloy repo create debian          --type proxy --format apt --upstream http://deb.debian.org/debian
    alloy repo create debian-security --type proxy --format apt --upstream http://deb.debian.org/debian-security

Upstream over plain http is fine: apt verifies every index against the distribution's keyring and every
`.deb` against the hashes in those indexes, so neither the mirror nor Alloy can change a package unnoticed.

On a client (Ubuntu 24.04 shown; `/etc/apt/sources.list.d/ubuntu.sources`), change only `URIs`:

    Types: deb
    URIs: https://alloy.tg11.org/apt/ubuntu
    Suites: noble noble-updates noble-backports
    Components: main restricted universe multiverse
    Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
    Enabled: yes

    Types: deb
    URIs: https://alloy.tg11.org/apt/ubuntu-security
    Suites: noble-security
    Components: main restricted universe multiverse
    Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
    Enabled: yes

On Debian 13 (for Debian 12, replace `trixie` with `bookworm`):

    Types: deb
    URIs: https://alloy.tg11.org/apt/debian
    Suites: trixie trixie-updates
    Components: main contrib non-free non-free-firmware
    Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
    Enabled: yes

    Types: deb
    URIs: https://alloy.tg11.org/apt/debian-security
    Suites: trixie-security
    Components: main contrib non-free non-free-firmware
    Signed-By: /usr/share/keyrings/debian-archive-keyring.gpg
    Enabled: yes

Every stanza carries `Enabled: yes`, so an entry can be switched off by changing one word to `no`
instead of moving or deleting the file.

On 22.04 with a one-line `/etc/apt/sources.list`, replace `http://archive.ubuntu.com/ubuntu` with
`https://alloy.tg11.org/apt/ubuntu` (and the security line likewise).

Caching rules:

* `pool/...` files and `dists/.../by-hash/...` indexes never change, so they are fetched once and kept.
* `InRelease`, `Release` and other `dists/` files are served from cache for `metadata_ttl` seconds (300), then
  revalidated with `If-None-Match` / `If-Modified-Since`.
* If upstream is down, the last good copy is served (`X-Alloy-Cache: stale`); apt's own `Valid-Until` check
  still applies.
* Only `dists/` and `pool/` paths of the configured upstream are fetched; Alloy is not an open proxy.
* Every hour the server drops files unused for `unused_days` (90) and then the least recently used ones
  until the cache is under `max_cache_bytes` (40 GiB) and `max_files` (200,000). By hand: `alloy cache stats`, `alloy cache prune --max-gb 20`. ISO images have a limit of their own ({doc}`iso`).
* A file over `[proxy] max_file_bytes` (2 GiB) is passed on without keeping a copy, and so is every file while the disk is
  short of space ({ref}`cache-room`).

The cache lives in `/var/lib/alloy/cache/apt/<repo>/` and is not part of `alloy backup`.

## Launchpad PPAs

A PPA is an apt repository like any other, so a proxy works for it too. Give `--upstream` the same
`ppa:OWNER/NAME` that `add-apt-repository` takes:

    alloy repo create freecad --type proxy --format apt --upstream ppa:freecad-maintainers/freecad-stable

That becomes `https://ppa.launchpadcontent.net/freecad-maintainers/freecad-stable/ubuntu`. A PPA is signed with
its own key, so Alloy also serves that key at `/apt/<repo>/key.asc`: it asks Launchpad's API for the PPA's
signing-key fingerprint, fetches the key from keyserver.ubuntu.com, and serves it only if its fingerprint is
exactly that one (the check `add-apt-repository` makes). It is re-checked daily and served from the cache if
Launchpad is down. On a client, in place of `add-apt-repository`:

    sudo mkdir -p /etc/apt/keyrings
    sudo curl -fsSLo /etc/apt/keyrings/freecad-stable.asc https://alloy.tg11.org/apt/freecad/key.asc
    gpg --show-keys /etc/apt/keyrings/freecad-stable.asc     # compare with the fingerprint on /apt/freecad/
    sudo tee /etc/apt/sources.list.d/freecad-stable.sources <<'EOF'
    Types: deb
    URIs: https://alloy.tg11.org/apt/freecad
    Suites: noble
    Components: main
    Signed-By: /etc/apt/keyrings/freecad-stable.asc
    Enabled: yes
    EOF
    sudo apt update

The repository's page shows this with the fingerprint filled in. A machine that already has the PPA keeps its
key; change only the `URIs` line of its `.sources` file.

## Hosted

One-time, on the server:

    alloy keys generate-apt          # writes keys/apt.key (0600) and keys/apt.asc, prints the fingerprint
    alloy repo create tg11 --format apt [--arch amd64 --arch arm64] [--origin TG11 --label Alloy]

Then certify the key in a new root (below) so `alloyctl apt-key` can install it with verification.

Publish (token needs `publish:<package glob>`, e.g. `publish:tg11-*`):

    alloyctl apt-upload tg11 tg11-tool_1.2-1_amd64.deb --dist testing
    alloyctl apt-copy tg11 tg11-tool 1.2-1 --from testing --to stable     # needs promote:
    # server-side equivalents: alloy apt upload|copy|remove|list

Rules: a `package=version` for one architecture is one file. Uploading the same file again is a no-op; a
different file with the same name and version is refused (bump the version). `copy` puts the very same
file in another distribution, which is how promotion works. Distributions are created by their first
upload. `Release` carries `Valid-Until` (7 days, `[apt] release_lifetime`); the server re-signs at
half-life, so a frozen mirror of Alloy is noticed.

On a client:

    sudo alloyctl apt-key -o /etc/apt/keyrings/alloy.asc        # verified: key must be certified by the root
    sudo tee /etc/apt/sources.list.d/alloy-tg11.sources <<'EOF'
    Types: deb
    URIs: https://alloy.tg11.org/apt/tg11
    Suites: stable
    Components: main
    Signed-By: /etc/apt/keyrings/alloy.asc
    Enabled: yes
    EOF
    sudo apt update

Without alloyctl: `sudo curl -fsSLo /etc/apt/keyrings/alloy.asc https://alloy.tg11.org/apt/keys/alloy.asc`,
then compare `gpg --show-keys /etc/apt/keyrings/alloy.asc` with the fingerprint on `https://alloy.tg11.org/apt/tg11/`.

### Private repositories

Give apt an Alloy token that may read the repository, in a file only root can read:

    sudo install -m 600 /dev/stdin /etc/apt/auth.conf.d/alloy.conf <<'EOF'
    machine https://alloy.tg11.org/apt/tg11 login token password alloy_...
    EOF
    sudo apt update

Best a [read-only one](accounts.md#read-only-tokens). `read:<glob>` limits which `.deb` files it downloads; the signed
index still shows it the names of all packages in the repository.

## Why a separate OpenPGP key

apt only verifies OpenPGP signatures (gpgv, or sqv on newer releases), so Alloy's Ed25519 + SLH-DSA
metadata keys cannot sign apt indexes. The apt key is a v4 Ed25519 OpenPGP key, generated and used by
Alloy itself (`alloy/openpgp.py`, checked against real gpgv in the tests); no GnuPG keyring on the server.

The offline root vouches for it: root.json gains an `openpgp.apt` list of fingerprints, signed with the
same hybrid root signatures as everything else. `alloyctl apt-key` walks to the newest root, then installs
the served keys whose fingerprints are in that list. `alloy root import` refuses a root that certifies no
key the server holds. See [keys.md](keys.md) for the ceremony.

## Changing the key later

The key never expires on clients (no OpenPGP expiry date), and a rollover overlaps: `alloy keys add-apt`
makes every `InRelease` carry a signature from the old and the new key, `/apt/keys/alloy.asc` serves both,
and `alloy apt keyring-deb --upload stable` publishes a `tg11-archive-keyring` holding both. A machine with
either key keeps updating (checked against real `apt-get update` in the tests). Full steps in
[keys.md](keys.md#rolling-over-to-a-new-apt-key).
