# Snap packages

Alloy caches snaps from the Snap Store under `/snap/<repo>/`. It works like `snap download`: Alloy fetches the
`.snap` file and the signed assertions that go with it and keeps both, and your machine installs them with
`snap ack` and `snap install`.

snapd itself only talks to Canonical's store (or to an on-site store proxy that Canonical signs a `store`
assertion for), so Alloy can't sit in snapd's config the way it sits in apt's sources. What it gives you is a
cache, a way to fetch snaps on a machine that can't reach the store, and the same downloads every time.

## Server

    alloy repo create snapcraft --type proxy --format snap        # upstream defaults to https://api.snapcraft.io

## Client

    alloyctl snap-download librepcb                    # this machine's architecture, latest/stable
    alloyctl snap-download librepcb --channel beta --arch arm64 -o ~/snaps
    sudo snap ack librepcb_*.assert
    sudo snap install librepcb_*.snap

`alloyctl` checks the file against the sha3-384 the store published for that revision before writing it, and
says which base snap (`core22`, `core24`...) it needs. snapd installs a missing base from the store; on a machine
that can't reach the store, `alloyctl snap-download core22` first and install it the same way. A snap with
`confinement: classic` needs `--classic` on `snap install` (alloyctl prints the right command).

Without alloyctl:

    curl -fsS "https://alloy.tg11.org/snap/snapcraft/resolve/librepcb?channel=stable&arch=amd64"
    # -> JSON with snap_url and assert_url; download both, then snap ack / snap install

Without root, a snap is a SquashFS image: `unsquashfs -d librepcb librepcb_*.snap` unpacks it and many programs
run from there, as long as they don't need libraries that only their base snap provides.

## Why it is safe

snapd verifies every assertion in the `.assert` file up to Canonical's root key, which is built into snapd,
and refuses a `.snap` whose sha3-384 differs from the one in the signed `snap-revision` assertion. Alloy only
passes those through, so neither Alloy nor its cache can change what gets installed.

## URLs

| URL | What |
|---|---|
| `/snap/<repo>/` | how-to page and the snaps cached so far |
| `/snap/<repo>/info/<name>` | the store's channel map for a snap (cached `metadata_ttl`, 5 minutes) |
| `/snap/<repo>/resolve/<name>?channel=&arch=` | one revision: version, size, sha3-384, base, `snap_url`, `assert_url` |
| `/snap/<repo>/download/<snap-id>_<revision>.snap` | the file (a revision never changes; kept until pruned) |
| `/snap/<repo>/assertions/<sha3-384 hex>.assert` | `snap-revision` plus everything it needs, prerequisites first |

A closed channel follows the next more stable one, as in snapd: `--channel beta` gives the candidate or stable
revision when beta is empty. Branches (`track/risk/branch`) are not supported. Assertions are re-checked with
the store daily; snap files are cached like apt pool files and pruned with the rest of the proxy cache.
