# Keys and the root ceremony

File formats (`.alkey`, `.alroot`, ...) are in [formats.md](formats.md). Keys and roots made before
those existed (`root.key`, `root.json`, `release.key`) keep working.

Alloy's trust model follows TUF. Three roles:

| Role | Where the key lives | Signs | Lifetime |
|---|---|---|---|
| root | offline machine / USB, never on the server | `root.alroot`: which keys hold every role | 1 year (`--expires-days`) |
| release | `/var/lib/alloy/keys/release.alkey` (0600, user `alloy`) | each package manifest | 30 days, re-signed automatically |
| timestamp | `/var/lib/alloy/keys/timestamp.alkey` | `timestamp.json`: hash + version of every manifest | 1 day, re-signed automatically |
| apt | `/var/lib/alloy/keys/apt.key` | hosted apt `InRelease` / `Release.gpg` (OpenPGP Ed25519, because apt only speaks OpenPGP) | `Valid-Until` 7 days, re-signed automatically; certified by fingerprint in `root.alroot` |

Every key is **hybrid**: one Ed25519 key plus one SLH-DSA-SHA2-128s key (FIPS 205). A document is valid only
when every algorithm its role lists has a valid signature. Clients additionally require at least one classical
and one hash-based algorithm, so a root that silently drops SLH-DSA is refused. No RSA anywhere.

Randomness comes from `os.urandom` (getrandom on Linux, BCryptGenRandom on Windows). `--extra-entropy /dev/ttyUSB0`
(Infinite Noise, OneRNG, an SDR dump...) is hashed together with it, never used alone.

## First setup

On the server:

    alloy init
    alloy keys generate-online          # writes release/timestamp .alkey + .pub

Copy `release.pub` and `timestamp.pub` to the offline machine. There:

    pip install tg11-alloy
    alloy keys generate --role root --out root.alkey [--extra-entropy /dev/ttyACM0]
    alloy root create --root-key root.alkey --release-pub release.pub --timestamp-pub timestamp.pub

It prints the **root fingerprint**. Publish it on tg11.org and bake it into the MISERY installer. Back up
`root.alkey` on two USB sticks, then copy only `root.alroot` back to the server:

    alloy root import root.alroot

Clients pin it once:

    alloyctl trust --fingerprint <fingerprint>

## Upgrading keys without locking anyone out

Two promises hold for every kind of key here, and the tests in `tests/test_key_rollover.py` check them:

* **Old key only, still gets updates.** A machine that pinned root v1 years ago, or still has the first
  `tg11-archive-keyring`, keeps working after every rotation, and even after its own root has expired.
* **Newest key only, still verifies old things.** A machine set up today, that has never seen the old keys,
  can still verify a `.alloy` bundle signed before the keys changed.

How each one works:

| Thing | Old-key-only machine | Newest-key-only machine |
|---|---|---|
| Root metadata (alloyctl, MISERY installer) | Walks root 1 → 2 → … → N. Each step is checked by signature, never by date, so expired intermediate roots don't matter. Only the newest root must be current. | Keeps every root it has verified in `roots/`. A client pinned at root N fetches 1 … N-1 once and accepts each one by the hash root N records (`previous`), or for older unlinked roots by root N's own root signatures. |
| Release / timestamp keys | Old and new key are both listed in a root for a while; switching is just a file swap on the server. | Verifies an old bundle's manifest against the older root that listed its release key, unless a later root **revoked** that key. |
| apt OpenPGP key | During a rollover every `InRelease` / `Release.gpg` carries one signature per active key. apt accepts a file when one signature is from a key in its keyring, so the old keyring keeps working, then installs the new `tg11-archive-keyring` (which holds both keys). The OpenPGP keys have no expiry date at all: there is nothing to expire on a client. | apt always fetches the current index, which is signed by the new key. Packages themselves aren't signed, so there is nothing old to re-verify. |

The one thing that **does** lock everyone out is the newest root expiring (that's the Windows-style failure,
and TUF clients must refuse it, or a frozen mirror could serve old metadata forever). So:

* The server logs a warning on every re-sign pass from 60 days before root expiry, `/healthz` reports
  `root_expires` (and a `warning` field), and `alloy keys status` prints the days left.
* Renewing is one command on the offline machine (next section). Do it a month or two early.

## Renewing the root (every year)

On the offline machine, with alloy 0.3.0 or newer and the current root file:

    alloy root renew --previous root-v2.json --root-key root.key
    # -> root-v3.alroot: same keys, new expiry (--expires-days, default 365), hash-linked to v2

Copy `root-v3.alroot` to the server and run `alloy root import root-v3.alroot`. Every client follows by itself.
`alloy root renew` keeps everything in the old root (keys, thresholds, certified apt keys) unless told otherwise,
and refuses to write a root that clients would reject. It also takes the options below, in any combination.

## Rotating the release and timestamp keys (zero downtime)

    # server
    alloy keys generate-online --next          # release.next.alkey, timestamp.next.alkey (+ .next.pub); nothing changes yet
    # offline machine: list the new keys next to the old ones
    alloy root renew --previous root-vN.alroot --root-key root.key \
        --release-pub release.next.pub --timestamp-pub timestamp.next.pub
    # server
    alloy root import root-vN+1.alroot
    alloy keys activate-online                 # switch; old key files kept as *.old-<time>; everything re-signed
    # offline machine, any time later: stop listing the old keys
    alloy root renew --previous root-vN+1.alroot --root-key root.key \
        --drop-pub release.pub.old-<time> --drop-pub timestamp.pub.old-<time>

Use `--revoke-pub` instead of `--drop-pub` if the old key **leaked**: a revoked key is never honoured again,
not even for bundles made before the rotation (so those need re-exporting). A dropped key still verifies
bundles it signed back when it was current. The running server picks up the new key files without a restart.

`alloy keys generate-online --force` still exists for emergencies, but it replaces the keys at once: clients get
errors until the new root is imported.

## Rotating the root key

    alloy keys generate --role root --out root-2.alkey
    alloy root renew --previous root-vN.alroot --root-key root.key --new-root-key root-2.alkey

Root N+1 is signed by both keys; clients that trust root N check the old key's signature and move to the new
one. Because the new root records root N's hash, machines that start out trusting only the new root can still
prove which keys came before it. The root **fingerprint** clients pin stays the fingerprint of root v1, so
nothing needs re-pinning, ever: old installers, scripts and docs keep working.

## Changing algorithms

Generate keys with `--algorithms` (e.g. adding ML-DSA, or SLH-DSA-SHA2-192s) and roll them in like any other key
above. Clients that do not know an algorithm refuse with "upgrade alloyctl" rather than skipping it.

## apt signing key

Hosted apt repositories are signed with an OpenPGP key (apt cannot verify Ed25519 + SLH-DSA). The offline
root certifies it by listing its fingerprint under `openpgp.apt` in root.json. Adding it is an ordinary
root update, so clients that already trust root v1 follow without re-pinning.

First key, on the server:

    alloy keys generate-apt              # prints the fingerprint; public half in /var/lib/alloy/keys/apt.asc

Copy `apt.asc` to the offline machine and certify it with
`alloy root renew --previous root-vN.alroot --root-key root.key --apt-key apt.asc`. Check that the printed
fingerprint matches the server's, copy only the new root back and `alloy root import` it.

### Rolling over to a new apt key

    # server: from now on every index is signed by the old AND the new key
    alloy keys add-apt
    # offline machine: certify the new key too (apt.asc now holds both keys)
    alloy root renew --previous root-vN.alroot --root-key root.key --apt-key apt.asc
    # server
    alloy root import root-vN+1.alroot
    alloy apt keyring-deb --upload stable      # tg11-archive-keyring YYYY.MM.DD-N with both keys

Machines with the old keyring install the new keyring package through a normal `apt upgrade`, because the
index is still signed by the old key. Months later, once you no longer care about machines that never upgrade:

    alloy keys retire-apt <OLD FINGERPRINT>    # refuses if no remaining key is certified by the root

Even a machine that missed the whole window recovers with `alloyctl apt-key -o /etc/apt/keyrings/alloy.asc`:
it walks the root chain from whatever root it trusted (expired or not) and installs every key the newest root
certifies. `alloy keys status` shows which keys are active, pending and certified at any point.

`alloy keys generate-apt --force` still replaces the key at once (emergency only: every client needs the new key
before its next `apt update`).
