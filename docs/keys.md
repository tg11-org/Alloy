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

## Rotation

* Online key compromised or due: `alloy keys generate-online --force`, then on the offline machine
  `alloy root create --version N+1 --root-key root.alkey --old-root-key root.alkey ...` and `alloy root import`.
  Clients walk root N to N+1 automatically and forget versions signed by the old timestamp key.
* Root rotation: generate a new root key, create root N+1 with `--root-key new.alkey --old-root-key old.alkey`.
  Root N+1 must carry valid signatures from both, which clients check.
* Changing algorithms (e.g. adding ML-DSA, or SLH-DSA-SHA2-192s): generate keys with `--algorithms`, issue a
  new root. Clients that do not know an algorithm refuse with "upgrade alloyctl" rather than skipping it.

## apt signing key

Hosted apt repositories are signed with an OpenPGP key (apt cannot verify Ed25519 + SLH-DSA). The offline
root certifies it by listing its fingerprint under `openpgp.apt` in root.json. Adding it is an ordinary
root update: same root key, version + 1, so clients that already trust root v1 follow without re-pinning.

On the server:

    alloy keys generate-apt              # prints the fingerprint; public half in /var/lib/alloy/keys/apt.asc

Copy `apt.asc` (plus the current `release.pub` and `timestamp.pub`) to the offline machine. There, with
alloy 0.2.0 or newer:

    alloy root create --version N+1 --root-key root.key \
        --release-pub release.pub --timestamp-pub timestamp.pub \
        --apt-key apt.asc --out root-vN+1.json

Check that the printed "certifying apt signing key" fingerprint matches the server's. Copy only
`root-vN+1.json` back and run `alloy root import root-vN+1.json`.

Rotating the apt key: `alloy keys generate-apt --force` re-signs every distribution with the new key at once,
so do the root update straight after it (or certify both: pass `--apt-key old.asc --apt-key new.asc` before
rotating, then drop the old one in the next root). apt clients need the new key file:
`alloyctl apt-key -o /etc/apt/keyrings/alloy.asc`.
