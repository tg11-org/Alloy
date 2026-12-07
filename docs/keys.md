# Keys and the root ceremony

File formats (`.alkey`, `.alroot`, ...) are in [formats.md](formats.md). Keys and roots made before
those existed (`root.key`, `root.json`, `release.key`) keep working.

Alloy's trust model follows TUF. Three roles:

| Role | Where the key lives | Signs | Lifetime |
|---|---|---|---|
| root | offline machine / USB, never on the server | `root.alroot`: which keys hold every role | 1 year (`--expires-days`) |
| release | `/var/lib/alloy/keys/release.alkey` (0600, user `alloy`) | each package manifest | 30 days, re-signed automatically |
| timestamp | `/var/lib/alloy/keys/timestamp.alkey` | `timestamp.json`: hash + version of every manifest | 1 day, re-signed automatically |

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
