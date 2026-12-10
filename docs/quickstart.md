# Quickstart

This page assumes `alloyctl` is {doc}`installed <install>`.

## Trust the server, once

```console
$ alloyctl trust --fingerprint c1b71648be47bfe71bf9f4b34765610860fdccd7492d5ce2fa64f34afe25143b
trusting https://alloy.tg11.org: root v2, expires <date>
```

This pins alloy.tg11.org's root of trust on this machine. Every later root must be signed by the one before it, so the
fingerprint of root v1 is all you ever need. Use `--server URL` (or `ALLOY_SERVER`) for another Alloy server, and
`--root FILE.alroot` if you were given the root file instead of a fingerprint.

## Download a package

```console
$ alloyctl pull misery-tg11@stable -o mods/
verified  mods/<file>  <sha256>
```

`package@channel` follows a channel; `package@1.3.0` pins an exact version. `--file NAME` downloads only some assets.
Every file is checked against the size and SHA-256 in a manifest whose signatures, version and expiry were verified
first. A file that does not match is never moved into place.

## See what is there

```console
$ alloyctl info misery-tg11
$ alloyctl latest misery-tg11@stable      # verified update check: prints the version
```

`latest` is what an installer or launcher calls to decide whether to update.

## Install without a network

```console
$ alloyctl export misery-tg11@stable                 # writes misery-tg11-<version>.alloy
$ alloyctl verify misery-tg11-0.19.0.alloy
$ alloyctl install misery-tg11-0.19.0.alloy -o mods/
```

A `.alloy` bundle carries the files and all the signed metadata needed to check them, so `verify` and `install` work
on a machine with no network at all. If that machine has never run `alloyctl trust`, pass `--fingerprint`.

## From Python

```python
from alloy.client.api import Client

c = Client("https://alloy.tg11.org")
c.bootstrap(fingerprint="c1b71648be47bfe71bf9f4b34765610860fdccd7492d5ce2fa64f34afe25143b")  # once
for f in c.pull("misery-loader", "stable", "C:/Games/MISERY/loader"):
    print(f.name, f.sha256)
print(c.latest("misery-loader", "stable"))
```

See {doc}`python` for the whole API.

## Next

- Publishing your own packages: {doc}`publishing`
- Every command and option: {doc}`cli`
