# Publishing

Publishing needs a token with the right scope for the package:

| Scope | Allows |
|---|---|
| `publish:<pattern>` | upload new versions (and `.deb` files to hosted apt repositories) |
| `promote:<pattern>` | move channels, copy between apt distributions |
| `delete:<pattern>` | delete versions no channel points at |
| `admin` | everything |

Patterns are package names with `*` wildcards, such as `publish:misery-*`.

## Getting a token

- **Signed-in users** run `alloyctl login`, which opens the browser, asks you to confirm a short code and saves a
  personal token for your own repositories. `alloyctl whoami` shows what it may do; `alloyctl logout` revokes it.
  You can also make tokens on the Account page. See {doc}`accounts`.
- **Build machines** get a token from the operator (`alloy token create ...`) as a `.altoken` file.
  Save it with `alloyctl token save --name misery-build --from misery-build.altoken`.

alloyctl looks for a token in this order: `--token`, `ALLOY_TOKEN`, `--token-file`, then the matching `.altoken`
in `~/.alloy/` (or `ALLOY_TOKEN_DIR`). `alloyctl token show` tells you which one it would use, without printing it.

## Publish, promote, delete

```console
$ alloyctl publish misery-pack@1.3.0 MISERY.pak --changelog CHANGES.md --channel test
$ alloyctl promote misery-pack@1.3.0 stable
$ alloyctl delete misery-pack@1.2.0
```

Versions are immutable: once `1.3.0` is published its files never change. A channel is a pointer, so promoting
`1.3.0` to `stable` is instant and rolling back is promoting the previous version again. `--readme`,
`--description` and `--repository` set what the package page shows and which repository holds a new package.

## Several files, and big releases

One version can hold several files: list them all in one command.

```console
$ alloyctl publish example-app@0.1.0 example-app.AppImage example-app.flatpak example-app.snap \
      example-app.tar.gz --channel testing
```

Package names are lowercase (letters, digits, `.`, `_`, `-`), and `alloyctl` checks every name before it uploads
anything. A channel is created the first time you point it at a version, so any lowercase name works, though
`stable` and `testing` are the ones people expect.

Cloudflare, in front of alloy.tg11.org, drops any request over 100 MB. So when a release is bigger than 64 MiB,
`alloyctl` uploads each file in resumable 32 MiB chunks and then publishes them in one step. A dropped chunk is
retried from where the server says it got to. The server checks each file's size and SHA-256 before the version
exists, and nothing is published if any file is missing. `--chunked` forces this for a smaller release,
`--no-chunked` turns it off, and `-q` hides the progress line. Unfinished uploads are deleted after a day. Chunked
uploads need an Alloy server at 0.13.0 or later.

## From Python

```python
from pathlib import Path
from alloy.client.api import Client

c = Client("https://alloy.tg11.org")          # token found as above, or Client(..., token="...")
c.publish("misery-pack", "1.3.0", [Path("MISERY.pak")], channel="test")
c.promote("misery-pack", "1.3.0", "stable")
```

## apt packages

```console
$ alloyctl apt-upload tg11 mypkg_1.2-1_amd64.deb --dist testing
$ alloyctl apt-copy tg11 mypkg 1.2-1 --from testing --to stable
```

See {doc}`apt`.
