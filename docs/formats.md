# Alloy file formats

| Extension | What it is | Starts with | Secret? |
|---|---|---|---|
| `.alloy` | Signed offline bundle: one release, its files, the signed manifest and the whole root chain | `ALLOY-BUNDLE 1\n` then a zip | no |
| `.alroot` | Root metadata (the root of trust) | `ALLOY-ROOT 1\n` then signed JSON | no |
| `.alkey` | Private hybrid key (Ed25519 + SLH-DSA) | `ALLOY-KEY 1\n` then key JSON | **yes**, written 0600 |
| `.altoken` | Publisher token, with the server and scopes it is for | `ALLOY-TOKEN 1` then `key: value` lines | **yes**, written 0600 |

The magic line means a file is recognised even after it is renamed. Older files keep working:
`root.json`, `*.key` and a plain token file are all still read. Public key halves stay plain JSON `.pub`.

## `.alloy` bundles

    alloyctl export misery-tg11@stable                 # online: verify, then write misery-tg11-0.19.0.alloy
    alloyctl verify misery-tg11-0.19.0.alloy           # offline
    alloyctl install misery-tg11-0.19.0.alloy -o C:\Games\MISERY\loader

Inside (a normal zip after the magic line, files stored uncompressed):

    bundle.json                  server, package, version, the channel it came from, export time
    metadata/root/<n>.root.json  every root version, as signed
    metadata/package.json        the signed package manifest, byte for byte
    metadata/timestamp.json      timestamp at export (informational)
    files/<name>                 the release files

`verify` and `install` work with no network. They start from the root this machine already trusts
(`alloyctl trust`), or from root 1 in the bundle if it matches `--fingerprint`. They walk newer roots in the
bundle, check the manifest's Ed25519 and SLH-DSA signatures and its expiry, then check every file's size
and SHA-256 and refuse any file the manifest doesn't list. `install` re-hashes each file as it is written.

Manifests are valid for 30 days. An older USB copy fails with "manifest expired"; `--allow-expired` accepts
it with a warning. Offline, nobody can tell whether a newer release exists, which is why the timestamp is
not checked.

## `.altoken`

    alloy token create --name misery-build --scope 'publish:misery-*' --scope 'promote:misery-*' --out misery-build.altoken
    alloyctl token save --name misery-build --from old-plain-token.txt     # convert an existing token
    alloyctl token show

`alloyctl` picks a token in this order: `--token`, `--token-file`, `ALLOY_TOKEN`, `ALLOY_TOKEN_FILE`, then the
`.altoken` in `~/.alloy` (`%USERPROFILE%\.alloy` on Windows) whose `server:` matches. Tokens live in the home
folder, not AppData, because sandboxed (Store/MSIX) apps redirect AppData writes.

Add `*.altoken` and `*.alkey` to `.gitignore` in any repo that publishes.
