# Syncing a release to a folder

`alloyctl sync` keeps a local folder identical to one release of a package. It is meant for machines you deploy
to again and again: the first run downloads everything, later runs download only the files that changed, and
every file is checked against the signed manifest before it lands.

```console
$ alloyctl sync example-pkg@stable ./example-pkg/ --dry-run
example-pkg@1.2.3 (from stable) -> example-pkg
  would add     app.bin  12.4 MiB
  would add     config.toml  2.1 KiB
dry run: 2 added, 0 updated, 0 unchanged; 12.4 MiB to download

$ alloyctl sync example-pkg@stable ./example-pkg/
...
2 added, 0 updated, 0 unchanged; 12.4 MiB downloaded and verified
```

It talks to the same HTTPS API as `alloyctl pull`, so nothing besides `alloyctl trust` (once per machine) is
needed, and private packages work with the same token you use for `pull`.

## What it does

1. **Pins one release.** The signed manifest is fetched and verified once, and a channel such as `stable` is
   resolved to one exact version before anything is downloaded. If someone promotes a new version while a sync
   is running, the folder still ends up with all of one release, never a mix of two.
2. **Compares file by file.** A file is unchanged when its size and SHA-256 match the manifest. The folder keeps a
   small record, `.alloy-sync.json`, of what the last sync wrote; a file whose size and modification time still
   match that record is not hashed again. `--verify` hashes every file anyway (use it after copying a folder
   around, or when you suspect local damage).
3. **Downloads safely.** A new or changed file is written to a temporary `.alloy-sync-*.part` name in the folder,
   checked against the signed size and SHA-256, and only then renamed over the old one. If the download is cut
   off or the check fails, the old file stays as it was. Run the same command again to carry on: finished files
   are skipped. (Resuming inside a single large file is not supported yet; that file starts over.)
4. **Never deletes by surprise.** Without `--delete`, files the new release no longer has are listed as
   `stale` and kept. With `--delete`, they are removed, but only files an earlier sync wrote and that still
   have exactly the content it wrote. Anything else in the folder (your own notes, a file you edited) is listed
   as `extra` and left alone. Run with `--dry-run` first to see the list.

## Options

| Option | Meaning |
| --- | --- |
| `package@channel` or `package@version` | What to sync. An exact version is best for deployments you want to repeat. |
| `-n`, `--dry-run` | Show what would change; write nothing. |
| `--delete` | Also remove files an earlier sync wrote that this release no longer has. |
| `--verify` | Hash every local file instead of trusting the sync record. |
| `-v`, `--verbose` | Also list unchanged files. |
| `-q`, `--quiet` | Only print the summary. |
| `--json` | Print the plan (with `--dry-run`) or the result as JSON, for scripts. |

The command exits non-zero, and changes nothing more, when a check fails: a file whose hash does not match, a
manifest that does not verify, a name that is not a plain file name, or a folder that an earlier sync filled
from a different package.

## Safety rules

* Names come only from the signed manifest and must be plain file names (no folders, `..`, leading dots or
  path separators). Two names that differ only in case are refused, since they would be one file on Windows
  and macOS.
* A symlink or other special file in the folder where a release file belongs is replaced, never followed.
  `--delete` removes only regular files, never what a link points to.
* Files are written with your normal permissions (umask), never with the server's.
* One folder holds one package from one server. Syncing a different package into it is refused.

## Worked example: deploying to an offline workstation

On a machine with network access, check what will change, then sync an exact version:

```console
$ alloyctl sync example-pkg@1.2.3 /srv/deploy/example-pkg/ --dry-run
$ alloyctl sync example-pkg@1.2.3 /srv/deploy/example-pkg/ --delete --verify
```

If the target workstation has no route to Alloy, carry a release over as one verified bundle instead:

```console
$ alloyctl export example-pkg@1.2.3              # writes example-pkg-1.2.3.alloy
# copy the .alloy file across (USB, scp, rsync ...), then on the target:
$ alloyctl install example-pkg-1.2.3.alloy -o /opt/example-pkg/
```

## What it is not

`alloyctl sync` downloads a changed file whole. It is not rsync's rolling-checksum delta transfer, and it is
not an rsync or SFTP endpoint: Alloy has no SSH access for clients today. An optional read-only rsync/SFTP
export is being designed separately; see {doc}`design/sync-transports`.
