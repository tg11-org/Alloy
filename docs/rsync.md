# rsync over SSH (read-only)

Alloy can serve public releases to any stock `rsync` client over SSH. The service is read-only and goes through
Cloudflare Access. It runs as its own SSH server, separate from the machine's administrative SSH, and only ever
runs `rsync` in read-only mode inside a copy of the public releases.

To mirror one package onto a deployment machine with full signature checks, {doc}`sync` (`alloyctl sync`) is still
the simplest route. rsync is for when you want stock tools, or rsync's delta transfer for large files.

## One-time setup

You need `rsync`, OpenSSH, and [`cloudflared`](https://developers.cloudflare.com/cloudflare-one/connections/connect-devices/warp/)
(the access client) on your `PATH`. Then:

```console
$ alloyctl trust --fingerprint <root fingerprint>      # once per machine, if not done already
$ alloyctl login                                       # a personal token, used to enroll your key
$ alloyctl ssh setup
service   alloy-sync@alloy-ssh.tg11.org (port 22, through Cloudflare Access)
host key  SHA256:...  (verified: signed by https://alloy.tg11.org's timestamp key under your pinned root)
key       ~/.config/alloy/ssh/id_ed25519
enrolled  SHA256:... as 'alloyctl on laptop', expires 2027-12-17
wrote     ~/.config/alloy/ssh/config
          ~/.config/alloy/ssh/known_hosts
```

`alloyctl ssh setup`:

* reads the service's address and **host key from Alloy's signed metadata**, checked against the root you pinned,
  so the first connection never asks you to trust an unknown host;
* makes an ed25519 key for you (or uses `--key PATH`) and sends **only the public half** to your account;
* writes its own SSH `config` and `known_hosts` in Alloy's folder. It never reads or changes `~/.ssh/config` or
  `~/.ssh/known_hosts`.

No token? Use `alloyctl ssh setup --no-enroll` and paste the `.pub` file on your Account page under
**SSH keys for rsync**. Keys expire after 30, 90 or 365 days, and you can revoke one any time on that page or with
`alloyctl ssh revoke ID`. Revoking takes effect on the next connection.

## Using it

```console
$ rsync -av --list-only -e 'ssh -F ~/.config/alloy/ssh/config' alloy:
$ rsync -avP -e 'ssh -F ~/.config/alloy/ssh/config' alloy:example-pkg/stable/ ./example-pkg/
$ rsync -avP -e 'ssh -F ~/.config/alloy/ssh/config' alloy:example-pkg/versions/1.2.3/ ./example-pkg/
```

The first connection opens a browser for Cloudflare Access. The layout is:

| Path | What it is |
| --- | --- |
| `<package>/<channel>/` | The release a channel (`stable`, `testing`, ...) points at |
| `<package>/versions/<version>/` | Every kept version |
| `.SHA256SUMS` in each release | `sha256sum -c .SHA256SUMS` |
| `.alloy-release.json` | Package, version, files, sizes, hashes |

Each connection sees one consistent snapshot. If a channel moves while you are copying, you still get the whole of
the old release, and the next run picks up the new one. To check a copy against Alloy's signed manifest, not just
the checksum file:

```console
$ alloyctl sync example-pkg@1.2.3 ./example-pkg/ --verify --dry-run
```

## What the service refuses

Everything except reading with rsync. That includes shells and commands, uploads and remote deletes, `..` and
absolute paths outside the export, port, agent and X11 forwarding, terminals, SFTP and `scp`, unknown, revoked or
expired keys, and private packages, which are never in the export at all. A changed host key fails the connection
(`StrictHostKeyChecking yes`).

## Running the service (operators)

1. Configure the export and the service in `alloy.toml`, then restart Alloy:

   ```toml
   [export]
   dir = "/var/lib/alloy/export"
   repositories = ["raw"]
   ssh_host = "alloy-ssh.example.org"
   ssh_host_key_file = "/etc/ssh/alloy_sync_host_ed25519_key.pub"
   ssh_authorized_keys = "/var/lib/alloy/ssh/authorized_keys"
   ```

2. `sudo sh deploy/alloy-sshd/install.sh` creates the `alloy-sync` account and its own host key, and starts
   `alloy-sshd` on `127.0.0.1:2222`. It bind-mounts the export read-only at `/srv/alloy-export`. It does not touch
   the system `sshd`, and it fails loudly if the system `sshd`'s effective config changed.
3. Publish the hostname through your tunnel to `ssh://127.0.0.1:2222`, behind an access policy.
4. `alloy resign --force` so the signed timestamp carries the host key, then `alloy export build`.

Undo with `sudo sh deploy/alloy-sshd/uninstall.sh`. Server commands: `alloy ssh-keys list|revoke|write`,
`alloy export build|status|clear`.
