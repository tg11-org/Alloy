# Running a server

alloy.tg11.org is one Alloy server; you can run your own. It is a small FastAPI application with SQLite and files on
disk, and needs Python 3.10 or newer.

## Install

```console
$ python3 -m venv /opt/alloy/venv
$ /opt/alloy/venv/bin/pip install "tg11-alloy[server]"
```

The `deploy/` folder of the repository has the files TG11 uses: a systemd unit (`alloy.service`), an Apache reverse
proxy (`apache-alloy.conf`) and `install-tg11.sh`.

## Set up

```console
$ cp alloy.example.toml /etc/alloy/alloy.toml      # then edit public_url and friends
$ alloy init
$ alloy keys generate-online
$ # the root ceremony happens on an offline machine: see "Keys and the root ceremony"
$ alloy root import root.alroot
$ alloy token create --name misery-build --scope 'publish:misery-*' --scope 'promote:misery-*' --out misery-build.altoken
$ alloy serve
```

The root key never touches the server; {doc}`keys` walks through the ceremony, renewals and rotation.
The server re-signs metadata hourly once it passes half its lifetime, so `timestamp.json` never goes stale while the
service runs.

## Configuration

`alloy.toml` is read from `/etc/alloy/alloy.toml`, or from `-c PATH`. Every setting has a default; the example file
lists them all with comments:

```{literalinclude} ../alloy.example.toml
:language: toml
```

## Day-to-day administration

| Task | Command |
|---|---|
| Repositories | `alloy repo create`, `alloy repo list`, `alloy repo set NAME --owner org:NAME`, `alloy repo member` |
| Organizations | `alloy org create`, `alloy org list`, `alloy org member`, `alloy org delete` |
| Users | `alloy user list`, `alloy user set` |
| apt | `alloy apt upload`, `alloy apt copy`, `alloy apt remove`, `alloy apt list`, `alloy keys generate-apt` |
| Proxy cache | `alloy cache stats`, `alloy cache prune` |
| Tokens | `alloy token create`, `alloy token list`, `alloy token revoke` |
| Packages | `alloy package delete NAME --yes`, `alloy prune --keep N` |
| Signing | `alloy resign`, `alloy keys status` |
| Audit log | `alloy audit` |
| Backups | `alloy backup DIR [--include-keys]`, `alloy restore DIR` |
| Support messages | `alloy support list`, `alloy support close ID` |

Every option is in the {doc}`command-line reference <cli>`.

## Other guides

- {doc}`apt` for proxy and hosted apt repositories
- {doc}`pypi` for Python repositories (hosted, PyPI proxy, group)
- {doc}`huggingface` for the Hugging Face proxy
- {doc}`admin` for the admin panel, organizations and group repositories
- {doc}`accounts` for sign-in with TG11 Accounts, owners, members and private repositories
