# Conda, mamba and pixi

Alloy can cache [conda-forge](https://conda-forge.org), or any other conda channel, for conda, mamba, micromamba and pixi.
It is a proxy only: Alloy doesn't take uploads of your own conda packages.

## Set up (server, once)

One Alloy repository per channel:

    alloy repo create conda-forge --type proxy --format conda     # upstream defaults to https://conda.anaconda.org/conda-forge
    alloy repo create bioconda --type proxy --format conda --upstream https://conda.anaconda.org/bioconda

No restart is needed. The page at `/conda/<repo>/` shows the settings to copy and lists what is cached.

## conda, mamba, micromamba

In `~/.condarc`:

```yaml
channels:
  - https://alloy.tg11.org/conda/conda-forge
default_channels: []
```

`conda install` and `conda create` then need no extra options. For one environment only:

    conda create -n test --override-channels -c https://alloy.tg11.org/conda/conda-forge python

With several channels, list them in the same order as before: `bioconda` after `conda-forge`, for example.

If the Alloy repositories are named like the channels, one line covers them all, and `-c conda-forge` keeps working as it is:

```yaml
channel_alias: https://alloy.tg11.org/conda
```

## pixi

In `pixi.toml`:

```toml
[workspace]
channels = ["https://alloy.tg11.org/conda/conda-forge"]
```

Addresses of packages are part of `pixi.lock`, and of `conda list --explicit`. A lock file made through Alloy points at
Alloy, and one made before keeps pointing at the channel.

## Private repositories

Put an Alloy token in `~/.netrc`, which conda, mamba, micromamba and pixi all read. A
[read-only](accounts.md#read-only-tokens) one is enough:

```text
machine alloy.tg11.org login token password alloy_...
```

Nobody else may be able to read that file (`chmod 600 ~/.netrc`). Credentials in the channel's URL work with conda, but
mamba and micromamba 2.9 and 2.10 leave them out when they download packages.

A token limited to some packages (`read:numpy`) downloads only those. It still sees the names and versions of all packages of
the channel, because a client needs the whole index to work out an environment.

## What the server keeps

| Request | What Alloy does |
|---|---|
| The index of a platform: `repodata.json`, `repodata.json.zst`, `repodata_shards.msgpack.zst`, `current_repodata.json` | Kept for `metadata_ttl` (300 s), then asked for again with its ETag, and served stale if the upstream is down |
| The shards of an index (`<sha256>.msgpack.zst`) | Checked against their name and kept until pruned: they never change |
| Packages (`.conda`, `.tar.bz2`) | Kept until pruned. Once a day Alloy asks whether the channel has replaced or removed the package |
| Packages over `max_file_bytes` (512 MiB) | **Not stored**: a redirect to the upstream |
| An index the channel doesn't have | The "not found" is remembered like an index, so clients get the same answer while the upstream is down |
| `repodata.json.bz2`, `repodata.jlap`, directory listings | Not served; clients use one of the other indexes |

An environment that was installed through Alloy once can be installed again while the channel can't be reached.

Current clients read the index in shards: one small file for each package name they look at. Older ones load it whole, which
for conda-forge is about 60 MB per platform. Alloy passes it on piece by piece and doesn't hold it in memory.

Some channels keep their packages on another host and say so in the index (`base_url`). Clients would go there directly, so
Alloy takes that out of the index and fetches the packages from there itself.

Clients check each package's SHA-256 against the index, so a damaged download isn't installed. That doesn't protect against a
hostile channel: conda packages can run scripts when they are installed.

## Config

| `alloy.toml` | Default | |
|---|---|---|
| `[conda] max_file_bytes` | 536870912 | Default size limit for repositories that don't set their own. GPU packages can be larger |

Per repository, set at creation: `upstream` (`--upstream`), `max_file_bytes` (`--max-file-mb`).

The channels at `repo.anaconda.com` (`defaults`) have their own terms of service, which may require a licence from Anaconda.
Check them before you proxy those; conda-forge and bioconda don't need one.
