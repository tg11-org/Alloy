# Alloy

**One repository. Every ecosystem.**

Alloy is TG11's artifact repository, running at [alloy.tg11.org](https://alloy.tg11.org). It hosts packages with
immutable versions and channels, serves apt, Python (pip), npm, Cargo (Rust) and NuGet/Chocolatey repositories, proxies Go modules, Maven repositories, Conda channels, Launchpad PPAs, the Snap Store, GitHub Releases, Docker images and the Hugging Face Hub, and signs every manifest twice, with
Ed25519 and with the post-quantum SLH-DSA, so a client can prove it got exactly what was published.

This documentation covers `alloyctl` (the verifying command-line client and Python library) and `alloy` (the server).


```{toctree}
:hidden:
:maxdepth: 2
:caption: Getting started

install
quickstart
```

```{toctree}
:hidden:
:maxdepth: 2
:caption: Guides

publishing
sync
rsync
apt
pypi
npm
cargo
nuget
go
maven
conda
docker
snap
github
iso
huggingface
accounts
webhooks
```

```{toctree}
:hidden:
:maxdepth: 2
:caption: Reference

cli
python
http-api
formats
```

```{toctree}
:hidden:
:maxdepth: 2
:caption: Running a server

server
admin
keys
```

```{toctree}
:hidden:
:maxdepth: 1
:caption: Project

changelog
design/sync-transports
GitHub repository <https://github.com/tg11-org/alloy>
alloy.tg11.org <https://alloy.tg11.org>
```

## At a glance

```console
$ pip install tg11-alloy
$ alloyctl trust --fingerprint c1b71648be47bfe71bf9f4b34765610860fdccd7492d5ce2fa64f34afe25143b
$ alloyctl pull misery-tg11@stable -o mods/
```

```python
from alloy.client.api import Client

Client("https://alloy.tg11.org").pull("misery-loader", "stable", "loader/")
```

## What's inside

- **Hosted packages** with immutable versions, assets with sizes and SHA-256 hashes, and channels (`stable`,
  `test`, ...) that point at a version. Promoting is moving a pointer.
- **Hybrid-signed metadata**: Ed25519 *and* SLH-DSA (FIPS 205), with a TUF-style offline root, online
  release and timestamp keys, versions and expiry against rollback and freeze attacks. See {doc}`keys`.
- **apt**: proxies of Ubuntu and Debian mirrors, and hosted repositories for your own `.deb` files. See {doc}`apt`.
- **Python packages**: a pip/uv index with hosted packages (`twine upload`), a PyPI proxy and groups. See {doc}`pypi`.
- **Rust crates**: a crates.io proxy, and hosted crates with `cargo publish`. See {doc}`cargo`.
- **Windows packages**: NuGet and Chocolatey feeds, proxied or your own. See {doc}`nuget`.
- **Go, Maven and Gradle**: caching proxies for Go modules and Maven repositories. See {doc}`go` and {doc}`maven`.
- **Conda, mamba and pixi**: a caching proxy for conda-forge and other channels. See {doc}`conda`.
- **Docker images**: a pull-through proxy for Docker Hub, ghcr.io and other registries, and your own with `docker push`. See {doc}`docker`.
- **Linux ISOs**: the newest image of Ubuntu, Debian, Fedora and others, checked and cached. See {doc}`iso`.
- **Hugging Face proxy**: `HF_ENDPOINT` support for `hf`, `transformers`, vLLM and friends. See {doc}`huggingface`.
- **Offline bundles**: `.alloy` files that verify and install with no network. See {doc}`formats`.
- **Sign-in and personal tokens** with TG11 Accounts and `alloyctl login`. See {doc}`accounts`.

## Where to go next

- New here? {doc}`install`, then the {doc}`quickstart`.
- Publishing packages: {doc}`publishing`. Every command: {doc}`cli`. The library: {doc}`python`.
- Running your own server: {doc}`server` and {doc}`keys`.
