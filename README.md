<p align="center"><img src="https://raw.githubusercontent.com/tg11-org/alloy/main/src/alloy/server/static/logo.svg" width="96" alt=""></p>

# Alloy

**One repository. Every ecosystem.** A small artifact repository for TG11, served at `alloy.tg11.org`.

Phase 1 (this code) is enough for the MISERY mods:

* **Hosted raw repositories** with packages, immutable versions and assets (size, SHA-256, upload time).
* **Channels** (`stable`, `test`, ...) point at a version. Promoting is moving a pointer.
* **Hybrid-signed metadata**: every manifest is signed with Ed25519 *and* SLH-DSA (FIPS 205); clients need both.
  TUF-style offline root, online release/timestamp keys, versions and expiry against rollback and freeze attacks.
  See [docs/keys.md](docs/keys.md).
* **Scoped tokens**: e.g. the build machine gets `publish:misery-*`; `promote:` and `delete:` are separate; `admin`.
  `read:tg11-*` only downloads those packages from private repositories ([docs](docs/accounts.md#read-only-tokens)).
  Signed-in users make their own personal tokens for their repositories (Account page or `alloyctl login`).
  Only token hashes are stored. Every publish, promote, delete and prune is in the audit log.
* **Download pages** per package (readme, versions, channels, changelog, hashes) and the update check
  `GET /v1/<package>/<channel>/latest`.
* **alloyctl**, a verifying client and library: `alloyctl pull misery-pack@stable`.
* Own file formats: `.alloy` signed offline bundles (`alloyctl export` / `verify` / `install`, no network
  needed), `.alroot`, `.alkey` and `.altoken`. See [docs/formats.md](docs/formats.md).
* Retention (`alloy prune`, never touches a version a channel points at), download counts, backup and verified restore.

**apt** ([docs/apt.md](docs/apt.md)): point a Debian or Ubuntu machine at `https://alloy.tg11.org/apt/...`

* **Proxy** repositories cache an upstream mirror (`/apt/ubuntu`, `/apt/debian`...). Upstream signatures pass
  through untouched, so apt still checks the distribution's own keys.
* **Hosted** repositories hold your own `.deb` files. Alloy writes `Packages`, `Release` and `InRelease`, signed
  with an OpenPGP Ed25519 key that the offline root certifies. Promotion between distributions is `apt-copy`.

**Hugging Face** ([docs/huggingface.md](docs/huggingface.md)): `export HF_ENDPOINT=https://alloy.tg11.org/hf/huggingface`
and `hf download`, `transformers`, vLLM and friends go through Alloy. Repo info, file lists and small files are cached;
model weights are handed out as the Hub's own CDN redirect, so they download straight to the machine that asked and
never fill the server's disk.

**Python packages** ([docs/pypi.md](docs/pypi.md)): a pip/uv index at `/pypi/<repo>/simple/`. Hosted repositories
take `twine upload` and `uv publish`, a proxy caches PyPI, and a group serves both from one URL, each project from the
first member that has it (so a private name can't be taken over from PyPI). `tg11-alloy` itself installs from
`https://alloy.tg11.org/pypi/pip/simple/`; PyPI stays its main home.

**npm** ([docs/npm.md](docs/npm.md)): a registry at `/npm/<repo>/` for npm, pnpm, Yarn and Bun. Hosted repositories
take `npm publish` (log in with an Alloy token), a proxy caches registry.npmjs.org, and a group serves both from one
URL, each package from the first member that has it.

**Rust crates** ([docs/cargo.md](docs/cargo.md)): a Cargo registry at `/cargo/<repo>/`. A proxy caches crates.io without
changing `Cargo.toml` or `Cargo.lock`, hosted repositories take `cargo publish` and `cargo yank`, and a group serves both
from one URL.

**NuGet and Chocolatey** ([docs/nuget.md](docs/nuget.md)): Windows and .NET package feeds at `/nuget/<repo>/`, V3 for
`dotnet` and Visual Studio, V2 for Chocolatey. A proxy caches nuget.org or the Chocolatey Community Repository, hosted
repositories take `dotnet nuget push` and `choco push`, and a group serves them from one URL.

**Go modules** ([docs/go.md](docs/go.md)): a module proxy at `/go/<repo>` that caches proxy.golang.org and Go's checksum
database. Set `GOPROXY` to it; `go.mod` and `go.sum` don't change.

**Maven and Gradle** ([docs/maven.md](docs/maven.md)): `/maven/<repo>/` caches Maven Central, or another Maven repository
such as the Gradle Plugin Portal.

**Conda** ([docs/conda.md](docs/conda.md)): `/conda/<repo>/` caches conda-forge or another channel for conda, mamba,
micromamba and pixi.

**Docker images** ([docs/docker.md](docs/docker.md)): `docker pull alloy.tg11.org/<repo>/<image>` pulls through Alloy from
Docker Hub, ghcr.io or another registry and keeps the layers, so the next pull is quick and doesn't count against Docker
Hub's limit. A hosted repository takes your own images with `docker push`. Works with Docker, Podman and containerd.

**GitHub Releases** ([docs/github.md](docs/github.md)): swap `https://github.com` for
`https://alloy.tg11.org/github/<repo>` in a release download URL. Assets are cached after the first download, once they
match the SHA-256 digest GitHub publishes; `releases/latest/download/...`, tag source archives and the release JSON
of the GitHub API work too.

**Linux ISOs** ([docs/iso.md](docs/iso.md)): `/iso/<repo>/ubuntu/desktop/latest.iso` is the newest Ubuntu image, checked
against the distribution's own signature and kept for the next machine. Debian, Fedora, Arch, Linux Mint and Alpine too.

**Admin panel, organizations, group repositories** ([docs/admin.md](docs/admin.md)): `/admin` for site admins,
organizations that own repositories together, and group repositories that put several apt, Python or Hugging Face
repositories behind one URL.

**Browse and sign-in** ([docs/accounts.md](docs/accounts.md)): `/browse/` lists every file Alloy holds, like a
mirror's "Index of /" page, including what the apt proxies have cached so far. Sign-in with TG11-Accounts
(OpenID Connect) is built in and off until configured; repositories can have an owner, members and private
visibility, the groundwork for personal hosted and proxy repositories.

**Site pages**: Install (`/install`, every way to install), About, FAQ, Guidelines, Terms, Privacy, Third-Party Services, Status (`/status`: database, root expiry,
timestamp freshness), Changelog (`src/alloy/server/changelog.md`) and a Support form. Support messages stay on the
server: `alloy support list` and `alloy support close <id>`. Contact addresses and the operator name are
`[server]` settings in `alloy.toml`.

## Install

Python 3.10+, on Linux, macOS or Windows. Full guide: [alloy.tg11.org/install](https://alloy.tg11.org/install)
and the [documentation](https://tg11-alloy.readthedocs.io/) ([docs/install.md](docs/install.md)).

| Way | Command |
|---|---|
| PyPI | `pip install tg11-alloy` ([pypi.org/project/tg11-alloy](https://pypi.org/project/tg11-alloy/)) |
| pip, from git (newest `main`) | `pip install "git+https://github.com/tg11-org/alloy.git"` |
| pip, pinned | `pip install "tg11-alloy @ git+https://github.com/tg11-org/alloy.git@<branch, tag or commit>"` |
| Just the `alloyctl` command | `pipx install "git+https://github.com/tg11-org/alloy.git"` or `uv tool install ...` |
| A downloaded zip (no git) | `pip install https://github.com/tg11-org/alloy/archive/refs/heads/main.zip` |
| From a clone | `git clone https://github.com/tg11-org/alloy.git && cd alloy && pip install -e ".[dev]"` |
| The server | `pip install "tg11-alloy[server]"` |

SLH-DSA comes from the `slh-dsa` package (pure Python, mypyc-compiled wheels), checked in
`tests/test_vectors.py` against NIST ACVP vectors; Ed25519 from `cryptography`.

## Documentation

The Sphinx site in [docs/](docs/) (Read the Docs config in `.readthedocs.yaml`) covers installing, a quickstart,
publishing, apt, Hugging Face, accounts, every `alloyctl` and `alloy` command, the Python API, the HTTP API, file
formats, running a server and the key ceremony. Build it locally:

    pip install -r docs/requirements.txt && sphinx-build docs docs/_build/html

## Server

    cp alloy.example.toml /etc/alloy/alloy.toml
    alloy init
    alloy keys generate-online
    # root ceremony on an offline machine: docs/keys.md
    alloy root import root.alroot
    alloy token create --name misery-build --scope 'publish:misery-*' --scope 'promote:misery-*' --out misery-build.altoken
    alloy serve

Admin commands: `alloy repo create|list`, `alloy apt upload|copy|remove|list`, `alloy cache stats|prune`,
`alloy keys generate-apt`, `alloy package delete NAME --yes`, `alloy token list|revoke`, `alloy resign`, `alloy prune --keep N`,
`alloy audit`, `alloy backup DIR [--include-keys]`, `alloy restore DIR`.

The server re-signs metadata hourly when it passes half its lifetime, so `timestamp.json` never goes stale while
the service runs. Deployment files for tg11 are in [deploy/](deploy/).

## Client

    alloyctl trust --fingerprint <root fingerprint>      # once
    alloyctl pull misery-loader@stable -o loader/
    alloyctl latest misery-pack@stable                   # verified update check
    alloyctl export misery-loader@stable                 # one signed .alloy file for USB / offline installs
    alloyctl install misery-loader-0.1.0.alloy -o loader/  # verified with no network
    alloyctl publish misery-pack@1.3.0 MISERY.pak --changelog CHANGES.md --channel test
    alloyctl promote misery-pack@1.3.0 stable

From Python:

    from alloy.client.api import Client
    Client("https://alloy.tg11.org").pull("misery-loader", "stable", "loader/")

Publishing finds its token in `~/.alloy/*.altoken` (or `--token-file`, `ALLOY_TOKEN`). With sign-in set up,
`alloyctl login` gets a personal token for your own repositories through the browser, like `gh auth login`;
`alloyctl whoami` and `alloyctl logout` go with it ([docs/accounts.md](docs/accounts.md)).

Every download is checked against the size and SHA-256 in a manifest whose signatures, version and expiry were
verified first. A file that does not match is never moved into place.

## HTTP API

| Method | Path | Auth |
|---|---|---|
| GET | `/v1/metadata/root.json`, `/v1/metadata/<n>.root.json` | public |
| GET | `/v1/metadata/timestamp.json` | public |
| GET | `/v1/metadata/packages/<pkg>.json`, `/v1/metadata/packages/<pkg>/<n>.json` | public |
| GET | `/v1/<pkg>/<channel>/latest` | public (unsigned convenience view) |
| GET | `/files/<pkg>/<version>/<file>` | public |
| POST | `/v1/packages/<pkg>/versions/<version>` (multipart `files`, `channel`, `readme`, `changelog`, `description`, `repository`) | `publish:` |
| PUT | `/v1/packages/<pkg>/channels/<channel>` `{"version": ...}` | `promote:` |
| DELETE | `/v1/packages/<pkg>/versions/<version>` | `delete:` |
| GET | `/`, `/packages/<pkg>`, `/packages/<pkg>/<version>`, `/healthz`, `/api/docs` | public |
| GET | `/apt/<repo>/`, `/apt/<repo>/dists/...`, `/apt/<repo>/pool/...`, `/apt/keys/alloy.asc` | public |
| GET, HEAD | `/hf/<repo>/api/models/...`, `/hf/<repo>/<org>/<model>/resolve/<rev>/<file>` (Hub API subset) | public |
| GET | `/pypi/<repo>/simple/`, `/pypi/<repo>/simple/<project>/` (PEP 503 / 691), `/pypi/<repo>/packages/...`, `/pypi/<repo>/files/...` | public |
| POST | `/pypi/<repo>/` (legacy upload API: `twine upload`, `uv publish`) | `publish:` |
| GET | `/browse/`, `/browse/<repo>/<dir>/` (`?format=json` for JSON) | public |
| GET | `/auth/login`, `/auth/callback`, `/auth/me`, `/account`; POST `/auth/logout` | sign-in |
| POST | `/v1/cli/login`, `/v1/cli/login/token` (`alloyctl login`); GET/POST `/cli/activate`; POST `/account/tokens` | sign-in |
| GET, DELETE | `/v1/tokens/current` | any token |
| POST | `/v1/apt/<repo>/upload` (multipart `files`, `dist`, `component`) | `publish:` |
| POST | `/v1/apt/<repo>/dists/<dist>/copy` `{"package", "version", "from"}` | `promote:` |
| DELETE | `/v1/apt/<repo>/dists/<dist>/packages/<pkg>[?version=&arch=]` | `delete:` |

"public" means: anyone, for public repositories. Private repositories answer 404 unless the browser is signed in
as the owner, a member or an admin, or the request carries a token that may read, publish, promote or delete the package.

## Tests

    pip install -e ".[dev]" && pytest
