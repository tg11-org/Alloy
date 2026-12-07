<p align="center"><img src="src/alloy/server/static/logo.svg" width="96" alt=""></p>

# Alloy

**One repository. Every ecosystem.** A small artifact repository for TG11, served at `alloy.tg11.org`.

Phase 1 (this code) is enough for the MISERY mods:

* **Hosted raw repositories** with packages, immutable versions and assets (size, SHA-256, upload time).
* **Channels** (`stable`, `test`, ...) point at a version. Promoting is moving a pointer.
* **Hybrid-signed metadata**: every manifest is signed with Ed25519 *and* SLH-DSA (FIPS 205); clients need both.
  TUF-style offline root, online release/timestamp keys, versions and expiry against rollback and freeze attacks.
  See [docs/keys.md](docs/keys.md).
* **Scoped tokens**: e.g. the build machine gets `publish:misery-*`; `promote:` and `delete:` are separate; `admin`.
  Only token hashes are stored. Every publish, promote, delete and prune is in the audit log.
* **Download pages** per package (readme, versions, channels, changelog, hashes) and the update check
  `GET /v1/<package>/<channel>/latest`.
* **alloyctl**, a verifying client and library: `alloyctl pull misery-pack@stable`.
* Own file formats: `.alloy` signed offline bundles (`alloyctl export` / `verify` / `install`, no network
  needed), `.alroot`, `.alkey` and `.altoken`. See [docs/formats.md](docs/formats.md).
* Retention (`alloy prune`, never touches a version a channel points at), download counts, backup and verified restore.

Proxy repositories (GitHub releases, PyPI, npm), groups, the Windows feed, S3 storage and rate limits come next.

## Install

    python3 -m venv .venv && .venv/bin/pip install ".[server]"     # server
    pip install tg11-alloy                                          # client only (alloyctl)

Python 3.10+. SLH-DSA comes from the `slh-dsa` package (pure Python, mypyc-compiled wheels), checked in
`tests/test_vectors.py` against NIST ACVP vectors; Ed25519 from `cryptography`.

## Server

    cp alloy.example.toml /etc/alloy/alloy.toml
    alloy init
    alloy keys generate-online
    # root ceremony on an offline machine: docs/keys.md
    alloy root import root.alroot
    alloy token create --name misery-build --scope 'publish:misery-*' --scope 'promote:misery-*' --out misery-build.altoken
    alloy serve

Admin commands: `alloy repo create`, `alloy package delete NAME --yes`, `alloy token list|revoke`, `alloy resign`, `alloy prune --keep N`,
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

Publishing finds its token in `~/.alloy/*.altoken` (or `--token-file`, `ALLOY_TOKEN`).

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

## Tests

    pip install -e ".[dev]" && pytest
