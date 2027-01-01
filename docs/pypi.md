# Python packages (pip)

Alloy serves Python packages to `pip`, `uv`, Poetry and anything else that reads a "simple" package index
([PEP 503](https://peps.python.org/pep-0503/) HTML and [PEP 691](https://peps.python.org/pep-0691/) JSON). There are
three kinds of Python repository, like the apt ones:

| Kind | What it does |
|---|---|
| **hosted** | Holds wheels and sdists you upload with `twine upload` or `uv publish` |
| **proxy** | Pull-through cache in front of PyPI (or another index) |
| **group** | One index URL over several of the above, asked in order |

On alloy.tg11.org these are `python` (hosted), `pypi` (proxy of pypi.org) and `pip` (group: `python`, then `pypi`).

:::{note}
PyPI stays the main home of `tg11-alloy`: `pip install tg11-alloy` is still the way to install it. The Alloy index is
for machines that should go through Alloy (a cache close to them, one place to allow in a firewall, packages that are
not on PyPI).
:::

## Install from Alloy

```console
$ pip install --index-url https://alloy.tg11.org/pypi/pip/simple/ tg11-alloy
$ uv pip install --index-url https://alloy.tg11.org/pypi/pip/simple/ tg11-alloy
```

To make it the default for every `pip install`:

```console
$ pip config set global.index-url https://alloy.tg11.org/pypi/pip/simple/
```

For a uv project, in `pyproject.toml`:

```toml
[[tool.uv.index]]
name = "alloy"
url = "https://alloy.tg11.org/pypi/pip/simple/"
default = true
```

Through the `pip` group, projects uploaded to `python` come from Alloy and everything else comes from PyPI by way of
the `pypi` proxy, so one URL installs both.

:::{warning}
Use a group rather than `--extra-index-url`. pip treats every index it is given as equal and picks the highest
version from any of them, so anyone could take over a private project name by uploading a higher version of it to
PyPI. A group answers each project from the **first** member that has it, and never merges a project across members.
:::

## Upload to a hosted repository

With an Alloy token that may publish the project (a personal token from the Account page, or
`alloy token create --name ci --scope 'publish:tg11-*'` on the server):

```console
$ python -m build
$ twine upload --repository-url https://alloy.tg11.org/pypi/python/ -u __token__ -p alloy_... dist/*
$ uv publish --publish-url https://alloy.tg11.org/pypi/python/ --token alloy_...
```

Or once in `~/.pypirc`, then `twine upload -r alloy dist/*`:

```ini
[distutils]
index-servers = pypi alloy

[alloy]
repository = https://alloy.tg11.org/pypi/python/
username = __token__
password = alloy_...
```

- The project name in the token's scope is the normalized name (`My_Pkg` is `my-pkg`).
- A file name can be uploaded once. Uploading the identical file again succeeds and changes nothing, so re-running a
  release job is safe; a different file under the same name is refused with 409. Bump the version instead.
- Wheels' `METADATA` is extracted on upload and served as [PEP 658](https://peps.python.org/pep-0658/) metadata, so
  pip and uv resolve dependencies without downloading whole wheels.
- Uploads go through Cloudflare, which caps a request at 100 MB. For bigger files, upload on the server with
  `alloy pypi upload`.

On the server:

```console
$ alloy pypi upload python dist/*                         # reads name and version from the files
$ alloy pypi list python
$ alloy pypi yank python my-pkg 1.2.0 --reason "broken"   # PEP 592: skipped unless pinned exactly
$ alloy pypi yank python my-pkg 1.2.0 --undo
$ alloy pypi remove python my-pkg 1.2.0                   # deletes the files for good
```

Over HTTP, `DELETE /v1/pypi/<repo>/projects/<project>/versions/<version>[?filename=...]` with a token that has
`delete:` for the project.

## The proxy

- Index pages are cached for `[proxy] metadata_ttl` (300 s), revalidated with the upstream's ETag after that, and
  served stale if the upstream is down.
- Files up to `max_file_bytes` (512 MiB) are cached the first time someone downloads them and served from Alloy after
  that. Bigger files (CUDA builds of PyTorch and the like) are not stored: Alloy answers with a redirect to the
  upstream file. pip checks every file against the sha256 in the index wherever it comes from.
- `/pypi/<proxy>/simple/` lists only the projects cached so far, not all of PyPI's 600,000.
- Cached files count toward the same `[proxy] max_cache_bytes` and `unused_days` limits as the other proxies
  (`alloy cache stats`, `alloy cache prune`). They live in `/var/lib/alloy/cache/pypi/<repo>/`.

Set up on the server:

```console
$ alloy repo create python --type hosted --format pypi
$ alloy repo create pypi --type proxy --format pypi      # upstream defaults to https://pypi.org/simple
$ alloy repo create pip --type group --format pypi --member python --member pypi
```

`--upstream` takes any simple index URL (one that speaks PEP 691 JSON or PEP 503 HTML); `--files-upstream` is the
host its files are on (default `https://files.pythonhosted.org`), and only files there are routed through Alloy.
`--max-file-mb` changes the cache limit for one proxy; `[pypi] max_file_bytes` in `alloy.toml` for all of them.

## Private repositories

A private Python repository answers 404 unless the request is from someone who can read it. pip has no browser
session, so give it a token in the URL or in its keyring/netrc:

```console
$ pip install --index-url https://__token__:alloy_...@alloy.tg11.org/pypi/python/simple/ my-pkg
```

Best a [read-only one](accounts.md#read-only-tokens), which reads only the projects it names. Other personal tokens read
the repositories they were made for; a server token needs a `read:` or the `admin` scope to read private repositories.

## URLs

| Path | What |
|---|---|
| `/pypi/<repo>/` | Human page: how to use it, and the projects in a hosted repository |
| `/pypi/<repo>/simple/` | Project list |
| `/pypi/<repo>/simple/<project>/` | Files of a project (HTML or JSON, by `Accept` or `?format=`) |
| `/pypi/<repo>/packages/<project>/<file>` | A hosted file; `<file>.metadata` is its core metadata |
| `/pypi/<repo>/files/<path>` | A proxied file, `<path>` as on the files upstream |
| POST `/pypi/<repo>/` | Upload (legacy upload API, as `twine` and `uv publish` use) |
