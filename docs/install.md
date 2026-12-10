# Installing

Alloy is one Python package, `tg11-alloy`. It holds both halves:

- **`alloyctl`**, the client and Python library, which only needs `cryptography` and `slh-dsa`;
- **`alloy`**, the server, whose extra dependencies come with the `server` extra.

You need **Python 3.10 or newer**, on Linux, macOS or Windows.

| Way | Command | Good for |
|---|---|---|
| [pip from git](#from-git-with-pip) | `pip install "git+https://github.com/tg11-org/alloy.git"` | Most people |
| [pipx or uv](#as-a-standalone-tool) | `pipx install "git+https://github.com/tg11-org/alloy.git"` | Only the `alloyctl` command |
| [Downloaded zip](#from-a-downloaded-zip) | `pip install alloy-main.zip` | Machines without git |
| [From a clone](#from-a-clone) | `git clone ...` then `pip install -e .` | Working on Alloy itself |
| [The server](#the-server) | `pip install "tg11-alloy[server] @ git+https://github.com/tg11-org/alloy.git"` | Running your own copy |
| [PyPI](#from-pypi) | `pip install tg11-alloy` | Not published yet |

## From git with pip

pip installs straight from the GitHub repository. This gets the latest code on `main`:

```console
$ pip install "git+https://github.com/tg11-org/alloy.git"
```

Pin a branch, tag or commit with `@` so every machine gets the same code:

```console
$ pip install "tg11-alloy @ git+https://github.com/tg11-org/alloy.git@main"
$ pip install "tg11-alloy @ git+https://github.com/tg11-org/alloy.git@<commit>"
```

The same line works as a dependency in `requirements.txt` or in a `pyproject.toml` `dependencies` list:

```text
tg11-alloy @ git+https://github.com/tg11-org/alloy.git@main
```

To upgrade an unpinned install, reinstall it:

```console
$ pip install --upgrade --force-reinstall "git+https://github.com/tg11-org/alloy.git"
```

:::{tip}
On Windows, use `py -m pip install ...` if `pip` is not on your PATH.
:::

## As a standalone tool

If you only want the `alloyctl` command, give it its own isolated environment so it never clashes with other
Python packages:

```console
$ pipx install "git+https://github.com/tg11-org/alloy.git"
$ uv tool install "git+https://github.com/tg11-org/alloy.git"
```

## From a downloaded zip

No git needed. pip installs a source archive directly, from its URL or from a file you downloaded or carried over
on a USB stick:

```console
$ pip install https://github.com/tg11-org/alloy/archive/refs/heads/main.zip
$ pip install alloy-main.zip
```

## From a clone

```console
$ git clone https://github.com/tg11-org/alloy.git
$ cd alloy
$ python3 -m venv .venv
$ .venv/bin/pip install -e ".[dev]"
$ .venv/bin/pytest
```

On Windows the scripts are in `.venv\Scripts\`. `-e` makes an editable install, so changes to the code take effect
without reinstalling. Leave out `[dev]` if you don't need the test tools.

To build this documentation locally:

```console
$ pip install -r docs/requirements.txt
$ sphinx-build docs docs/_build/html
```

## The server

```console
$ python3 -m venv /opt/alloy/venv
$ /opt/alloy/venv/bin/pip install "tg11-alloy[server] @ git+https://github.com/tg11-org/alloy.git"
```

Then carry on with {doc}`server`.

## From PyPI

`pip install tg11-alloy` will work once the package is published to PyPI. Until then, use one of the ways above:
they install exactly the same package.

## Check it worked

```console
$ alloyctl --version
alloyctl 0.6.1
$ alloyctl trust --fingerprint c1b71648be47bfe71bf9f4b34765610860fdccd7492d5ce2fa64f34afe25143b
```

`trust` pins alloy.tg11.org's root of trust once per machine; the fingerprint above is root version 1, which every
later root chains back to. After that, see {doc}`quickstart`.

If `alloyctl` is not found, pip's scripts folder is not on your PATH. Run it as `python -m alloy.client.cli`
instead, or add the folder pip printed a warning about to your PATH.

You don't need `alloyctl` at all for the {doc}`apt repositories <apt>` or the {doc}`Hugging Face proxy <huggingface>`;
they work with the tools you already have.
