# Command-line reference

## alloyctl

The client. Global options go before the command: `alloyctl --server https://... pull ...`.
Environment variables: `ALLOY_SERVER`, `ALLOY_TOKEN`, `ALLOY_TOKEN_DIR`, `ALLOY_HOME` (where trust state is kept).

```{argparse}
:module: alloy.client.cli
:func: build_parser
:prog: alloyctl
```

## alloy

The server's admin command. It reads `/etc/alloy/alloy.toml`, or the file given with `-c`. See {doc}`server`.

```{argparse}
:module: alloy.server.cli
:func: build_parser
:prog: alloy
```
