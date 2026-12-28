# Rust crates (Cargo)

Alloy is a Cargo registry: cargo builds from `https://alloy.tg11.org/cargo/<repo>/`, and `cargo publish` publishes to
it. It speaks the sparse index protocol, so cargo 1.68 or newer is needed. Like the npm repositories, there are three
kinds:

* **proxy**: a pull-through cache in front of [crates.io](https://crates.io).
* **hosted**: crates published to Alloy. Their `.crate` files go to Alloy's blob store (local disk or S3/R2).
* **group**: one registry URL over several members. For each crate the **first member that has it** answers for all of
  its versions, so a private crate name can't be taken over by a public crate of the same name (dependency
  confusion). Put hosted members first.

## Set up (server, once)

    alloy repo create crates-io --type proxy --format cargo      # --upstream https://index.crates.io by default
    alloy repo create crates --type hosted --format cargo
    alloy repo create rust --type group --format cargo --member crates --member crates-io     # optional, see below

## Build through the proxy

In `~/.cargo/config.toml`, or `.cargo/config.toml` in a project:

```toml
[source.crates-io]
replace-with = "alloy"

[source.alloy]
registry = "sparse+https://alloy.tg11.org/cargo/crates-io/"
```

Every crates.io dependency now comes through Alloy. `Cargo.toml` stays as it is, and so does `Cargo.lock`: it keeps
saying `registry+https://github.com/rust-lang/crates.io-index` with the same checksums, so people with and without
the proxy can share it. To publish to crates.io itself while this is set, use `cargo publish --registry crates-io`.

## Use your own crates

Name the hosted repository once, in the same file:

```toml
[registries.crates]
index = "sparse+https://alloy.tg11.org/cargo/crates/"
```

and ask for crates from it by that name (`cargo add my-crate --registry crates` writes this):

```toml
[dependencies]
my-crate = { version = "1", registry = "crates" }
serde = "1"
```

`my-crate`'s own dependencies on crates.io come through the proxy if it is set up as above. This pair, the proxy for
crates.io and the hosted repository by name, is the setup cargo is designed for: each dependency says where it is from.

## Publish

Make an Alloy token that may publish the crate (Account page, or `alloy token create --name ci --scope "publish:tg11-*"`; scopes are
matched against the crate name in lower case), then:

    cargo login --registry crates          # paste the token
    cargo publish --registry crates

In CI, set `CARGO_REGISTRIES_CRATES_TOKEN` instead of logging in. `publish = ["crates"]` in `Cargo.toml`'s `[package]`
keeps a private crate from ever being published to crates.io by mistake.

| cargo command | What Alloy does |
|---|---|
| `cargo publish` | Stores the version, after checking that the archive holds only `<name>-<version>/` and a `Cargo.toml` for that name and version. A version can be published once. A name that differs from an existing one only in case or `-`/`_` is refused, as on crates.io |
| `cargo yank`, `cargo yank --undo` | Marks the version so new builds don't pick it; a `Cargo.lock` that names it still builds. Needs the `publish:` right |
| `cargo search --registry crates` | Searches names and descriptions. A proxy asks its upstream; a group lists hosted crates first |
| `cargo owner` | **Refused.** Who may publish is set by the repository's owner, members and tokens |

Deleting a version is done on the server and breaks builds locked to it: `alloy cargo remove crates my-crate 1.0.0` (or
`DELETE /v1/cargo/<repo>/crates/<name>/versions/<version>` with a `delete:` token). `alloy cargo list` and
`alloy cargo yank` work there too.

## Private repositories

cargo sends a token to registries that ask for one, but only once it knows where to find it:

```toml
[registry]
global-credential-providers = ["cargo:token"]
```

Then `cargo login --registry crates` with a personal token made for that repository
([read-only](accounts.md#read-only-tokens) if it is only for building). For a private proxy or group used
with `replace-with`, also give it a `[registries.<name>]` entry with the same index URL, and log in to that name.

A group with a private member always asks for a token, and answers only to one that may read every member. Otherwise
someone without access would silently get a public crate of the same name.

## Groups

With a group as the replacement for crates.io, private crates need no `registry = "..."`: `my-crate = "1"` finds the
hosted one. That is convenient inside one team, but `Cargo.lock` then says `my-crate` is from crates.io, so nobody can
build the project without the same setting. Cargo also expects a replacement to hold exactly what it replaces.
Prefer the proxy plus a named registry unless you want that trade.

If a member can't be reached, the group answers with an error rather than asking the next one.

## What the proxy keeps

| Request | What Alloy does |
|---|---|
| Index files | Passed on byte for byte. Cached for `metadata_ttl` (300 s), revalidated with `If-None-Match`, served stale if the upstream is down |
| `.crate` files up to `max_file_bytes` (512 MiB) | Fetched once, kept if they match the SHA-256 in the index |
| Bigger files | A redirect to the upstream |

cargo checks every crate against the index's SHA-256 wherever it comes from. Any registry with a sparse index can be
the `--upstream`, if it needs no token. Cached files count toward `[proxy] max_cache_bytes` and `unused_days` and live
in `/var/lib/alloy/cache/cargo/<repo>/`.

With rate limits on, reads under `/cargo/` are counted separately with four times the usual limit and burst, since a
large project fetches well over a thousand small files at once. If CI still sees `429` answers, raise
`requests_per_minute` and `burst` or add its address to `exempt_ips`.

## Testing against a server without HTTPS

Over plain `http://`, straight to Alloy with nothing in front, set `CARGO_HTTP_MULTIPLEXING=false`: cargo otherwise tries to
upgrade to HTTP/2 and the publish body is lost ("truncated publish request"). Behind HTTPS this doesn't come up.
