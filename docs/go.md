# Go modules

Alloy can sit between `go` and [proxy.golang.org](https://proxy.golang.org). It keeps every module version after the
first download, so builds keep working when the upstream is slow or down, or a module disappears from its source
repository, and so a machine that may only reach Alloy can build too. It is a proxy only: Alloy doesn't host Go modules.

## Set up (server, once)

    alloy repo create golang --type proxy --format go        # upstream defaults to https://proxy.golang.org

No restart is needed. The page at `/go/<repo>/` shows how to use the repository and lists what is cached.

## Use it

    go env -w GOPROXY=https://alloy.tg11.org/go/golang,direct

`go.mod` and `go.sum` stay as they are, so people with and without the proxy can share them. `go env -u GOPROXY` goes back
to go's default.

* `,direct` is also in go's own default: a module the proxy doesn't have is fetched from its source repository. Leave it
  out on a machine that can only reach Alloy.
* If Alloy or its upstream fails (rather than saying "not found"), go stops with an error. With `|` instead of the comma,
  it goes on to the next entry on any error: `GOPROXY=https://alloy.tg11.org/go/golang|https://proxy.golang.org,direct`.
* **Private modules**: list them in `GOPRIVATE` (`go env -w GOPRIVATE=github.com/my-org/*`). go then fetches them
  directly, and their names aren't sent to Alloy, its upstream or the checksum database.
* Go toolchains are modules as well, so `GOTOOLCHAIN=go1.27.0 go build` downloads that toolchain through Alloy.

For a private repository, go takes an Alloy token from `~/.netrc` (`%USERPROFILE%\_netrc` on Windows), over https only:

    machine alloy.tg11.org login token password alloy_...

## Why it is safe

go checks each module against the hashes in `go.sum`. For a module that isn't in there yet it asks Go's checksum
database, `sum.golang.org`, whose answers are signed with a key built into go. Alloy passes that database through, at
`/go/<repo>/sumdb/sum.golang.org/`, and changes nothing. So neither Alloy nor its cache can hand you a different module than
everybody else gets, as long as `GONOSUMDB`, `GOSUMDB=off` or `GOINSECURE` don't turn that off.

## What the server keeps

| Request | What Alloy does |
|---|---|
| `<module>/@v/<version>.info`, `.mod`, `.zip` | Kept until pruned: a version never changes |
| `<module>/@v/list`, `<module>/@latest`, a branch or commit (`@main`) | Kept for `metadata_ttl` (300 s), and served stale if the upstream is down |
| `.zip` over `max_file_bytes` (512 MiB) | **Not stored**: a redirect to the upstream |
| `sumdb/sum.golang.org/...` | Lookups and tiles are kept; the latest tree head for `metadata_ttl` |

Anything else is a 404. A new version can take a few minutes to show up in `go list -m -versions` or `@latest`; asking for
it by number (`go get example.com/m@v1.2.3`) works at once.

## Config

| `alloy.toml` | Default | |
|---|---|---|
| `[go] max_file_bytes` | 536870912 | Default size limit for repositories that don't set their own |

Per repository, set at creation: `upstream` (`--upstream`), `max_file_bytes` (`--max-file-mb`). Any server that speaks the
[GOPROXY protocol](https://go.dev/ref/mod#goproxy-protocol) works as an upstream. The checksum database is always
`sum.golang.org`.
