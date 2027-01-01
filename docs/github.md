# GitHub Releases proxy

Alloy can cache release downloads from GitHub, such as UE4SS builds, so they keep working when GitHub is slow,
rate limited, or a release is deleted, and so a machine that may only reach Alloy can still get them.

## Set up (server, once)

    alloy repo create github --type proxy --format github
    # optional:
    #   --allow 'UE4SS-RE/*' --allow 'someone/tool'   only mirror these projects (globs, case-insensitive)
    #   --max-file-mb 1024                           cache assets up to this size (default 512)
    #   --token-file /etc/alloy/github.token         a GitHub token, for the API's 5,000 requests an hour

No restart is needed. The repository has a page at `/github/<repo>/` listing what is cached.

## Use it

Put `https://alloy.tg11.org/github/<repo>` where a download URL says `https://github.com`:

    # https://github.com/UE4SS-RE/RE-UE4SS/releases/download/v3.0.1/UE4SS_v3.0.1.zip becomes
    curl -fLO https://alloy.tg11.org/github/github/UE4SS-RE/RE-UE4SS/releases/download/v3.0.1/UE4SS_v3.0.1.zip

    # the newest release: a redirect to the tagged URL above
    curl -fLO https://alloy.tg11.org/github/github/UE4SS-RE/RE-UE4SS/releases/latest/download/UE4SS_v3.0.1.zip

    # a tag with a slash, as repositories with several projects have them
    curl -fLO https://alloy.tg11.org/github/github/someone/tools/releases/download/cli/v2.0.0/cli.zip

    # a tag's source archive
    curl -fLO https://alloy.tg11.org/github/github/UE4SS-RE/RE-UE4SS/archive/refs/tags/v3.0.1.tar.gz

Update checkers can read releases through Alloy with the GitHub API's own JSON. Each asset's
`browser_download_url` points at Alloy:

    curl -fsS https://alloy.tg11.org/github/github/api/repos/UE4SS-RE/RE-UE4SS/releases/latest
    curl -fsS https://alloy.tg11.org/github/github/api/repos/UE4SS-RE/RE-UE4SS/releases/tags/v3.0.1
    curl -fsS "https://alloy.tg11.org/github/github/api/repos/UE4SS-RE/RE-UE4SS/releases?per_page=10"

## What the server keeps

| Request | What Alloy does |
|---|---|
| Release JSON (`api/repos/...`) | Cached: `latest` and lists for `metadata_ttl` (300 s), a tag's release for a day. Revalidated with `If-None-Match`, which doesn't count against GitHub's rate limit, and served stale if GitHub is down |
| Assets up to `max_file_bytes` (512 MiB) | Fetched once and kept. Before keeping one, Alloy checks it against the `sha256:` digest GitHub publishes for the asset, and sends that digest as `X-Alloy-SHA256` |
| Bigger assets | **Not stored**: a redirect to the GitHub URL |
| Source archives | Kept, up to the same size |

If the GitHub API can't be reached (or the rate limit is used up), downloads still work, without the digest check.
An asset the release doesn't list is a 404 without a download.

Only these paths are fetched from GitHub; everything else is a 404, so Alloy is not an open proxy. The token in
`token_file` is sent only to the API, never to the download hosts. Cached files count toward the same
`[proxy] max_cache_bytes` and `unused_days` limits as the other proxies, and live in
`/var/lib/alloy/cache/github/<repo>/`.

## Config

| `alloy.toml` | Default | |
|---|---|---|
| `[github] max_file_bytes` | 536870912 | Default size limit for repositories that don't set their own |

Per repository (in its config, set at creation): `upstream` (`https://github.com`), `api_upstream`
(`https://api.github.com`), `allow`, `max_file_bytes`, `metadata_ttl`, `token_file`.

Cloudflare: the tg11.org zone's WAF rule against `plugins` and `wp-` in URLs also applies here, so an asset whose
name contains `plugins` needs `/github/` excluded from that rule, as `/apt/` already is.
