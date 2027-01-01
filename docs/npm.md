# npm packages

Alloy is an npm registry: npm, pnpm, Yarn and Bun install from `https://alloy.tg11.org/npm/<repo>/`, and
`npm publish` publishes to it. Like the Python repositories, there are three kinds:

* **hosted**: packages published to Alloy. Their tarballs go to Alloy's blob store (local disk or S3/R2).
* **proxy**: a pull-through cache in front of [registry.npmjs.org](https://registry.npmjs.org).
* **group**: one registry URL over several members. For each package the **first member that has it** answers for
  all of its versions, so a private package name can't be taken over by a public package of the same name
  (dependency confusion). Put hosted members first.

## Set up (server, once)

    alloy repo create js --type hosted --format npm
    alloy repo create npmjs --type proxy --format npm          # --upstream https://registry.npmjs.org by default
    alloy repo create npm --type group --format npm --member js --member npmjs

## Install from it

    npm config set registry https://alloy.tg11.org/npm/npm/

or, for one project, in `.npmrc` (only a scope can go to Alloy too: `@tg11:registry=...`):

    registry=https://alloy.tg11.org/npm/npm/

pnpm and Bun read `.npmrc`; Yarn 2+ reads `npmRegistryServer: "https://alloy.tg11.org/npm/npm/"` in `.yarnrc.yml`.
A private repository needs a token: `//alloy.tg11.org/npm/npm/:_authToken=alloy_...` in `.npmrc`,
best a [read-only one](accounts.md#read-only-tokens). Yarn 1 reads `.npmrc` too, but
needs the line `always-auth=true` there as well, or it sends the token only for packages with a scope. Yarn 2+ doesn't read that file; in `.yarnrc.yml` it needs both lines:

    npmAuthToken: "alloy_..."
    npmAlwaysAuth: true          # without it, Yarn sends no token when it installs packages without a scope

`npm audit` works through a proxy or a group that has one: the request is passed to the upstream registry.
`npm search` lists hosted packages first, then the upstream's results.

## Publish to it

Make an Alloy token that may publish the package (Account page, or `alloy token create --name ci --scope "publish:@tg11/*"`;
scopes take `@` and `/`), then either log in:

    npm login --registry https://alloy.tg11.org/npm/js/     # any user name, the Alloy token as the password

or put the token in `.npmrc`:

    //alloy.tg11.org/npm/js/:_authToken=alloy_...

and publish:

    npm publish --registry https://alloy.tg11.org/npm/js/

| npm command | What Alloy does |
|---|---|
| `npm publish` | Stores the version. Checks the tarball against `dist.integrity` / `dist.shasum`. A version can be published once (409 after that). The first publish sets `latest`; `--tag beta` sets only `beta` |
| `npm dist-tag add pkg@1.2.0 latest` | Moves the tag. Needs the `promote:` right, like moving a channel |
| `npm dist-tag rm pkg beta` | Removes the tag (`latest` can be moved, not removed) |
| `npm deprecate pkg@1.0.0 "use 1.1"` | Marks the version deprecated (and an empty message un-deprecates) |
| `npm unpublish` | **Refused.** Remove a version on the server: `alloy npm remove js pkg 1.0.0` (or `DELETE /v1/npm/<repo>/packages/<name>/versions/<version>` with a `delete:` token) |
| `npm whoami` | The token's user (personal tokens) or name |

## What the proxy keeps

| Request | What Alloy does |
|---|---|
| Package documents | Cached for `metadata_ttl` (300 s), revalidated with `If-None-Match`, served stale if the upstream is down. The short "install" form npm asks for and the full form (`npm view`) are cached separately |
| Tarballs up to `max_file_bytes` (512 MiB) | Fetched once and kept |
| Bigger tarballs | A redirect to the upstream |

npm checks every tarball against the `integrity` hash in the package document wherever it comes from. Cached files
count toward `[proxy] max_cache_bytes` and `unused_days` and live in `/var/lib/alloy/cache/npm/<repo>/`.

With rate limits on, an `npm install` fetches about two files per package: raise `requests_per_minute` and `burst`
if large installs see `429` answers, or install with a token (its limit is higher).
