# Sign-in, private repositories and browsing

## Browsing

`https://alloy.tg11.org/browse/` lists every repository the visitor may see, and each one as a directory tree,
like the "Index of /ubuntu/" page of a mirror:

| Repository | What the listing shows |
|---|---|
| hosted raw | `<package>/<version>/<file>`, files link to `/files/...` |
| hosted apt | `dists/<dist>/...` (the signed indexes Alloy generated) and `pool/...` |
| proxy apt | only what is in Alloy's cache right now; browsing never asks the upstream mirror |

Add `?format=json` to any listing for a machine-readable version. A file path redirects to its download URL.

## Sign-in with TG11-Accounts

Alloy signs people in through any OpenID Connect provider; it is meant for TG11-Accounts. Sign-in is off (no
"Sign in" button, `/auth/login` answers 404) until `[accounts]` has an `issuer` and `client_id`.

What Alloy does: authorization code flow with PKCE (S256), `state` tied to a 10-minute cookie in the same
browser, `nonce` checked, the ID token's signature checked against the provider's published keys (RS/PS/ES/EdDSA
only, never `none` or HMAC), `iss`, `aud` and `exp` checked. The browser then gets an `alloy_session` cookie
(HttpOnly, SameSite=Lax, Secure on https); only its SHA-256 is stored. Signing out deletes the session.

### Setting it up

1. Register a client at TG11-Accounts:
   * type: confidential (web app), grant: authorization code, PKCE allowed
   * redirect URI: `https://alloy.tg11.org/auth/callback`
   * scopes: `openid profile email` (plus a groups scope if admins come from a group)
2. Put the client secret on the server, readable by the `alloy` user only:
   ```
   sudo install -m 600 -o alloy -g alloy /dev/stdin /etc/alloy/oidc-client-secret   # paste, then Ctrl-D
   ```
3. Add to `/etc/alloy/alloy.toml`:
   ```toml
   [accounts]
   issuer = "https://accounts.tg11.org"        # must equal the provider's discovery "issuer"
   client_id = "alloy"
   client_secret_file = "/etc/alloy/oidc-client-secret"
   admin_subjects = ["<your sub from TG11-Accounts>"]   # or admin_group = "alloy-admins"
   ```
4. `sudo /opt/alloy/.venv/bin/pip install "/opt/alloy[server]"` after pulling (adds PyJWT), then `sudo systemctl restart alloy`.
5. Sign in once at `https://alloy.tg11.org/`, then `alloy user list` shows you.

Users appear in Alloy the first time they sign in. `alloy user set <name> --admin on|off` and
`--disabled on` (also ends their sessions) manage them. Admin granted by config is never taken away by config;
use `alloy user set` for that.

## Owners, members, private repositories

Every repository has an optional owner and a visibility, `public` (default) or `private`:

```
alloy repo set misery-private --owner gage --visibility private
alloy repo member misery-private friend read      # read | write | admin | remove
alloy repo list
```

A private repository is hidden from the package list and `/browse/`, and its pages, files, signed package
manifests and apt paths answer 404, unless the browser is signed in as the owner, a member or an admin. API
tokens that may publish, promote or delete a package can also read it, so `alloyctl pull --token ...` works. For
machines that only download, see [Read-only tokens](#read-only-tokens).

This is groundwork for personal repositories (Forge Foundation). Not done yet:

* Users cannot create repositories themselves; an admin does it with `alloy repo create` and
  `alloy repo set --owner`. (They can make their own tokens: see below.)

The signed `timestamp.json` lists the packages of public repositories. Whoever may read packages of a private
repository (signed in, or with a token) gets a timestamp with those added; it has the same version and expiry and is
signed by the same key. `alloyctl` sends its token with that request from 0.29.3 on.

## Personal tokens and `alloyctl login`

Like GitHub's personal access tokens: anyone who signed in can make tokens for the repositories they own or
are a `write` / `admin` member of (site admins: any hosted repository). Two ways:

* **Account page** (`/account`, "Personal tokens", "New token"): name, repositories, actions
  (`read`, `publish`, `promote`, `delete`), package glob (default `*`), expiry (1 hour, 1, 7, 30, 90 or
  365 days, or never; default 90 days). The token is shown once; save it with `alloyctl token save --name NAME` (paste it) or put it in `ALLOY_TOKEN`.
* **From a terminal**, no copy and paste:

  ```
  $ alloyctl login --name work-wsl
  Open https://alloy.tg11.org/cli/activate and enter the code:

      LTWK-VPJS

  Waiting for you to approve it in the browser...
  signed in as trentongage11: token 'work-wsl' for userpkg (publish:* promote:*), expires 2027-03-08
  saved /home/gage/.alloy/work-wsl.altoken
  ```

  Open the link on any device (phone too), sign in with TG11-Accounts, check the code and machine name,
  pick repositories and actions, Approve. It is a device authorization flow (RFC 8628 style) run by Alloy
  itself, so it works over SSH and in WSL and needs nothing new on the TG11-Accounts side. The code lives
  10 minutes; the token is handed out once.

  `alloyctl whoami` shows the account, repositories, scopes and expiry of the token in use;
  `alloyctl logout` revokes it on the server and deletes its file.

What a personal token may do is its scopes **and** its owner's rights right now:

* only in the repositories picked when it was made (a package that lives elsewhere is refused, even if the
  glob matches);
* only while the user still owns the repository or is a `write`/`admin` member; removing them, or
  `alloy user set NAME --disabled on`, stops their tokens on the next request;
* `delete` also needs owner or `admin` membership; the `admin` scope is never available;
* expired or revoked tokens fail; the audit log records `user:<name>/token:<token name>`.

## Read-only tokens

For a server, a CI job or someone else's computer that should install from your private repositories and nothing
else. The scope is `read:<package glob>`, and there are three ways to get such a token:

* **Account page**: tick only `read`, pick the repositories and give the packages, such as `tg11-*`. Besides the
  repositories you may publish to, it offers private ones you can only read, including proxies and groups. Picking a
  group includes its private members that you may read.
* **`alloyctl login`** on that machine: the page where you approve it has the same choices.
* **On the server**: `alloy token create --name nas --scope 'read:tg11-*'`. Like every server token it isn't tied to
  repositories: it reads the matching packages in all of them.

A token with only `read:` scopes can't publish, promote, delete, or manage webhooks and SSH keys. A personal one stops
working when you lose access to the repository. Using it:

| Client | Where the token goes |
|---|---|
| alloyctl | `alloyctl token save --name nas`, or `ALLOY_TOKEN` |
| curl | `curl -u token:alloy_... https://alloy.tg11.org/files/...`, or `~/.netrc` with `curl -n` |
| apt | `/etc/apt/auth.conf.d/alloy.conf`, mode 0600: `machine https://alloy.tg11.org/apt/<repo> login token password alloy_...` |
| pip, uv | index URL `https://__token__:alloy_...@alloy.tg11.org/pypi/<repo>/simple/` |
| npm | `.npmrc`: `//alloy.tg11.org/npm/<repo>/:_authToken=alloy_...` |
| cargo | `cargo login --registry <name>` |
| NuGet, Chocolatey | the password of the source, with any user name |
| go | `~/.netrc`: `machine alloy.tg11.org login token password alloy_...` |
| Maven, Gradle | the password of the server or repository, with any user name |
| conda, mamba, pixi | `~/.netrc`: `machine alloy.tg11.org login token password alloy_...` |
| Docker, Podman | `docker login alloy.tg11.org`, any user name, the token as the password |
| Hugging Face | `HF_TOKEN` (Alloy doesn't pass its own tokens on to the Hub) |
| Snaps, GitHub releases, Linux ISOs | `Authorization: Bearer alloy_...` |

What a package is called in the glob:

| Format | Name |
|---|---|
| raw, apt, snap | the package name |
| Python | the normalized name: `My_Pkg` is `my-pkg` |
| npm | with its scope: `@tg11/*` |
| cargo, NuGet | the name in lower case |
| Go | the module path in lower case: `github.com/tg11-org/*` |
| Maven | `group/artifact` in lower case: `org.tg11/*`. Builds also read parent POMs, which are often in another group (Guava's is `org.sonatype.oss/oss-parent`), so a proxy of Maven Central usually needs `read:*` |
| Conda | the package name in lower case |
| Hugging Face, GitHub | `owner/name` in lower case |
| Docker | the image name without the Alloy repository; Docker Hub's official images are `library/nginx` |
| Linux ISOs | the distribution: `ubuntu` |

Good to know:

* Lists and searches leave out what the token may not read, and a hidden package looks like one that doesn't exist. In
  a group it stays "not found" even if a public member has a package of the same name.
* **apt is the exception**: its index is one signed file, so the token sees the names, versions and descriptions of
  every package in that repository. It still can't download the others. Put packages whose names are secret in a
  repository of their own. The same goes for raw package names, which are in the public `timestamp.json`.
* Public repositories need no token, so a read token limits nothing there.
* The repository's web pages list everything, so they need a session or a token for `read:*`.
* A token with `read:` and other scopes reads the packages that any of its scopes match. Tokens without a `read:` scope
  read what they did before: personal ones the raw packages their scopes match, and in other formats all of the
  repositories they were made for.

## Server tokens and the API

Admin-made tokens (`alloy token create`): their scopes are all there is. `alloy token list`
shows both kinds. Forms that change things carry a per-session CSRF token.

API: `POST /v1/cli/login` `{"client_name"}` → `device_code`, `user_code`, `verification_uri(_complete)`,
`interval`, `expires_in`; `POST /v1/cli/login/token` `{"device_code"}` → `400 {"error": "authorization_pending"
| "slow_down" | "access_denied" | "expired_token"}` or `200 {"token", "name", "user", "scopes", "repositories",
"expires"}`; `GET /v1/tokens/current` and `DELETE /v1/tokens/current` (bearer).
