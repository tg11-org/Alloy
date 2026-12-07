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
tokens that may publish, promote or delete a package can also read it, so `alloyctl pull --token ...` works.

This is groundwork for personal repositories (Forge Foundation). Not done yet:

* Users cannot create repositories or tokens themselves; an admin does it with `alloy repo create` and
  `alloy repo set --owner`.
* Member roles `write` and `admin` are stored but publishing still goes through API tokens and their scopes.
* The signed `timestamp.json` lists every package name, private ones included, so a private raw repository
  hides its files but not its package names.
* apt clients have no way to send a session; private apt repositories are browser-only for now.
