# Webhooks

A webhook makes Alloy post to another service when something happens in a repository, like GitHub's repository
webhooks. The usual use is a Discord or Slack channel that shows every release:

> **misery-tg11 0.20.0 published**
> Repository: misery (hosted raw) · By: trentongage11 (token misery-build) · Channel: test
> Files: misery-tg11.zip (48.2 MB)

Webhooks belong to one **hosted** repository. Its owner and admins (an organization's owners included) and site
admins manage them.

## Discord in two minutes

1. In Discord: **channel settings → Integrations → Webhooks → New Webhook**, pick the channel, **Copy Webhook URL**.
2. In Alloy: open the repository on **Browse** (`/browse/<repo>/`) and click **Webhooks**, or go to
   `/repos/<repo>/webhooks`.
3. Paste the URL, keep the events you want and click **Add webhook**. Click **Send test**: a test message appears in
   the channel within a few seconds.

From the server's shell instead:

```console
$ sudo -u alloy alloy webhook add huefox 'https://discord.com/api/webhooks/…/…'
$ sudo -u alloy alloy webhook test huefox 1
```

## Events

| Event | Sent when |
|-------|-----------|
| `publish` | a new version is published: `alloyctl publish`, `alloyctl apt-upload`, `twine upload`, `npm publish`, `cargo publish`, `dotnet nuget push`, `choco push`, `docker push` (when the tag is new or moves) |
| `promote` | a channel moves to a version (`alloyctl promote`), an npm dist-tag moves, an apt package is copied to another distribution |
| `delete` | a version is deleted or removed |
| `yank` | a Python release or a Rust crate is yanked, an npm version is deprecated, a NuGet version is unlisted |

New webhooks get `publish` and `promote`. A **package filter** (a glob such as `misery-*`) limits a webhook to
matching packages; empty means every package in the repository.

Uploads of the same version that arrive within `coalesce_seconds` (10 by default) of each other become one message:
a wheel and its sdist, or one `.deb` per architecture. Publish messages therefore arrive about ten seconds after the
last file.

## Kinds

The kind is picked from the URL; you can override it.

* **discord** (`https://discord.com/api/webhooks/…`): a message with an embed. Mentions are switched off, so a
  package called `@everyone` pings nobody.
* **slack** (`https://hooks.slack.com/…`): `{"text": …}` in Slack's markup. Also works with Mattermost and other
  Slack-compatible receivers.
* **json** (anything else): Alloy's own body, for your own code.

### The JSON body

```json
{
  "event": "publish",
  "delivery": 42,
  "timestamp": "2026-12-20T10:15:00Z",
  "repository": {"name": "huefox", "type": "hosted", "format": "raw", "visibility": "public",
                 "url": "https://alloy.tg11.org/browse/huefox/"},
  "package": {"name": "huefox-app", "version": "1.2.0", "url": "https://alloy.tg11.org/packages/huefox-app/1.2.0"},
  "actor": "user:trentongage11/token:laptop",
  "files": [{"name": "huefox-app.zip", "size": 1048576, "sha256": "…"}],
  "channel": "stable",
  "changelog": "…",
  "alloy": {"url": "https://alloy.tg11.org", "version": "0.18.0"}
}
```

Depending on the event and format there may also be `previous` (the version a channel pointed at), `dist`, `to`,
`component` and `architectures` (apt), `tags` (npm), `tag` and `reason` (yank). A test sends `"event": "ping"`.

Headers: `X-Alloy-Event`, `X-Alloy-Delivery` (the delivery id; a redelivery gets a new one) and, when the webhook has
a secret, `X-Alloy-Signature-256: sha256=<hex HMAC-SHA256 of the raw body>`. JSON webhooks get a generated secret,
shown once when the webhook is made. Check it the way you would check GitHub's `X-Hub-Signature-256`:

```python
import hashlib, hmac

def valid(secret: str, body: bytes, header: str) -> bool:
    want = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(want, header or "")
```

## Delivery and retries

Each event is stored in the same database transaction as the change it describes, then sent by a background thread
in the server: nothing is sent for a publish that failed, and a restart loses nothing.

* Any 2xx answer counts as delivered.
* Network errors, timeouts (10 seconds) and 5xx answers are retried after 30 s, 2 min, 10 min, 1 h and 6 h, then
  the delivery is marked failed.
* 429 (Discord and Slack rate limits) waits as long as the answer asks, up to an hour, without counting as a failure.
* Other 4xx answers fail at once. A Discord or Slack URL that answers 404 or 410 (the webhook was deleted there)
  switches the webhook off; enable it again on the page once the URL is fixed.

The page lists each webhook's last ten deliveries with their answer and a **redeliver** button. Delivered and failed
records are kept for 30 days.

## Safety

* Webhooks only go to `https://` URLs on public addresses. Private, loopback and link-local addresses (including
  the server's own services and cloud metadata addresses) are refused when the webhook is made and again before
  every delivery. `[webhooks] allow_private = true` lifts this, for testing only.
* Alloy does not follow redirects from a webhook URL.
* Discord and Slack URLs contain their own secret, so after creation pages and the API show them masked.
* A webhook on a **private** repository sends package names and versions wherever it points. The page says so.

## Server settings

```toml
[webhooks]
enabled = true            # false: nothing is sent; deliveries wait in the queue
allow_private = false
coalesce_seconds = 10
# avatar_url = "https://alloy.example.org/logo.png"   # PNG or JPEG shown as the Discord sender
```

## API

With a personal token chosen for the repository (its owner or an admin), or a server token with the `admin` scope:

| Method | Path | Body / answer |
|--------|------|---------------|
| GET | `/v1/repositories/<repo>/webhooks` | the repository's webhooks (URLs masked) |
| POST | `/v1/repositories/<repo>/webhooks` | `{"url", "events"?, "packages"?, "kind"?, "secret"?, "name"?}` → `{"id", "secret", …}` |
| PATCH | `/v1/repositories/<repo>/webhooks/<id>` | `{"active"?, "events"?, "packages"?}` |
| DELETE | `/v1/repositories/<repo>/webhooks/<id>` | |
| POST | `/v1/repositories/<repo>/webhooks/<id>/test` | queues a `ping` |
| GET | `/v1/repositories/<repo>/webhooks/<id>/deliveries[?limit=]` | recent deliveries |
| POST | `/v1/repositories/<repo>/webhooks/<id>/deliveries/<delivery>/redeliver` | queues it again |
