# Docker images

Alloy does two things with container images:

* A **proxy** repository sits between your machines and Docker Hub, ghcr.io or another registry. It keeps every layer it
  passes on, so an image that one machine pulled is there for the others, also while the upstream is down or limits your pulls.
* A **hosted** repository holds your own images, pushed with `docker push`.

There are no group repositories for images: each image name says which repository it is from.

## Your own images

On the server, once:

    alloy repo create images --type hosted --format docker

Make a token that may publish (Account page, or `alloy token create --name ci --scope "publish:my-app"`), then:

    docker login alloy.tg11.org                               # any user name, the token as the password
    docker tag my-app:1.0 alloy.tg11.org/images/my-app:1.0
    docker push alloy.tg11.org/images/my-app:1.0
    docker pull alloy.tg11.org/images/my-app:1.0

Image names can have several parts (`images/team/my-app`), and a scope such as `publish:team/*` covers all of a team's.
Podman, Buildx (`--push`), skopeo, crane and regctl work too, as do multi-platform images, signatures and SBOMs.

Tags can be pushed again and then point at the new image. The old one can still be pulled by its digest.

A server token that has only `publish:` can't pull from a private repository; add `read:my-app` for that. A personal token reads the
repositories it was made for.

(layers-over-100-mb)=
### Layers over 100 MB

Cloudflare refuses requests [over 100 MB](https://developers.cloudflare.com/support/troubleshooting/http-status-codes/4xx-client-error/error-413)
on its Free and Pro plans, before they reach Alloy. Docker, Buildx, Podman, skopeo and crane send each layer as one
request, whatever the server says. So through Cloudflare, `alloy.tg11.org` included:

| | |
|---|---|
| Every layer is under 100 MB compressed | Works with every tool. The size of the whole image doesn't matter |
| A layer is over 100 MB | `docker push` fails with `413`, some versions only after retrying for a while |
| The same with regctl, set up as below | Works, up to `[server] max_upload_bytes` (2 GiB) per layer |
| Pulling, any size | Works |

`docker history my-app:1.0` shows which step makes a large layer (uncompressed); splitting one `RUN` or `COPY` into two is often enough.
Otherwise [regctl](https://github.com/regclient/regclient/releases), a single program, sends layers in pieces:

    regctl registry login alloy.tg11.org
    regctl registry set alloy.tg11.org --blob-chunk 50000000 --blob-max 50000000    # once: 50 MB pieces
    docker save my-app:1.0 -o my-app.tar
    regctl image import alloy.tg11.org/images/my-app:1.0 my-app.tar

Whoever has SSH access to the server can also go around Cloudflare with plain Docker. With
`ssh -L 5005:127.0.0.1:8000 server` running (the second address is where Alloy listens), log in and push to `127.0.0.1:5005/images/my-app:1.0`. Docker allows plain
HTTP for that address.

### Deleting

    alloy docker list images
    alloy docker remove images my-app:1.0                  # the tag; the image stays, by digest
    alloy docker remove images my-app@sha256:...           # the image and all its tags
    alloy docker prune images --days 30 --dry-run          # images that have had no tag for 30 days

Over HTTP, `skopeo delete` and other tools work with a token that has `delete:`. Alloy never deletes a pushed image by
itself. Layers that no image needs any more, and those of pushes that broke off, go after a day.

Images are large, and with a full local mirror of a bucket (`[storage] local_cache_bytes = 0`) they also stay on the server's disk.
Pushes are refused while less than `[docker] min_free_bytes` (5 GiB) is free.

## Set up a proxy (server, once)

One repository per registry:

    alloy repo create docker-hub --type proxy --format docker
    alloy repo create ghcr --type proxy --format docker --upstream https://ghcr.io
    # optional:
    #   --allow 'library/*' --allow 'someone/*'      only mirror these images (globs)
    #   --max-file-mb 1024                           cache layers up to this size (default 512)
    #   --username NAME --token-file /etc/alloy/hub.token    log in upstream, see below

No restart is needed. The repository has a page at `/docker/<repo>/` with the commands for it. Anyone who can reach a public
repository can pull any public image through it, over your server's connection. Use `--allow`, or make it private, if you don't want that.

## Pull through it

Put the Alloy host and the repository in front of the image name:

    docker pull alloy.tg11.org/docker-hub/alpine:3.20             # Docker Hub's official alpine
    docker pull alloy.tg11.org/docker-hub/grafana/grafana
    docker pull alloy.tg11.org/ghcr/astral-sh/uv:latest           # instead of ghcr.io/astral-sh/uv

The same names work in a `Dockerfile` (`FROM alloy.tg11.org/docker-hub/python:3.12`), in Compose files and with Podman.

### Without changing image names

Podman, in `/etc/containers/registries.conf.d/alloy.conf`. If Alloy can't answer, Podman asks Docker Hub itself:

```toml
[[registry]]
location = "docker.io"

[[registry.mirror]]
location = "alloy.tg11.org/docker-hub"
```

containerd (Kubernetes, nerdctl), in `/etc/containerd/certs.d/docker.io/hosts.toml`:

```toml
server = "https://registry-1.docker.io"

[host."https://alloy.tg11.org/v2/docker-hub"]
  capabilities = ["pull", "resolve"]
  override_path = true
```

The Docker engine's own `registry-mirrors` setting doesn't work with Alloy, because it can't name a repository. Use the
longer image names there.

### Private repositories

    docker login alloy.tg11.org      # any user name, an Alloy token as the password

The token can be limited to some images, such as `read:library/*`; see {doc}`accounts`.

## Docker Hub's pull limit

Without an account, Docker Hub allows [100 pulls in 6 hours](https://docs.docker.com/docker-hub/usage/pulls/) per address,
and Alloy counts as one address. Images Alloy has don't count, and neither do its checks for a new version. If that isn't
enough, give the repository a Docker Hub login (200 pulls with a free account, no limit with a paid one). Make a
personal access token that can only read public repositories, put it in a file that only the `alloy` user can read, and
create the repository with `--username` and `--token-file`. A login that can read private images makes them readable for everybody who may use
the repository, so make the repository private too in that case.

## What the server keeps

| Request | What Alloy does |
|---|---|
| A tag | Remembered for `metadata_ttl` (300 s), then checked upstream; served stale if the upstream is down or limits pulls |
| Manifests by digest | Kept. Checked against their digest first |
| Layers up to `max_file_bytes` (512 MiB) | Kept once they match their digest, one copy however many images share them |
| Bigger layers | **Not stored**: a redirect to the upstream's download host |

Images are large. All Docker proxies together keep at most `[docker] max_cache_bytes` (20 GiB), and the least recently
used layers go as soon as a pull exceeds that. They also count toward `[proxy] max_cache_bytes`, the limit for all
proxies. The files are in `/var/lib/alloy/cache/docker/<repo>/`, never in an S3 bucket.

## Config

| `alloy.toml` | Default | |
|---|---|---|
| `[docker] max_file_bytes` | 536870912 | Default size limit for repositories that don't set their own |
| `[docker] max_cache_bytes` | 21474836480 | Layers kept by all Docker proxies together |
| `[docker] min_free_bytes` | 5368709120 | Hosted: no pushes while less than this is free on the disk |

Per proxy (in its config, set at creation): `upstream` (`https://registry-1.docker.io`), `allow`, `max_file_bytes`,
`metadata_ttl`, `username`, `token_file`, `token_service`.

A registry says where its tokens come from. The login is sent there only if that is on the registry's own site
(`auth.docker.io` for `registry-1.docker.io`) or is the host given with `--token-service`; otherwise Alloy asks for an
anonymous token and logs a warning.
