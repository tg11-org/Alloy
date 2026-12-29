# Docker images

Alloy can sit between your machines and Docker Hub, ghcr.io or another container registry. It keeps every layer it passes
on, so an image that one machine pulled is there for the others, also while the upstream is down or limits your
pulls. Pulling only: images can't be pushed to Alloy.

## Set up (server, once)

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

Images are large. All Docker repositories together keep at most `[docker] max_cache_bytes` (20 GiB), and the least recently
used layers go as soon as a pull exceeds that. They also count toward `[proxy] max_cache_bytes`, the limit for all
proxies. The files are in `/var/lib/alloy/cache/docker/<repo>/`, never in an S3 bucket.

## Config

| `alloy.toml` | Default | |
|---|---|---|
| `[docker] max_file_bytes` | 536870912 | Default size limit for repositories that don't set their own |
| `[docker] max_cache_bytes` | 21474836480 | Layers kept by all Docker repositories together |

Per repository (in its config, set at creation): `upstream` (`https://registry-1.docker.io`), `allow`, `max_file_bytes`,
`metadata_ttl`, `username`, `token_file`.
