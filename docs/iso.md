# Linux ISOs

Alloy can fetch install images of Linux distributions. It finds the newest release, checks the image against the SHA-256
the distribution publishes, and keeps a copy, so your other machines get it from Alloy.

## Set up (server, once)

    alloy repo create iso --type proxy --format iso
    # optional:
    #   --allow ubuntu --allow debian                        only these distributions
    #   --mirror debian=https://mirror.example/debian-cd     get a distribution from another mirror
    #   --max-file-mb 4096                                   images over this size are a redirect (default 8192)

No restart is needed. The repository has a page at `/iso/<repo>/` with the links for every distribution and what is kept.

## Use it

    # the newest Ubuntu desktop image, under its own file name
    curl -fLOJ https://alloy.tg11.org/iso/iso/ubuntu/desktop/latest.iso

    # the newest long-term release, the newest 24.04, or another architecture
    curl -fLOJ "https://alloy.tg11.org/iso/iso/ubuntu/desktop/latest.iso?release=lts"
    curl -fLOJ "https://alloy.tg11.org/iso/iso/ubuntu/desktop/latest.iso?release=24.04"
    curl -fLOJ "https://alloy.tg11.org/iso/iso/ubuntu/server/latest.iso?arch=arm64"

    # continue an interrupted download: use the file's own URL
    curl -fL -C - -O https://alloy.tg11.org/iso/iso/ubuntu/ubuntu-24.04.5.1-desktop-amd64.iso

In PowerShell, with the hash checked at the end (it prints `True`):

```powershell
$iso = Invoke-RestMethod "https://alloy.tg11.org/iso/iso/ubuntu/desktop/latest.json?release=24.04"
curl.exe -fL -C - -o $iso.file $iso.url
(Get-FileHash $iso.file -Algorithm SHA256).Hash -eq $iso.sha256
```

| Distribution | Editions | `?arch=` | `?release=` |
|---|---|---|---|
| `ubuntu` | `desktop`, `server` | `amd64`, `arm64` | `24.04`, `24.04.4`, `lts` |
| `debian` | `netinst` | `amd64`, `arm64` | only the current release |
| `fedora` | `workstation`, `server`, `server-netinst` | `amd64`, `arm64` | a version number |
| `arch` | `base` | `amd64` | only the current release |
| `mint` | `cinnamon`, `mate`, `xfce` | `amd64` | `22.3` |
| `alpine` | `standard`, `virt`, `extended` | `amd64`, `arm64` | `3.24` |

Under `/iso/<repo>/<distribution>/`:

| Path | |
|---|---|
| `<edition>/latest.iso` | A redirect to the newest image's own URL |
| `<edition>/latest.json` | Version, file name, size, SHA-256, URL, and whether it is kept here already |
| `<edition>/latest.iso.sha256` | The hash, in the format `sha256sum -c` reads |
| `<file>`, `<file>.sha256` | That image and its hash |

## How the newest image is chosen

By version number, not by the order of the distribution's list. Betas are left out. Alloy also asks whether the image can
be downloaded, and if not takes the one before: Ubuntu keeps withdrawn point releases in its `SHA256SUMS` but answers
`403 Forbidden` for them. If the distribution can't be reached, you get the newest image Alloy has.

`latest` for Ubuntu is the newest release of any kind; add `?release=lts` for the newest long-term one.

## What the server does

- **One download per image**, however many machines ask for it. They receive it while it arrives. It goes on if a client
  leaves, and picks up where it was after a broken connection or, on the next request, a restart of Alloy.
- **The hash is checked before the last piece is sent.** A file that doesn't match ends in a failed download, isn't
  kept, and isn't tried again for ten minutes. The hash is the one the distribution (or the mirror you chose) publishes
  over HTTPS; Alloy doesn't check the PGP signature on the list of hashes.
- **Disk space is limited.** All ISO proxies together keep up to `max_cache_bytes` and leave `min_free_bytes` of the disk
  free. The images unused for longest make room for a new one. This is separate from `[proxy] max_cache_bytes`, so
  images never push out cached packages. `unused_days` applies to them too.
- **What doesn't fit is a redirect** to the distribution: images over `max_file_bytes`, or without room, or while
  `max_downloads` others are being fetched. `X-Alloy-Cache: redirect` marks these, and `X-Alloy-SHA256` still has the hash.
- Images stay on the server's own disk, in `/var/lib/alloy/cache/iso/<repo>/`. They are never copied to a bucket.

| `[iso]` in `alloy.toml` | Default | |
|---|---|---|
| `max_cache_bytes` | 21474836480 (20 GiB) | Room for all images, about three Ubuntu desktops |
| `max_file_bytes` | 8589934592 (8 GiB) | Bigger images are a redirect |
| `min_free_bytes` | 10737418240 (10 GiB) | Disk space that is always left free |
| `max_downloads` | 2 | Images fetched from distributions at the same time |

Behind Cloudflare: its cache takes files up to 512 MB on most plans, so big images come from your server each time and
count toward its traffic. On a public server, `alloy repo set iso --visibility private` keeps that to people you
choose; they then download with a token (see {doc}`accounts`).
