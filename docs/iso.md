# Linux ISOs

Alloy can fetch install images of Linux distributions. It finds the newest release, checks that the distribution
signed it, and keeps a copy, so your other machines get it from Alloy.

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
| `<edition>/latest.json` | Version, file name, size, SHA-256, URL, whether it is kept here already, and its signature |
| `<edition>/latest.iso.sha256` | The hash, in the format `sha256sum -c` reads |
| `<file>`, `<file>.sha256` | That image and its hash |

## How the newest image is chosen

By version number, not by the order of the distribution's list. Betas are left out. Alloy also asks whether the image can
be downloaded, and if not takes the one before: Ubuntu keeps withdrawn point releases in its `SHA256SUMS` but answers
`403 Forbidden` for them. If the distribution can't be reached, you get the newest image Alloy has.

`latest` for Ubuntu is the newest release of any kind; add `?release=lts` for the newest long-term one.

## Signatures

Alloy comes with the OpenPGP key of each distribution and checks its signature, so a mirror can't swap an image together
with its hash. There are two ways:

| Distribution | What it signs | Key | Fingerprint compared with |
|---|---|---|---|
| Ubuntu | The list of checksums | `8439 38DF 228D 22F7 B374 2BC0 D94A A3F0 EFE2 1092` | [ubuntu.com](https://ubuntu.com/tutorials/how-to-verify-ubuntu) |
| Debian | The list of checksums | `DF9B 9C49 EAA9 2984 3258 9D76 DA87 E80D 6294 BE9B` | [debian.org](https://www.debian.org/CD/verify) |
| Fedora 43 | The list of checksums | `C6E7 F081 CF80 E131 4667 6E88 829B 6066 3164 5531` | [fedoraproject.org](https://fedoraproject.org/security/) |
| Fedora 44 | The list of checksums | `36F6 12DC F27F 7D1A 48A8 35E4 DBFC F71C 6D9F 90A6` | same |
| Fedora 45 | The list of checksums | `4F50 A611 4CD5 C697 6A7F 1179 655A 4B02 F577 861E` | same |
| Fedora 46 | The list of checksums | `D924 B10D 3E81 0DAB DD8B 56B5 96E7 E914 9121 1FCE` | same |
| Linux Mint | The list of checksums | `27DE B156 44C6 B3CF 3BD7 D291 300F 846B A25B AE09` | [Mint's installation guide](https://linuxmint-installation-guide.readthedocs.io/en/latest/verify.html) |
| Arch Linux | Each image | `3E80 CA1A 8B89 F69C BA57 D98A 76A5 EF90 5444 9A5C` | [archlinux.org](https://archlinux.org/download/) |
| Alpine Linux | Each image | `0482 D840 22F5 2DF1 C4E7 CD43 293A CD09 07D9 495A` | [alpinelinux.org](https://www.alpinelinux.org/downloads/) |

A signed list is checked before the image is fetched. A signature over the image itself is checked while the image passes
through, before the last piece is sent, so a wrong one ends in a failed download.

`X-Alloy-Signature`, on images and their `.sha256`, and `signature.status` in `latest.json` say where an image stands:

| | |
|---|---|
| `verified` | Signed by the distribution's key, which `latest.json` names |
| `pending` | The image itself is signed, and that is checked during the download |
| `unverified` | Not checked. `latest.json` has the reason where there is one |

**Without a valid signature there is no image**: the answer is `502` with the reason, unless a verified copy of that image is
kept here. With `require_signatures = false` an image whose signature is missing, or by a key Alloy doesn't know, is handed
out as `unverified`. A signature by the right key that doesn't match is refused either way.

What this doesn't cover:

- **Redirects to Arch and Alpine images.** An image that doesn't pass through Alloy can't be checked by it. The redirect
  says `unverified`; `latest.json` has the address of the signature (`signature.url`), for `gpg --verify`.
- **Old images.** A mirror can hold back a new release and offer an older one that is just as validly signed.
- **New keys.** They come with new versions of Alloy, never from the network. Fedora has one for every release; the ones
  above last through Fedora 46. A later release is refused until Alloy is updated.

Images kept by an Alloy before 0.30.0 are checked when they are next asked for. An Arch or Alpine image is fetched again for
that.

## What the server does

- **One download per image**, however many machines ask for it. They receive it while it arrives. It goes on if a client
  leaves, and picks up where it was after a broken connection or, on the next request, a restart of Alloy.
- **The hash is checked before the last piece is sent.** A file that doesn't match ends in a failed download, isn't
  kept, and isn't tried again for ten minutes.
- **The hash has to be the distribution's own.** See [Signatures](#signatures).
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
| `require_signatures` | true | Without a valid signature there is no image |

Behind Cloudflare: its cache takes files up to 512 MB on most plans, so big images come from your server each time and
count toward its traffic. On a public server, `alloy repo set iso --visibility private` keeps that to people you
choose; they then download with a token (see {doc}`accounts`).
