# Windows packages (NuGet and Chocolatey)

Alloy is a NuGet feed: `dotnet`, Visual Studio, `nuget.exe` and [Chocolatey](https://chocolatey.org) install from
`https://alloy.tg11.org/nuget/<repo>/` and publish to it. Chocolatey packages are NuGet packages, so both use the same
kind of repository. There are three kinds:

* **proxy**: a pull-through cache in front of [nuget.org](https://www.nuget.org) or the
  [Chocolatey Community Repository](https://community.chocolatey.org/packages).
* **hosted**: packages published to Alloy. Their `.nupkg` files go to Alloy's blob store (local disk or S3/R2).
* **group**: one feed URL over several members. For each package id the **first member that has it** answers for all of
  its versions, so a private package id can't be taken over by a public package of the same id (dependency
  confusion). Put hosted members first.

Every repository has two feeds, whichever its upstream has:

| Feed | URL | For |
|---|---|---|
| V3 | `https://alloy.tg11.org/nuget/<repo>/v3/index.json` | `dotnet`, Visual Studio, `nuget.exe` 4 and newer, Chocolatey 2 |
| V2 | `https://alloy.tg11.org/nuget/<repo>/v2/` | Chocolatey (all versions), older `nuget.exe` |

## Set up (server, once)

    alloy repo create nuget-org --type proxy --format nuget      # --upstream https://api.nuget.org/v3/index.json by default
    alloy repo create chocolatey --type proxy --format nuget --upstream https://community.chocolatey.org/api/v2
    alloy repo create win --type hosted --format nuget
    alloy repo create dotnet --type group --format nuget --member win --member nuget-org     # optional

An upstream that ends in `index.json` is read as a V3 feed, anything else as a V2 feed.

## .NET

Put a `nuget.config` next to the solution. `<clear />` drops the other sources, so everything comes through Alloy:

```xml
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="alloy" value="https://alloy.tg11.org/nuget/dotnet/v3/index.json" />
  </packageSources>
</configuration>
```

`dotnet restore`, `dotnet add package` and Visual Studio's package manager then use the group. A proxy of nuget.org also
passes on its list of known vulnerabilities, so `dotnet restore` still warns about them (`NU1901` to `NU1904`), and
`dotnet list package --vulnerable` and `--deprecated` work.

If you list a hosted repository *beside* nuget.org instead, NuGet takes each package from whichever source has it. Say
which ids are yours, so that nobody can slip in a package of the same name on nuget.org:

```xml
<packageSourceMapping>
  <packageSource key="nuget.org"><package pattern="*" /></packageSource>
  <packageSource key="alloy"><package pattern="TG11.*" /></packageSource>
</packageSourceMapping>
```

## Chocolatey

In an administrator shell:

```powershell
choco source add -n=alloy -s="https://alloy.tg11.org/nuget/chocolatey/v2/" --priority=1
choco source disable -n=chocolatey
```

`choco search`, `install`, `upgrade`, `outdated` and `info` then ask Alloy. For your own packages, use the hosted
repository the same way, beside the proxy or in a group with it.

**What the proxy doesn't cover:** many community packages are only a script that downloads the program from its maker's
site. Alloy caches the package, not that download. A package that has to install without the internet needs the installer
inside it ("internalized", in Chocolatey's words): make your own version of it and push that to a hosted repository.

Chocolatey keeps feed answers for 30 minutes on each machine. To see a version you have just pushed, add
`--ignore-http-cache`.

## Publish

Make an Alloy token that may publish the package (Account page, or `alloy token create --name ci --scope
"publish:tg11.*"`; scopes are matched against the package id in lower case), and use it as the API key:

    dotnet nuget push TG11.Widgets.1.0.0.nupkg --source https://alloy.tg11.org/nuget/win/v3/index.json --api-key alloy_...
    choco push my-tool.1.0.0.nupkg --source https://alloy.tg11.org/nuget/win/v2/ --api-key alloy_...

| Command | What Alloy does |
|---|---|
| `dotnet nuget push`, `nuget push`, `choco push` | Stores the version, after checking that the file is a package with one `.nuspec`. A version can be published once: `1.0` and `1.0.0`, or `1.0.0+a` and `1.0.0+b`, are the same version, as on nuget.org |
| `dotnet nuget delete`, `nuget delete` | **Unlists** the version, as nuget.org does: it is no longer found, offered or picked as the latest, but still installs by exact version. Needs the `publish:` right |
| Symbol packages (`.snupkg`) | Not supported. `dotnet nuget push` leaves them out by itself |

On the server, `alloy nuget push REPO FILE...`, `alloy nuget list REPO` and `alloy nuget unlist REPO PACKAGE VERSION
[--undo]` do the same, and `alloy nuget remove REPO PACKAGE VERSION` deletes a version for good (or `DELETE
/v1/nuget/<repo>/packages/<id>/versions/<version>` with a `delete:` token). Projects locked to a removed version break.

## Private repositories

Clients ask for a user name and password: any user name, and an Alloy token that may read the repository as the password,
best a [read-only one](accounts.md#read-only-tokens).

    dotnet nuget update source alloy --username alloy --password alloy_... --store-password-in-clear-text
    choco source add -n=alloy -s="https://alloy.tg11.org/nuget/win/v2/" -u=alloy -p=alloy_...

(`--store-password-in-clear-text` is needed on Linux and macOS, where NuGet can't encrypt it.)

For pushing to a private repository, `choco push` needs only the API key. `dotnet nuget push` first reads the V3 feed, which
needs the login too: push to a source that has one stored (`--source alloy --api-key alloy_...`), or to the V2 address,
`https://alloy.tg11.org/nuget/win/v2/`, where the key is enough.

A group with a private member always asks for a token, and answers only to one that may read every member. Otherwise
someone without access would silently get a public package of the same id. If a member can't be reached, installing
through the group fails rather than asking the next one; a search leaves that member out.

## What the proxy keeps

| Request | What Alloy does |
|---|---|
| Version lists and package details | Rewritten to point at Alloy. Cached for `metadata_ttl` (300 s), served stale if the upstream is down |
| `.nupkg` files up to `max_file_bytes` (512 MiB) | Fetched once, passed on unchanged (so package signatures still verify), and kept if they match the hash the upstream publishes. If one doesn't match, the download is cut off |
| Bigger files | A redirect to the upstream |
| Searches | Passed on, never cached |

Cached files count toward `[proxy] max_cache_bytes` and `unused_days` and live in `/var/lib/alloy/cache/nuget/<repo>/`.
Upstreams that need a login are not supported.

With rate limits on, reads under `/nuget/` are counted separately, with four times the usual limits, because a restore
fetches every dependency at once.

## If something doesn't work

* `NU1301` with `401`: the repository is private or doesn't exist; see [Private repositories](#private-repositories).
* `NuGet requires HTTPS sources`: only when Alloy runs on plain `http://` (a test server). Set
  `allowInsecureConnections="true"` on the source.
