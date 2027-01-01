# Maven and Gradle

Alloy can cache [Maven Central](https://central.sonatype.com), or any other repository with the Maven 2 layout, for
Maven, Gradle, sbt and other JVM build tools. It is a proxy only: Alloy doesn't take `mvn deploy` or `gradle publish`.

## Set up (server, once)

One Alloy repository per upstream:

    alloy repo create central --type proxy --format maven     # upstream defaults to https://repo1.maven.org/maven2
    alloy repo create gradle-plugins --type proxy --format maven --upstream https://plugins.gradle.org/m2
    alloy repo create google --type proxy --format maven --upstream https://dl.google.com/dl/android/maven2   # Android

No restart is needed. The page at `/maven/<repo>/` shows the settings to copy and lists what is cached.

## Maven

In `~/.m2/settings.xml`:

```xml
<settings>
  <mirrors>
    <mirror>
      <id>alloy</id>
      <mirrorOf>central</mirrorOf>
      <url>https://alloy.tg11.org/maven/central/</url>
    </mirror>
  </mirrors>
</settings>
```

Dependencies and Maven's own plugins then come through Alloy, and no `pom.xml` has to change. Don't use
`<mirrorOf>*</mirrorOf>`: it would also send requests for a project's other repositories to this one.

## Gradle

In `settings.gradle.kts`:

```kotlin
pluginManagement {
    repositories {
        maven("https://alloy.tg11.org/maven/gradle-plugins/")
    }
}
dependencyResolutionManagement {
    repositories {
        maven("https://alloy.tg11.org/maven/central/")
    }
}
```

In Groovy (`settings.gradle`) the line is `maven { url = "https://alloy.tg11.org/maven/central/" }`. The Plugin Portal also
answers for what plugins need from Maven Central. The Gradle distribution itself (`gradle-wrapper.properties`) isn't in a
Maven repository, so it doesn't come through this proxy.

## Private repositories

Both tools send an Alloy token as the password, with any user name. A [read-only](accounts.md#read-only-tokens) one is
enough. In Maven's `settings.xml`, the server's `id` is that of the mirror:

```xml
<servers>
  <server>
    <id>alloy</id>
    <username>token</username>
    <password>alloy_...</password>
  </server>
</servers>
```

In Gradle, with `alloyToken=alloy_...` in `~/.gradle/gradle.properties`:

```kotlin
maven("https://alloy.tg11.org/maven/central/") {
    credentials {
        username = "token"
        password = providers.gradleProperty("alloyToken").get()
    }
}
```

## What the server keeps

| Request | What Alloy does |
|---|---|
| Files of a release (`.pom`, `.jar`, `.module`, `.asc`...) | Kept until pruned: a released version never changes |
| `maven-metadata.xml` (the list of versions), files of a `-SNAPSHOT` version | Kept for `metadata_ttl` (300 s), and served stale if the upstream is down. Their checksum files are worked out from Alloy's copy, so they always fit it |
| Files over `max_file_bytes` (512 MiB) | **Not stored**: a redirect to the upstream |
| Files that a release doesn't have (`404`) | Asked for again each time, but still "not found" while the upstream is down, if the release's `.pom` is kept: Gradle looks for a jar with every plugin and would stop at an error |
| Directory listings, search indexes (`.index/`) | Not served |

Maven Central sends each file's SHA-1 with it. Alloy checks that while the file passes through; if it is wrong, the
download breaks off and nothing is kept. This matters for Gradle, which doesn't check it itself. With an upstream that
doesn't send it, Alloy looks at the `.sha1` file next to the file: one that doesn't match is passed on, because some old
artifacts have a wrong `.sha1`, but not kept.

These checksums protect against damaged downloads, not against a hostile upstream. For that, use Gradle's
[dependency verification](https://docs.gradle.org/current/userguide/dependency_verification.html) or check the `.asc`
signatures, which Alloy passes through.

Maven Central limits how much one address may download. When it refuses with `429`, Alloy answers `503`, never "not
found", and keeps serving what it has.

A Gradle build that lists several repositories can still fail while an upstream is down. Gradle asks them in order, and for a
package that is only in a later one, Alloy can't say "not found" for the earlier one without its upstream. List the
repository that has most of your packages first, or use Gradle's
[content filters](https://docs.gradle.org/current/userguide/filtering_repository_content.html) to say what is where.

## Config

| `alloy.toml` | Default | |
|---|---|---|
| `[maven] max_file_bytes` | 536870912 | Default size limit for repositories that don't set their own |

Per repository, set at creation: `upstream` (`--upstream`), `max_file_bytes` (`--max-file-mb`).

Cloudflare: the tg11.org zone's WAF rule against `plugins` and `wp-` in URLs would hit Maven's own plugins, which are under
`org/apache/maven/plugins/`. `/maven/` URLs like that reached Alloy when checked on 2026-12-29; if they are ever blocked,
exclude `/maven/` from the rule.
