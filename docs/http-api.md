# HTTP API

| Method | Path | Auth |
|---|---|---|
| GET | `/v1/metadata/root.json`, `/v1/metadata/<n>.root.json` | public |
| GET | `/v1/metadata/timestamp.json` | public |
| GET | `/v1/metadata/packages/<pkg>.json`, `/v1/metadata/packages/<pkg>/<n>.json` | public |
| GET | `/v1/<pkg>/<channel>/latest` | public (unsigned convenience view) |
| GET | `/files/<pkg>/<version>/<file>` | public |
| GET | `/v1/packages/<pkg>/versions/<version>/deltas`: patches to this version's files (`name`, `sha256`, `from`, `from_size`, `size`) | public |
| GET | `/v1/packages/<pkg>/versions/<version>/deltas/<file>/<old sha256>` | public |
| POST | `/v1/packages/<pkg>/versions/<version>` (multipart `files`, `channel`, `readme`, `changelog`, `description`, `repository`) | `publish:` |
| POST | `/v1/uploads` (start a chunked upload; answers `id`, `chunk_bytes`) | `publish:` |
| GET | `/v1/uploads/<id>` (bytes received so far) | the token that started it |
| PUT | `/v1/uploads/<id>?offset=N` (raw bytes, at most 64 MiB; 409 with `size` if N is not the current size) | the token that started it |
| DELETE | `/v1/uploads/<id>` | the token that started it |
| POST | `/v1/packages/<pkg>/versions/<version>/from-uploads` `{"files": [{"upload", "name", "size", "sha256"}], "channel", ...}` | `publish:` |
| PUT | `/v1/packages/<pkg>/channels/<channel>` `{"version": ...}` | `promote:` |
| DELETE | `/v1/packages/<pkg>/versions/<version>` | `delete:` |
| GET | `/`, `/packages/<pkg>`, `/packages/<pkg>/<version>`, `/healthz`, `/api/docs` | public |
| GET | `/apt/<repo>/`, `/apt/<repo>/dists/...`, `/apt/<repo>/pool/...`, `/apt/keys/alloy.asc`, `/apt/<ppa repo>/key.asc` | public |
| GET | `/snap/<repo>/`, `/snap/<repo>/info/<name>`, `/snap/<repo>/resolve/<name>`, `/snap/<repo>/download/<id>_<rev>.snap`, `/snap/<repo>/assertions/<sha3-384>.assert` | public |
| GET | `/github/<repo>/`, `/github/<repo>/<owner>/<name>/releases/download/<tag>/<asset>`, `.../releases/latest/download/<asset>`, `.../archive/refs/tags/<tag>.zip\|.tar.gz`, `/github/<repo>/api/repos/<owner>/<name>/releases[/latest\|/tags/<tag>]` | public |
| GET | `/docker/<repo>/`, `/v2/`, `/v2/token`, `/v2/<repo>/<image>/manifests/<tag or digest>`, `/v2/<repo>/<image>/blobs/<digest>`, `/v2/<repo>/<image>/tags/list` (Docker registry API), `/v2/<repo>/<image>/referrers/<digest>` (hosted) | public (private repositories: token) |
| POST, PATCH, PUT, GET, DELETE | `/v2/<repo>/<image>/blobs/uploads/`, `.../blobs/uploads/<id>`; PUT `/v2/<repo>/<image>/manifests/<tag or digest>` (docker push, hosted repositories) | `publish:` |
| DELETE | `/v2/<repo>/<image>/manifests/<tag or digest>` | `delete:` |
| GET | `/iso/<repo>/`, `/iso/<repo>/<distribution>/<edition>/latest.iso`, `.../latest.json`, `.../latest.iso.sha256` (`?release=`, `?arch=`), `/iso/<repo>/<distribution>/<file>[.sha256]` | public (private repositories: token) |
| GET | `/npm/<repo>/<name>`, `/npm/<repo>/<name>/<version or tag>`, `/npm/<repo>/<name>/-/<file>.tgz`, `/npm/<repo>/-/ping`, `/npm/<repo>/-/v1/search`, `/npm/<repo>/-/package/<name>/dist-tags` | public (private repositories: token) |
| PUT | `/npm/<repo>/<name>` (npm publish, npm deprecate), `/npm/<repo>/-/package/<name>/dist-tags/<tag>`, `/npm/<repo>/-/user/org.couchdb.user:<name>` (npm login) | token |
| DELETE | `/npm/<repo>/-/package/<name>/dist-tags/<tag>`, `/v1/npm/<repo>/packages/<name>/versions/<version>` | token |
| POST | `/npm/<repo>/-/npm/v1/security/...` (npm audit, forwarded upstream) | public |
| GET | `/cargo/<repo>/config.json`, `/cargo/<repo>/se/rd/serde` (sparse index), `/cargo/<repo>/crates/<name>/<version>/download`, `/cargo/<repo>/api/v1/crates?q=` | public (private repositories: token) |
| PUT, DELETE | `/cargo/<repo>/api/v1/crates/new` (cargo publish), `.../crates/<name>/<version>/yank` (DELETE), `.../unyank` (PUT); the token is the bare `Authorization` value | `publish:` |
| DELETE | `/v1/cargo/<repo>/crates/<name>/versions/<version>` | `delete:` |
| GET | `/nuget/<repo>/v3/index.json` (NuGet V3: `v3/flat/`, `v3/registration/`, `v3/search`, `v3/autocomplete`, `v3/vulnerabilities/`), `/nuget/<repo>/v2/` (OData: `Packages()`, `Search()`, `FindPackagesById()`, `package/<id>/<version>`) | public (private repositories: token as Basic password) |
| PUT | `/nuget/<repo>/v2/package`, `/nuget/<repo>/v2/` (dotnet nuget push, choco push); the token goes in `X-NuGet-ApiKey` | `publish:` |
| DELETE, POST | `/nuget/<repo>/v2/package/<id>/<version>` (unlist, list again) | `publish:` |
| GET | `/go/<repo>/<module>/@v/list`, `.../@v/<version>.info`, `.mod`, `.zip`, `.../@latest`, `/go/<repo>/sumdb/sum.golang.org/...` | public (private repositories: token as Basic password) |
| GET | `/maven/<repo>/<group/as/dirs>/<artifact>/<version>/<file>`, `.../<artifact>/maven-metadata.xml` | public (private repositories: token as Basic password) |
| GET, HEAD | `/conda/<repo>/<subdir>/repodata.json[.zst]`, `.../repodata_shards.msgpack.zst`, `.../<sha256>.msgpack.zst`, `.../<package>.conda`, `/conda/<repo>/channeldata.json` | public (private repositories: token as Basic password) |
| DELETE | `/v1/nuget/<repo>/packages/<id>/versions/<version>` | `delete:` |
| GET, HEAD | `/hf/<repo>/api/models/...`, `/hf/<repo>/<org>/<model>/resolve/<rev>/<file>` (Hub API subset) | public |
| GET | `/pypi/<repo>/simple/`, `/pypi/<repo>/simple/<project>/` (PEP 503 / 691), `/pypi/<repo>/packages/...`, `/pypi/<repo>/files/...` | public |
| GET | `/browse/`, `/browse/<repo>/<dir>/` (`?format=json` for JSON) | public |
| GET | `/auth/login`, `/auth/callback`, `/auth/me`, `/account`; POST `/auth/logout` | sign-in |
| POST | `/v1/cli/login`, `/v1/cli/login/token` (`alloyctl login`); GET/POST `/cli/activate`; POST `/account/tokens` | sign-in |
| GET, DELETE | `/v1/tokens/current` | any token |
| POST | `/v1/apt/<repo>/upload` (multipart `files`, `dist`, `component`) | `publish:` |
| POST | `/v1/apt/<repo>/dists/<dist>/copy` `{"package", "version", "from"}` | `promote:` |
| DELETE | `/v1/apt/<repo>/dists/<dist>/packages/<pkg>[?version=&arch=]` | `delete:` |
| POST | `/pypi/<repo>/` (legacy upload API: `twine upload`, `uv publish`; HTTP Basic `__token__` / token) | `publish:` |
| DELETE | `/v1/pypi/<repo>/projects/<project>/versions/<version>[?filename=]` | `delete:` |
| GET, POST | `/v1/repositories/<repo>/webhooks` (see [Webhooks](webhooks.md)) | repository admin |
| PATCH, DELETE | `/v1/repositories/<repo>/webhooks/<id>` | repository admin |
| POST | `/v1/repositories/<repo>/webhooks/<id>/test`, `.../deliveries/<delivery>/redeliver`; GET `.../deliveries` | repository admin |

"public" means: anyone, for public repositories. Private repositories answer 404 unless the browser is signed in
as the owner, a member or an admin, or the request carries a token that may read, publish, promote or delete the package
(`Authorization: Bearer`, or Basic with the token as the password).

The server also serves its OpenAPI description at `/api/docs`.
