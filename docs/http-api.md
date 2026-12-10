# HTTP API

| Method | Path | Auth |
|---|---|---|
| GET | `/v1/metadata/root.json`, `/v1/metadata/<n>.root.json` | public |
| GET | `/v1/metadata/timestamp.json` | public |
| GET | `/v1/metadata/packages/<pkg>.json`, `/v1/metadata/packages/<pkg>/<n>.json` | public |
| GET | `/v1/<pkg>/<channel>/latest` | public (unsigned convenience view) |
| GET | `/files/<pkg>/<version>/<file>` | public |
| POST | `/v1/packages/<pkg>/versions/<version>` (multipart `files`, `channel`, `readme`, `changelog`, `description`, `repository`) | `publish:` |
| PUT | `/v1/packages/<pkg>/channels/<channel>` `{"version": ...}` | `promote:` |
| DELETE | `/v1/packages/<pkg>/versions/<version>` | `delete:` |
| GET | `/`, `/packages/<pkg>`, `/packages/<pkg>/<version>`, `/healthz`, `/api/docs` | public |
| GET | `/apt/<repo>/`, `/apt/<repo>/dists/...`, `/apt/<repo>/pool/...`, `/apt/keys/alloy.asc` | public |
| GET, HEAD | `/hf/<repo>/api/models/...`, `/hf/<repo>/<org>/<model>/resolve/<rev>/<file>` (Hub API subset) | public |
| GET | `/browse/`, `/browse/<repo>/<dir>/` (`?format=json` for JSON) | public |
| GET | `/auth/login`, `/auth/callback`, `/auth/me`, `/account`; POST `/auth/logout` | sign-in |
| POST | `/v1/cli/login`, `/v1/cli/login/token` (`alloyctl login`); GET/POST `/cli/activate`; POST `/account/tokens` | sign-in |
| GET, DELETE | `/v1/tokens/current` | any token |
| POST | `/v1/apt/<repo>/upload` (multipart `files`, `dist`, `component`) | `publish:` |
| POST | `/v1/apt/<repo>/dists/<dist>/copy` `{"package", "version", "from"}` | `promote:` |
| DELETE | `/v1/apt/<repo>/dists/<dist>/packages/<pkg>[?version=&arch=]` | `delete:` |

"public" means: anyone, for public repositories. Private repositories answer 404 unless the browser is signed in
as the owner, a member or an admin, or the request carries a token that may publish, promote or delete the package.

The server also serves its OpenAPI description at `/api/docs`.
