# Stability and upgrades

*Svenska: [stability.md](../stability.md)*

From version 1.0.0, SBOMinator follows [Semantic Versioning](https://semver.org/) strictly. This page says what
that covers, so you know what you can build on (CI pipelines, scripts, webhook receivers, configuration) and
what may change.

## The short version

| Version change | Example | What it means for you |
|----------------|---------|-----------------------|
| Patch | 1.0.0 → 1.0.1 | Fixes only. Upgrade without reading anything. |
| Minor | 1.0.x → 1.1.0 | New features. Everything that worked keeps working. Read the changelog for new options. |
| Major | 1.x → 2.0.0 | Something public changes or goes away. The changelog says what and how to move. |

Every upgrade is: change the image tag, `docker compose pull && docker compose up -d`. Database migrations run
by themselves. You can skip versions: going from any 1.x to any later 1.x in one step is supported and tested.

## What is public (stable within a major version)

### The API under `/api/v1`

The endpoints, their parameters, and the fields in their answers:

| Endpoint | |
|----------|---|
| `POST /api/v1/sbom?project=<path>` | Verdict for an SBOM, and register it for the project. |
| `POST /api/v1/check` | Verdict for an SBOM, nothing stored. Optional `project=<path>` for the project's licence rules. |
| `GET /api/v1/lookup?purl=<purl>` | Verdict for one package version. |
| `GET /api/v1/packages` | Packages and their decisions. |
| `GET /api/v1/submissions`, `GET /api/v1/submissions/<id>` | SBOM history of a project, and one SBOM as it was. |
| `GET /api/v1/licenses`, `GET /api/v1/licenses/<licence>/projects` | Licences in use and rules, and which projects use a licence. |
| `GET /api/v1/policy`, `POST /api/v1/policy` | Export and import of decisions, licence rules included. |

Within 1.x:

* Fields are never removed or renamed, and never change type or meaning. `verdict` stays `allowed` or
  `blocked`, a dependency's `status` stays `allowed`, `blocked` or `unverified` (passes, but nobody has
  decided on it yet), and the HTTP status codes stay the same.
* **New fields may be added** to answers, and new optional parameters to requests. Write clients that ignore
  fields they don't know.
* New values may appear in fields that describe something open-ended (`origin`, `reason`, vulnerability
  `severity` levels from OSV), but not in `verdict` or `status`.
* `X-API-Key` stays the way to authenticate.

A breaking change gets a new prefix (`/api/v2`), and `/api/v1` keeps working for at least one more major
version.

The machine-readable description is at `/openapi.json`. The interactive pages (`/docs`) are a convenience,
not part of the promise.

### Settings

* Every documented setting keeps its name, meaning and default: environment variables `SBOMINATOR_*`, the
  same names in `config.toml` (including the table names), and secret files in `/run/secrets`.
* The order in which they apply (environment, `.env`, secret files, `config.toml`, default) stays.
* A new setting always defaults to the old behaviour.
* A setting that is going away is **deprecated** first: it keeps working for the rest of the major version and
  a warning is logged at start.

### Command line

The commands of `python -m sbominator.cli` (`init`, `create-user`, `set-password`, `create-api-key`,
`group-sync`, `scan-vulns`, `osv-import`, `osv-sync`, `osv-mirror`, `osv-download`, `osv-upload`), their options and their exit codes (0 is
success). Their human-readable output may change; don't parse it.

### Roles

The role names `admin`, `security`, `license` and `read` in group links and on the command line. The names from
before 1.0, `owner` (security) and `reporter` (read), are accepted until 2.0.

### Webhooks

The JSON body of webhook notifications (`source`, `title`, `url`, `events` with `id`, `kind`, `project`,
`severity`, `created_at`, `text` and the event's own fields), the headers `X-SBOMinator-Event` and
`X-SBOMinator-Signature` (HMAC-SHA256 of the body), and the event kinds `new_dependencies`, `sbom_blocked`,
`vulnerability`, `decision`, `license_not_approved`, `license_decision` and `admin`. New kinds and new fields may be added. Slack, Teams and email messages
are for people and may change wording and layout.

### Container image and Compose files

* The image `ghcr.io/m1su-consulting/sbominator` with tags `X.Y.Z` (never moved after release), `latest` (the
  newest release) and `edge` (the main branch, not for production).
* It runs as a non-root user (uid 10001), listens on port 8000, and reads `/etc/sbominator/config.toml` and
  `/run/secrets`.
* The service names in `docker-compose.yml` (`proxy`, `api`, `web`, `worker`, `migrate`) and
  `docker-compose.db.yml` (`db`), and the volumes, so your override files keep working.

### Your data

* The database is upgraded by migrations that run at start, without manual steps, and never lose decisions,
  history, users or API keys.
* Downgrading is not supported. Take a backup before a major upgrade (see the installation guide, part 10).

## What is not public

These may change in any release:

* The web interface: page layout, URLs of pages (apart from `/login`), wording.
* The database schema. Use the API or `GET /api/v1/policy` instead of reading tables; anything reading the
  tables directly may break on any upgrade.
* Python modules and functions inside the image. SBOMinator is an application, not a library.
* Log messages and the text output of the command line.
* The files in `demo/` and `examples/`.

## Supported versions

The newest minor version of the current major version gets fixes. Security fixes also go to the newest minor
version of the previous major version for 6 months after a new major version is released. See
[SECURITY.md](../../SECURITY.md) for reporting a vulnerability.
