# SBOMinator

Developed by **M1SU Consulting**.

Allow/block-list management of dependencies for security teams, fed by SBOMs.

- CI pipelines send CycloneDX (JSON or XML) or SPDX (JSON) SBOMs to an API.
- Every dependency gets a verdict. **Unknown dependencies pass until someone blocks them**, but their status is
  `unverified` (not `allowed`) and they are highlighted as *new* until an owner has decided on them.
- Security staff review, approve and block dependencies in a web UI, per package or per version.
- Both in-house and third-party dependencies are tracked. Owners mark in-house code per namespace in the
  **Namespaces** tree (e.g. maven `se.acme`); `SBOMINATOR_INTERNAL_PURL_PREFIXES` still works as well.

## Roles

| Role / right  | Can |
|---------------|-----|
| `owner`       | Everything a reporter can, plus approve/block packages, versions and namespaces. |
| `reporter`    | View and filter dependencies, projects and history. |
| administrator | Manage users, group links, API keys and settings. Separate from the role: an administrator who is a reporter makes no decisions. The `root` account created on first start is always one. |

People can sign in with **single sign-on** (OpenID Connect: Keycloak, Entra ID, Okta, ...). Their role comes
from their groups through *group links* that administrators set up on the Admin page, as in GitLab. Groups
can be synced from **Keycloak** or **Active Directory** (nested groups included), and people who leave the
groups are blocked. See [docs/sso.md](docs/sso.md).

Owners get **notifications** about new dependencies, projects that become blocked, new vulnerabilities and
decisions. They go to Slack, Microsoft Teams, email or a signed webhook, and each owner can also get them by
email. See [docs/notifications.md](docs/notifications.md).

## API

Authenticate with an API key (created under **Admin**) in `Authorization: Bearer <key>` or `X-API-Key: <key>`.
When you are signed in to the web interface, your browser may also read through the API, but submitting an
SBOM (`POST /api/v1/sbom`) always needs an API key.
Keys have a scope: `submit` (send/check SBOMs and read the list, for CI) or `admin` (also import decisions).
The SBOM is the raw request body, or a multipart field named `file`.

| Endpoint | What it does |
|----------|--------------|
| `POST /api/v1/sbom?project=<path>` | Evaluates the SBOM and answers at once; a worker then registers unseen packages/versions as allowed-but-new and records them as the project's current dependencies (the response has `job_id`). The project (e.g. `acme/payments/api`) is created on first use. `?wait_for_vulnerabilities=true` registers and looks up vulnerabilities before answering (`submission_id`). |
| `POST /api/v1/check` | Evaluates the SBOM only. **Nothing is stored.** |
| `GET /api/v1/lookup?purl=<purl>` | Verdict for a single purl, e.g. `pkg:npm/lodash@4.17.21`. Nothing is stored. |
| `GET /api/v1/packages` | Lists packages and decisions. Filters: `status`, `origin`, `new`, `q`, `limit`, `offset`. |
| `GET /api/v1/policy` | Exports all decisions (reviewed packages and version rules) as JSON. `?include_unreviewed=true` adds the rest. |
| `POST /api/v1/policy` | Imports decisions in the export format. Needs an **admin-scoped** key. `?dry_run=true` reports what would change. |

Response (both endpoints):

```json
{
  "verdict": "blocked",
  "format": "cyclonedx", "spec_version": "1.6",
  "total": 42, "blocked": 1, "new": 3,
  "project": "acme/payments/api", "submission_id": 17,
  "dependencies": [
    {"purl": "pkg:npm/event-stream@3.3.6", "package": "pkg:npm/event-stream", "version": "3.3.6",
     "status": "blocked", "new": false, "first_seen": false, "origin": "third_party",
     "reason": "package blocked", "note": "Compromised in 2018"}
  ]
}
```

- `verdict` is `blocked` if any dependency is blocked, otherwise `allowed`.
- `new` means no owner has reviewed the package yet. `first_seen` means it had never been seen before this SBOM.
- Errors: `401` bad/missing key, `413` too large, `422` unreadable SBOM.

Interactive docs are at `/docs`. See [`examples/github-actions-sbom-gate.yml`](examples/github-actions-sbom-gate.yml)
for a ready CI gate.

## Vulnerabilities

Every package version is looked up on [OSV.dev](https://osv.dev) (GitHub advisories, PyPA, Go, RustSec and more),
in the background after each SBOM, and refreshed when older than 24 hours. Known vulnerabilities, with severity
and CVSS base score (`cvss_score`, `cvss_vector`: the newest CVSS version in the record, 4.0 before 3.x before
2.0), show up in API responses (`vulnerabilities` per dependency), on the overview ("Known vulnerabilities in use"), on
project pages (filter "Only vulnerable") and per version on the package page.

- By default vulnerabilities are **only reported**, never blocked on. To turn blocking on, set
  `SBOMINATOR_BLOCK_ON_SEVERITY` to `LOW`, `MODERATE`, `HIGH` or `CRITICAL`, and/or `SBOMINATOR_BLOCK_ON_CVSS` to a
  CVSS base score such as `9.0`, to **block** versions with a vulnerability at or above it (either one blocks). An owner can still accept the risk for one exact version with a version rule.
- `POST /api/v1/sbom?project=…&wait_for_vulnerabilities=true` looks them up before answering, so a CI gate sees
  them on the very first run.
- `python -m sbominator.cli scan-vulns` refreshes everything (e.g. nightly from cron); `--all` re-checks every version.
- By default the server needs outbound HTTPS to `api.osv.dev` (requests time out after
  `SBOMINATOR_OSV_TIMEOUT_SECONDS`). Turn lookups off with `SBOMINATOR_OSV_ENABLED=false`.

### Offline / airgapped

OSV publishes its whole database as one zip per ecosystem. With `SBOMINATOR_OSV_SOURCE=local` SBOMinator imports
those zips and matches versions locally, with no network access and no dependency on api.osv.dev being up.

```sh
# With internet access: download and import the ecosystems seen in your SBOMs (run e.g. nightly)
python -m sbominator.cli osv-sync
# or name them: osv-sync Maven npm PyPI Go

# Airgapped: download on a connected machine ...
python -m sbominator.cli osv-sync Maven npm PyPI --download-only ./osv
#   (or plain: curl -O https://osv-vulnerabilities.storage.googleapis.com/Maven/all.zip)
# ... carry the files in, and import them
python -m sbominator.cli osv-import osv/Maven.zip osv/npm.zip osv/PyPI.zip
```

**Via Nexus (or another internal repository).** One machine with internet access copies the OSV database into a
Nexus *raw (hosted)* repository; every SBOMinator inside the network syncs from that repository.

```sh
# On the connected machine (needs no database), e.g. nightly from cron:
export SBOMINATOR_OSV_UPLOAD_USERNAME=osv-uploader          # or SBOMINATOR_OSV_UPLOAD_TOKEN
export SBOMINATOR_OSV_UPLOAD_PASSWORD=...
python -m sbominator.cli osv-mirror --to https://nexus.example.com/repository/osv/
#   uploads .../osv/<Ecosystem>/all.zip for every ecosystem SBOMinator uses; or name them: osv-mirror Maven npm --to ...

# On the internal SBOMinator server:
export SBOMINATOR_OSV_SOURCE=local
export SBOMINATOR_OSV_DOWNLOAD_URL=https://nexus.example.com/repository/osv/
export SBOMINATOR_OSV_DOWNLOAD_USERNAME=sbominator          # if the repository needs a login (or _TOKEN)
export SBOMINATOR_OSV_DOWNLOAD_PASSWORD=...
export SBOMINATOR_OSV_DOWNLOAD_CA_BUNDLE=/etc/ssl/internal-ca.pem   # if Nexus uses an internal CA
python -m sbominator.cli osv-sync
```

In Nexus, create a repository of type *raw (hosted)*, give the uploading user `add` and `edit` on it and the
SBOMinator user `read`. A raw *proxy* repository pointing at `https://osv-vulnerabilities.storage.googleapis.com/`
works too, if Nexus itself may reach the internet; then `osv-mirror` isn't needed. If the files are laid out
differently, put `{ecosystem}` in the URL (`https://nexus/repository/osv/{ecosystem}.zip`), or pass `--url` to
`osv-sync` for a one-off. A response that isn't a zip (such as a login page) is rejected.

With Docker: `docker compose exec worker python -m sbominator.cli osv-import /data/Maven.zip` (mount the folder).
An import replaces earlier copies of the same records and re-checks every stored version. The Admin page shows
when each ecosystem was last imported. Supported: npm, PyPI, Maven, Go, crates.io, RubyGems, NuGet, Packagist,
Hex, Pub, CRAN and more. 
## How decisions work

- A **package** is a purl without version (`pkg:npm/lodash`). Approving or blocking applies to all versions.
- A **namespace rule** allows or blocks everything under part of a purl path, e.g. maven `org.springframework`
  (which also covers `org.springframework.boot`, but not `org.springframeworkx`). maven groupIds are split on dots,
  other ecosystems on slashes (npm scopes such as `@angular`, Go paths such as `github.com/acme`). Browse and set
  them under **Namespaces**, a tree per ecosystem with counts of new and blocked packages at each level. The most
  specific namespace rule wins, it also applies to packages never seen before, and packages covered by one are
  not shown as new.
- A **version range** allows or blocks every version in it, e.g. `<2.17.1` or `>=2.0.0, <2.17.1`. Versions are
  compared the way each ecosystem orders them (npm semver, PEP 440 for PyPI, Maven, and so on, via
  [univers](https://github.com/aboutcode-org/univers)), and ranges are stored in purl
  [vers](https://github.com/package-url/purl-spec/blob/main/VERSION-RANGE-SPEC.rst) notation.
- A **version** can override its package (`Block this version` / `Allow this version`) on the package page.
- Precedence: exact version rule, then a known vulnerability at or above `SBOMINATOR_BLOCK_ON_SEVERITY` or `SBOMINATOR_BLOCK_ON_CVSS`, then range rules (a blocking range wins over an allowing one), then the
  package's own decision, then the most specific namespace rule, then the default (allowed).
- Every decision is logged with who, when and the note, under **History**.
- Decisions can be exported and imported as JSON (`sbominator-policy` format) under **Admin** or through the API,
  for backups, migrating from another tool or keeping the list in git:

  ```json
  {"format": "sbominator-policy", "version": 1,
   "namespaces": [{"type": "maven", "prefix": "org.springframework", "status": "allowed", "note": "Approved vendor"}],
   "internal_namespaces": [{"type": "maven", "prefix": "se.acme"}],
   "packages": [
    {"package": "pkg:npm/event-stream", "status": "blocked", "note": "Compromised in 2018"},
    {"package": "pkg:maven/org.apache.logging.log4j/log4j-core", "status": "allowed",
     "ranges": [{"range": ">=2.0.0|<2.17.1", "status": "blocked", "note": "Log4Shell"}]}
  ]}
  ```

  Importing creates or updates the listed packages and leaves all others unchanged.
- purls are normalised per the purl spec (e.g. lower-cased npm/PyPI names, PyPI `_`/`.` → `-`).
  Components without a purl become `pkg:generic/<name>@<version>`.

## Running

**See [docs/install.md](docs/install.md) for step-by-step installation**: a quick start with Docker Compose,
an internal or external PostgreSQL, HTTPS, single sign-on, notifications, vulnerability data without
internet, CI pipelines, upgrades and backups. To try it on your own computer or test a branch, see
[docs/local-testing.md](docs/local-testing.md). For a full demo with single sign-on (Keycloak) and a Nexus
vulnerability mirror on one machine, see [demo/](demo/README.md).

The short version, with the database in a container:

```sh
git clone --depth 1 --branch v0.9.2 https://github.com/m1su-consulting/sbominator.git && cd sbominator
cp deploy/compose.env.example .env     # fill in SBOMINATOR_SECRET_KEY, SBOMINATOR_SITE, POSTGRES_PASSWORD, ...
docker compose up -d
```

Images are published as `ghcr.io/m1su-consulting/sbominator:<version>` (`latest` is the newest release,
`edge` follows `main`). The first start creates a **root** account (owner and administrator) that can always
sign in. See the guide.

Locally (Python 3.11+, PostgreSQL 14+):

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
cp .env.example .env            # adjust database URL; for local use set SBOMINATOR_DEV_MODE=true
alembic upgrade head
python -m sbominator.cli init     # creates root
python -m sbominator.cli set-password root
python -m sbominator.cli create-api-key "local testing"          # add --scope admin to allow imports
uvicorn sbominator.main:app --reload
```

`python scripts/demo_data.py` fills an empty dev database with demo users (`owner`/`owner-demo-1234`,
`reporter`/`reporter-demo-1234`), an API key and a few projects.

### Configuration

Set things as environment variables, in a config file, or both. For each setting the first of these wins:

1. the environment variable `SBOMINATOR_<NAME>` (an empty variable counts as not set)
2. `.env` in the working directory
3. a secret file named `SBOMINATOR_<NAME>` in `/run/secrets` (Docker/Kubernetes secrets; change the folder
   with `SBOMINATOR_SECRETS_DIR`). Use this for passwords and keys so they stay out of the environment.
4. the config file `/etc/sbominator/config.toml` (or `SBOMINATOR_CONFIG_FILE`). Start from
   [config.example.toml](config.example.toml). Tables group settings: `[oidc] issuer` is
   `SBOMINATOR_OIDC_ISSUER`. Unknown keys stop the start, so typos are caught. With Docker Compose, put it in
   `config/config.toml`.
5. the default

Users, group links and decisions are kept in the database and managed in the UI, not in configuration.

| Variable | Default | |
|----------|---------|---|
| `SBOMINATOR_DATABASE_URL` | `postgresql+psycopg://sbominator:sbominator@localhost:5432/sbominator` | |
| `SBOMINATOR_SECRET_KEY` | none | **Required.** Signs login sessions; at least 32 random characters. The app refuses to start without it. |
| `SBOMINATOR_DEV_MODE` | `false` | Local development only: allows a weak secret and session cookies over plain HTTP. |
| `SBOMINATOR_SESSION_MAX_AGE_SECONDS` | 28800 | How long a sign-in lasts. |
| `SBOMINATOR_LOGIN_MAX_FAILURES` / `SBOMINATOR_LOGIN_WINDOW_SECONDS` | 5 / 900 | Failed sign-ins per username and per IP before sign-in is paused for the window. |
| `SBOMINATOR_INTERNAL_PURL_PREFIXES` | empty | Comma-separated purl prefixes treated as in-house, e.g. `pkg:npm/%40acme/,pkg:maven/se.acme`. |
| `SBOMINATOR_MAX_SBOM_BYTES` | 52428800 | |
| `SBOMINATOR_INGEST` | `queue` | `queue`: answer `/sbom` straight away and register it in a worker. `inline`: register before answering. |
| `SBOMINATOR_EMBEDDED_WORKER` | `true` | Run a worker thread in the web process. Docker Compose turns it off and runs worker containers. |
| `SBOMINATOR_DB_POOL_SIZE` / `_MAX_OVERFLOW` | 10 / 10 | Database connections per process. |
| `SBOMINATOR_OSV_ENABLED` | `true` | Look up vulnerabilities on OSV.dev. |
| `SBOMINATOR_OSV_SOURCE` | `api` | `api`: ask api.osv.dev. `local`: use the imported OSV database, no network (see Offline). |
| `SBOMINATOR_OSV_TIMEOUT_SECONDS` | 10 | Timeout for calls to the OSV API. |
| `SBOMINATOR_OSV_DOWNLOAD_URL` | OSV bucket | Where `osv-sync` downloads ecosystem zips from, e.g. a Nexus raw proxy. |
| `SBOMINATOR_OSV_DOWNLOAD_USERNAME` / `_PASSWORD` | empty | Basic auth for the mirror (Nexus user or user token). |
| `SBOMINATOR_OSV_DOWNLOAD_TOKEN` | empty | Bearer token for the mirror, instead of username and password. |
| `SBOMINATOR_OSV_DOWNLOAD_CA_BUNDLE` | empty | PEM file with the CA that signed the mirror's certificate. |
| `SBOMINATOR_OSV_UPLOAD_USERNAME` / `_PASSWORD` / `_TOKEN` | empty | Credentials `osv-mirror` uses to upload to the mirror. |
| `SBOMINATOR_OSV_MAX_AGE_HOURS` | 24 | Re-check a version when its data is older than this. |
| `SBOMINATOR_OIDC_ISSUER`, `SBOMINATOR_GROUP_SYNC`, `SBOMINATOR_LDAP_*`, ... | empty | Single sign-on and group sync, see [docs/sso.md](docs/sso.md). |
| `SBOMINATOR_PUBLIC_URL`, `SBOMINATOR_SMTP_*` | empty | Links and email for notifications, see [docs/notifications.md](docs/notifications.md). |
| `SBOMINATOR_CA_BUNDLE` | empty | PEM file with internal CAs to trust, on top of the public ones, for every outgoing connection: SSO, Keycloak, LDAP, the OSV mirror, webhooks and email. |
| `SBOMINATOR_BLOCK_ON_SEVERITY` | empty | `LOW`/`MODERATE`/`HIGH`/`CRITICAL`: block versions with a vulnerability this bad or worse. Empty only reports. |
| `SBOMINATOR_BLOCK_ON_CVSS` | empty | A CVSS base score (0.1-10.0), e.g. `9.0`: block versions with a vulnerability scoring this or higher. Empty only reports. |

Run it behind HTTPS in production: session cookies are marked `Secure`, so sign-in only works over HTTPS
unless `SBOMINATOR_DEV_MODE=true`. Login throttling is kept in memory per process; if you run several
processes, add rate limiting in the reverse proxy too. See [SECURITY.md](SECURITY.md) for reporting
vulnerabilities.

## Tests

Tests need a PostgreSQL database (default `sbominator_test`, override with `SBOMINATOR_DATABASE_URL`):

```sh
pytest
```

Or, with only Docker installed: `docker compose -f docker-compose.test.yml run --rm tests`. See
[docs/local-testing.md](docs/local-testing.md) for trying SBOMinator and its branches on your own computer.

## Releases

Releases follow [Semantic Versioning](https://semver.org/) and are listed in [CHANGELOG.md](CHANGELOG.md).
[docs/stability.md](docs/stability.md) says what is public (API, settings, command line, webhooks, image) and
stays compatible within a major version, and how upgrades work. CI upgrades every release since 0.1.0 to the
current code and checks that users, keys, decisions and verdicts survive.
To release:

1. Set the new version in `sbominator/__init__.py` and add a section for it to `CHANGELOG.md`, in a pull request.
2. After it is merged, either push a tag (`git tag v0.0.2 && git push origin v0.0.2`) or, on github.com, go to
   **Releases → Draft a new release**, type the tag `v0.0.2` (target `main`) and click **Publish release**.

The tag builds and tests the image, publishes `ghcr.io/m1su-consulting/sbominator:<version>` and creates or updates the
GitHub release with the changelog section. The workflow fails if the tag and `__version__` differ.

## License

Copyright 2026 M1SU Consulting. Licensed under the Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
You may use, modify and distribute it, also commercially, as long as the license and notice are kept.

## Contributing

Pull requests are welcome. All changes to `main` go through pull requests and are reviewed and merged by
M1SU Consulting.
