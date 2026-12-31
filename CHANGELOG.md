# Changelog

All notable changes are listed here. Versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.0.0-rc3] - 2026-12-31

Third release candidate for 1.0.0, with everything since rc2. Pre-release: the image gets the tag `1.0.0-rc3`
only, not `latest`. Still to come before 1.0.0: the test report, a clean install and a timed restore by the
ordering party, and acceptance.

### Upgrade notes
- Migrations 0017 (`runtime_settings`), 0018 (`osv_downloads`) and 0019 (`vulnerability_exceptions`) add tables
  only; they run in seconds at start-up.
- **API:** `POST /api/v1/policy` now needs `?reason=...` and answers 422 without it. Scripts that import decisions
  must add it.
- Every decision in the web interface now needs a reason.

### Added
- Accepted vulnerabilities (FR-68): on a package page the security role accepts one vulnerability (by its OSV id or
  an alias such as a CVE) for one version or every version, with a reason and an optional end date. It then doesn't
  block, while other vulnerabilities in the same version still do; it blocks again the day after the end date.
  Accepted vulnerabilities are struck through in the UI, carry `accepted` (reason, end date, version) in the API's
  answer, and are part of the policy export and import (`exceptions` on a package). Migration 0019.
- Dependencies: a package and its namespace row show how many of its versions in use are blocked while the package
  itself isn't (*1 version blocked*); the namespace row shows the rule that covers it, also from higher up
  (*rule on org.apache*), and how many packages are blocked. The page uses the full width of the window.
- Dependencies: **Block or allow…** on a namespace, a package and (as **Range…**) a version in use opens the Rules
  form already filled in, and comes back to the list with the same filters when done. The Rules page explains how
  to block a namespace but let some versions of one package in.
- Dependencies: a **Versions in use** column shows the versions the projects use now, newest first, with how
  many projects use each; blocked and vulnerable versions stand out. Unfold it to see the projects per version and
  block (or unblock) a version right from the list. The package page's Versions table has a **Used in** column, with
  versions no longer in use last.
- With `SBOMINATOR_OSV_SOURCE=local` the worker keeps the OSV database up to date itself: every
  `SBOMINATOR_OSV_SYNC_INTERVAL_HOURS` (6) it asks the download address whether the files changed
  (`If-None-Match`/`If-Modified-Since`, then a SHA-256 of the content) and imports only the ones that did. No cron
  job or Kubernetes CronJob is needed any more. `osv-sync` skips unchanged files too (`--force` imports anyway).
  Admin → Vulnerability data shows when each ecosystem was last checked and the result, and has **Sync now**.
  Migration 0018 (`osv_downloads`).
- Admin → Users: **Reset SSO link** for a user who was recreated in Keycloak or AD (new id, same name); the next
  single sign-on with that name is linked to the existing account. The sign-in error now says what happened
  instead of calling the account local.
- Admin → Verdict: switches for the licence policy and for blocking on vulnerabilities (severity and CVSS score).
  A change applies on every instance within a few seconds, without a restart, and is audited. Settings in the
  environment or `config.toml` still win and lock the switch. Migration 0017 (`runtime_settings`).
- The Admin page is split into tabs: Users, Single sign-on, API keys, Verdict, Notifications, Vulnerability data,
  Processing, Export and import.
- Demo: one Keycloak group per role, with the role's name (`/sbominator/admin`, `/sbominator/security`,
  `/sbominator/license`, `/sbominator/read`), and a new user `erin` with the license role; the demo guide is in Swedish, with an English copy
  in `docs/en/demo.md`, and shows the Licences page.
- The admin page lists ingest jobs that failed five times, with their error, and can run them again or drop them.
- CI checks that every runtime dependency has a licence compatible with Apache-2.0 (`scripts/check_licences.py`).
- `scripts/fill_design_size.py` fills an empty test database to the design target, for load tests. Results and a
  sizing table are in the installation guide, part 11.

### Changed
- CI examples (GitHub Actions, GitLab CI, Jenkins): only the default branch registers its SBOM (`/sbom`); merge and
  pull requests are checked (`/check`) and fail on blocked dependencies; other branches are checked and only warn.
  GitLab skips branch pipelines while a merge request is open. Before, GitLab and GitHub ran only on merge requests
  and the default branch, and the scripts sent every non-merge-request pipeline to `/sbom`.
- Every decision needs a reason (FR-69): blocking, allowing or unblocking packages and versions, range, namespace and
  licence rules, removing any of them, and vulnerability exceptions. Without one nothing is saved. History shows the
  reason in its own column. **API:** `POST /api/v1/policy` needs `?reason=...`, kept with every change the import
  makes (422 without it); the Admin import form asks for one too.
- Demo: the Keycloak users have fixed ids, so recreating the Keycloak container (for example after
  `docker compose pull`) no longer locks them out of SBOMinator.
- Dependencies page: the first filter is now the dependency's own path from the start (`org`, then
  `org.spring`), in any case. The project filter box is gone; *Open in Dependencies* on a project's page still
  filters on that project (and the projects under it), shown as a removable "Used in project" label. The free-text
  search moved to the right and matches from the start of a word: `spring` finds `spring-core` and
  `org.springframework`, but `org` no longer finds `georgia-lib`.
- Dependencies page: the path and licence filters suggest namespaces, packages and licences in use while you type.
  The licence filter matches from the start of the licence id, in any case (`apache`, `gpl`); a whole id as written
  (the link from the Licences page) matches only itself.
- `GET /api/v1/packages?status=allowed|blocked` works out namespace-rule status in SQL instead of in Python.
- The periodic OSV refresh checks versions 1,000 at a time, so a first scan of a large database uses little memory.

### Fixed
- The web pages link the stylesheet and script by a hash of their content, so a browser no longer keeps the
  old ones for a day after an update within one version (edge, release candidates).
- Signing out after a single sign-on now also signs out at Keycloak, Entra ID or AD FS (OIDC RP-initiated
  logout), so the next *Sign in with SSO* asks who you are and you can switch user. Register
  `https://<host>/login?signed_out=1` as a post-logout redirect URI; `SBOMINATOR_OIDC_LOGOUT=false` turns it off.
  The demo realm is set up for it.
- Signing out after a single sign-on did nothing in a browser (and a second click gave "invalid token"): the
  redirect from the sign-out form to the sign-in service broke the page's own CSP rule `form-action 'self'`.
  Sign-out now shows a short page that moves on to the sign-in service.

### Security
- httpx no longer logs request URLs at INFO. The worker logged the full Slack or Teams webhook URL, which is itself
  a secret, for every notice sent. A new test checks that no password, key, token or webhook URL reaches the logs.

## [1.0.0-rc2] - 2026-12-21

Second release candidate for 1.0.0. Pre-release: the image gets the tag `1.0.0-rc2` only, not `latest`. Still to
come before 1.0.0: load test against a full-size database, licence check of our own dependencies, a test that no
secrets reach the logs, three code-review findings.

### Added
- `SBOMINATOR_SSO_AUTO_REDIRECT`: sign-in goes straight to single sign-on, without the sign-in page; with Kerberos
  in Keycloak, Windows users (also with smart cards) are signed in without seeing a form. Username and password,
  for root, are at `/login/local`. Signing out now shows the sign-in page with "You are signed out".
- Screenshots in the README, the user guide and the administrator guide (`docs/images/`).
- The demo data gives packages real licences, so the Licences page has something to show.

## [1.0.0-rc1] - 2026-12-20

Release candidate for 1.0.0: everything planned for 1.0 except the last checks (load test against a full-size
database, licence check of our own dependencies, a test that no secrets reach the logs, three code-review
findings). Pre-release: the image gets the tag `1.0.0-rc1` only, not `latest`. SPDX tag-value is not part of 1.0.

### Upgrade notes
- Migration 0013 adds an index to `project_dependencies`; it runs in seconds even on large installs.
- **Roles (migration 0014).** The roles are now `admin`, `security`, `license` and `read`, and a user can have
  several. The upgrade turns owners into security, reporters into read and administrators into admin, so everyone
  keeps the same rights; group links are renamed the same way. `owner` and `reporter` still work in group links and
  in `create-user --role` until 2.0, with a warning in the log.
- **Licences (migration 0015).** Adds licence columns to `package_versions` and `submission_dependencies` and a
  `license_rules` table. Versions registered before the upgrade get their licence from the next SBOM that names
  them; until then they count as `unknown`. The licence policy is off, so nothing changes for builds.
- **Shared rate limits (migration 0016).** Adds the unlogged table `rate_limits`. The limits on failed sign-ins and
  on `/check` without a key now hold for all API and web processes together; counters start from zero after the
  upgrade.
- **CI examples.** The examples in the README and `examples/` changed: copy the new check step. A build now goes
  on when SBOMinator gives no verdict (down, too slow, an error, a refused key) and logs
  `WARNING: no verdict from SBOMinator`; only `blocked` stops it.

### Added
- Helm chart in `deploy/helm/sbominator` for Kubernetes, with `values.example.yaml`: api (two pods and a
  disruption budget), web, worker, the migration as a pre-install/pre-upgrade Job, Ingress, optional
  NetworkPolicy, ServiceMonitor and a nightly `pg_dump` CronJob. It never installs a database. The chart is
  versioned with SBOMinator. Installation: docs/install.md, part 14.
- CI job *Helm*: lints the chart and installs it on kind; checks `helm test`, an SBOM registered by the worker, an
  API pod stopped under load without failed calls, a backup restored into an empty database, and an upgrade.
- Issue forms for bug reports and feature requests, and CONTRIBUTING.md on how to contribute.
- Licences: read from CycloneDX (JSON and XML) and SPDX, normalised to SPDX ids, and stored per version, per
  project and in each SBOM's history. Every dependency in `/sbom`, `/check` and `/lookup` answers has a `license`;
  a missing or unreadable one is `unknown`.
- Licence policy, off by default (`SBOMINATOR_LICENCE_POLICY=true`): a dependency whose licence isn't approved for
  the project is blocked, whatever the dependency decisions say. Every licence in an expression must be approved,
  `OR` included. The license role approves licences for all projects or for a project path, and can take an
  approval back for a path below; the most specific rule wins.
- **Licences** page: every licence in use with package and project counts, which projects the policy blocks or
  would block, the rules, and per licence the projects and packages that use it. The Dependencies list gets a
  licence column and filter, the package page shows the licence per version, and an SBOM in the history shows
  licences and which ones were new for the project.
- `POST /api/v1/check?project=<path>` applies the project's licence rules. New `GET /api/v1/licenses` and
  `GET /api/v1/licenses/<licence>/projects`. The policy export and import include licence rules.
- Notifications `license_not_approved` (a project starts using a licence not approved for it, policy on) and
  `license_decision`, for the license role; it can also turn on email for them on the Account page.
- The CI examples pass the project path to `/check` for merge and pull requests, so the project's licence rules
  apply.
- Prometheus metrics on the API's `/metrics`: requests and response times per route, verdicts, the ingest queue,
  failed jobs, age of the vulnerability data, the last group sync, failing notification rules and whether the
  database answered. `SBOMINATOR_METRICS_TOKEN` requires a bearer token, `SBOMINATOR_METRICS_ENABLED=false` turns
  it off. Compose sets `PROMETHEUS_MULTIPROC_DIR` so the API's worker processes are added up.
- CI job *Restore*: backs up a filled installation with `pg_dump`, restores it into an empty database and checks
  that users, roles, keys, decisions and verdicts are all there.
- Several API instances can run side by side: sign-in and `/check` limits are shared through the database.
- The CI examples' timeout is `SBOMINATOR_TIMEOUT` (default 30 seconds per attempt, two retries).

### Fixed
- Registering an SBOM no longer scans the whole `project_dependencies` table to find the submission's rows
  (missing index on `last_submission_id`).
- With several workers, the vulnerability refresh, group sync and clean-up run in one worker at a time instead of
  in all of them (Postgres advisory lock).
- A short answer from OSV now fails the lookup (retried later) instead of marking packages as free of
  vulnerabilities.
- Large SBOM uploads are read without copying the body for every chunk.

### Changed
- CI runs `ruff` (rules in `pyproject.toml`).
- Roles combine: someone in several linked groups gets every role those groups give, instead of only the
  highest. The Admin page sets a local user's roles with checkboxes (replacing **Make admin**), and
  `create-user --role` can be given more than once. The new `license` role approves licences.
- Personal email notifications are for the security and license roles (before: owners).
- `GET /api/v1/submissions/<id>` also lists `license_changed` and `new_licenses`; `status_changed` only lists
  real status changes.

## [0.9.4] - 2026-12-20

### Upgrade notes
- No migrations.

### Added
- The Rules page suggests namespaces (every level, with how many packages are under each) or packages already in
  the database while you type, for the chosen type.

## [0.9.3] - 2026-12-20

### Upgrade notes
- No migrations. `/api/v1/check` no longer needs an API key; set `SBOMINATOR_CHECK_REQUIRES_KEY=true` to keep
  the old behaviour.

### Added
- `osv-download` (OSV to a folder) and `osv-upload` (a folder to a Nexus raw or Artifactory generic repository)
  next to `osv-mirror`, which does both. None of them needs a database.
- `SBOMINATOR_OSV_UPLOAD_URL` (`upload_url` under `[osv]` in config.toml): where to upload, so `--to` is
  optional.
- [docs/vulnerability-data.md](docs/vulnerability-data.md): step-by-step guide to vulnerability data through
  Nexus or Artifactory.

### Changed
- `POST /api/v1/check` works **without an API key**, so developers can check an SBOM from their own machine.
  It still stores nothing. Calls without a key are limited to `SBOMINATOR_ANONYMOUS_CHECK_PER_MINUTE` (60)
  per IP address, and `SBOMINATOR_CHECK_REQUIRES_KEY=true` brings back the old behaviour. A wrong key is
  still refused.

### Fixed
- Bulk allow/block with nothing selected could redirect to any address given in the form's `return_to`
  (owners only, behind CSRF protection). Every redirect in the UI now goes through the same check and stays on
  this site.

## [0.9.2] - 2026-12-20

### Upgrade notes
- Migrations 0011 and 0012 run on start (the `migrate` service in Docker Compose), as usual.
- **API:** a dependency nobody has decided on now has `status: "unverified"` instead of `"allowed"`. The
  `verdict` is unchanged. Clients that test `status == "allowed"` should test `status != "blocked"` or use
  `verdict`.
- With an offline OSV database (`SBOMINATOR_OSV_SOURCE=local`), run `osv-sync` (or `osv-import`) once so known
  vulnerabilities get their CVSS score. With OSV.dev this happens on the next scan.

### Added
- **SBOM history.** Every SBOM sent to `/sbom` keeps the result per dependency as it was (status, reason,
  vulnerabilities), and where it came from: optional `ref` (branch or tag), `commit` and `pipeline_url`
  parameters, which the CI examples now fill in. The project page lists branch and commit per SBOM and links
  to a page per SBOM with every dependency at the time and what was added, removed or changed status since
  the SBOM before of the same branch. In the API: `GET /api/v1/submissions?project=<path>` and
  `GET /api/v1/submissions/<id>`. Migration 0012.
- `SBOMINATOR_HISTORY_RETENTION_DAYS`: forget the per-dependency history after that many days (the summary
  stays). Empty, the default, keeps everything. `/check` still stores nothing.
- **CVSS** for vulnerabilities: the base score is shown next to each vulnerability in the UI (hover for the
  vector), and the API gives `cvss_score` and `cvss_vector` per vulnerability. It is the newest CVSS version in
  the OSV record (4.0 before 3.x before 2.0). Records from OSV.dev are now also refreshed when older than
  `SBOMINATOR_OSV_MAX_AGE_HOURS`.
- Optional `SBOMINATOR_BLOCK_ON_CVSS` (e.g. `9.0`): block versions with a vulnerability scoring this or higher.
  Off by default, like `SBOMINATOR_BLOCK_ON_SEVERITY`: vulnerabilities are only reported unless one is set.
- New **Rules** page: block or allow a namespace or a package (also one not seen yet) in one place, limit a
  package rule to versions (e.g. `<2.17.1`, `>=2.0.0|<2.17.1` or one version), and see and remove every
  namespace rule, package decision and version rule.
- Demo: Java projects with Maven and Gradle dependencies (among them Log4Shell, Spring4Shell and Text4Shell
  versions, and in-house `com.acme` libraries); the demo mirrors Maven vulnerability data as well.

### Documentation
- README: exact API calls with `curl` and the full answer explained, and complete CI jobs for GitHub Actions,
  GitLab CI and Jenkins (also in `examples/`), with how to build the SBOM with Maven, Gradle, npm or Syft.

### Changed
- **New status `unverified`**: a dependency nobody has decided on (no decision on the package or version, and
  no rule covers it) is shown as `unverified` instead of `allowed`, in the UI and the API (`/check`, `/sbom`,
  `/lookup`, and `/packages`, which also filters on it). It still passes. `allowed` now means someone allowed it.
- Dependencies: the type (maven, npm, ...) is a column of its own and packages are shown without `pkg:type/`,
  e.g. `org.jetbrains.kotlin/kotlin-stdlib`. Packages in the same namespace fold into one row. The list filters
  as you type, and can be filtered by type.

### Fixed
- The Dependencies list, its status filter, the Overview count and the package page showed a package's own
  status and ignored namespace rules, so blocking e.g. maven `ch` did not show on the packages under it (the
  CI verdict was already right).
- The demo's Nexus did not start on Apple silicon Macs (the image was Intel only and ran emulated).
  The demo now uses Nexus 3.99.2, which runs natively on ARM; it needs its EULA accepted, which you do by
  starting the demo with `DEMO_ACCEPT_NEXUS_EULA=true`.

## [0.9.1] - 2026-12-19

### Added
- The container image is published for both `linux/amd64` and `linux/arm64`, so it runs natively on
  Apple silicon Macs and ARM servers. Before, `docker compose up` on an ARM machine failed with
  "no matching manifest".

## [0.9.0] - 2026-12-19

Release candidate for 1.0: a written stability promise, upgrade and end-to-end tests in CI, a security
review and a load test. Several fixes were found by running the whole stack with Keycloak (HTTP and HTTPS),
Samba Active Directory and Nexus.

**Before upgrading from 0.4:** everyone has to sign in again once, and `POST /api/v1/sbom` now always needs
an API key (a signed-in browser can no longer submit). If you run the image alone behind your own proxy,
set `FORWARDED_ALLOW_IPS` to the proxy's address (see Security below).

### Added
- `docs/stability.md`: what is public and stays compatible from 1.0 (API v1, settings, command line,
  webhooks, image and Compose service names), and what is not.
- CI job "Upgrade": every release since 0.1.0 is installed, filled with data and upgraded to the current
  code; users, API keys, decisions and verdicts must survive (`scripts/upgrade_check.py`).
- End-to-end tests (`e2e/`, CI job "End-to-end") against real Keycloak, Samba Active Directory and Nexus.
- `demo/`: a complete demo on one machine with `docker compose up -d`: Keycloak with users and groups,
  Nexus mirroring the OSV data, and SBOMinator with demo projects.
- `SBOMINATOR_CA_BUNDLE`: internal CAs trusted for every outgoing connection (SSO, Keycloak, LDAP, the OSV
  mirror, webhooks and email), on top of the public ones.
- `scripts/loadtest.py`: a load test for the verdict API. Results before 1.0 are in
  [docs/architecture.md](docs/architecture.md#load-test-before-10).

### Security
From the security review before 1.0.
- `POST /api/v1/sbom` needs an API key. A browser session (for example a reporter's) could store SBOMs
  through the API before; it can still read.
- Changing a password (in the web interface or with `cli set-password`) ends that user's other sessions.
  Everyone has to sign in again once after upgrading.
- An SBOM whose declared size is over the limit is refused before the body is read.
- orjson is no longer used: its current release has open memory-safety advisories (PYSEC-2026-4403 to
  4406) with no fixed version. Responses use the standard library.
- The image only trusts `X-Forwarded-*` headers from `127.0.0.1` unless `FORWARDED_ALLOW_IPS` is set, so a
  client that reaches the container directly can't fake its address. The bundled compose setup is
  unchanged.
- `SECURITY.md` describes the security model.

### Fixed
- Certificates without an Authority Key Identifier (made by Samba and some internal CAs) were refused since
  Python 3.13 (`Missing Authority Key Identifier`). The chain, expiry and host name are still verified.
- `docker-compose.yml` set defaults for `SBOMINATOR_OSV_SOURCE`, `_OSV_DOWNLOAD_URL`, `_OSV_ENABLED`,
  `_LOCAL_LOGIN`, `_LDAP_USERNAME_ATTRIBUTE` and `_DEV_MODE`, so the same settings in `config.toml` were
  ignored. They are now empty unless set in `.env`.
- When single sign-on fails, the reason (for example a certificate error) is written to the log.

## [0.4.1] - 2026-12-19

Documentation only, no changes to the application.

### Changed
- The installation and local-testing guides are written for Linux: installing Docker Engine and the Compose
  plugin, opening the firewall, Python from the distribution's packages, and testing on a server over SSH.
- `docker-compose.test.yml` runs the tests on a copy of the folder, so no root-owned files are left behind.

## [0.4.0] - 2026-12-19

Notifications for owners, and a step-by-step installation guide.

**Upgrading (Docker Compose):** the database moved to its own file, `docker-compose.db.yml`. Add
`COMPOSE_FILE=docker-compose.yml:docker-compose.db.yml` to `.env` to keep using the database container (your
data stays in the same volume). See `deploy/compose.env.example`.

### Added
- Step-by-step installation guide, `docs/install.md`: quick start, internal or external database, HTTPS,
  settings, SSO, notifications, offline vulnerability data, CI pipelines, upgrades, backups and
  troubleshooting. `deploy/compose.env.example` is a ready `.env` to start from.
- `docs/local-testing.md`: trying SBOMinator on your own computer, trying a branch in Docker, and running the
  tests. `docker-compose.test.yml` runs the test suite with neither Python nor PostgreSQL installed.
- Docker Compose can use an external PostgreSQL: set `SBOMINATOR_DATABASE_URL` and leave out
  `docker-compose.db.yml`. `POSTGRES_SHARED_BUFFERS` and `POSTGRES_EFFECTIVE_CACHE_SIZE` size the internal one.
- Notifications for owners: new dependencies, projects that become blocked, new vulnerabilities in versions
  in use, decisions and (for shared channels) administration. They go to Slack, Microsoft Teams, email or a
  signed JSON webhook. Administrators set up shared channels on the Admin page, with filters by project path
  and severity and an optional digest. Owners can turn on email for themselves on the Account page.
  Delivery runs in the worker, with batching and retries. Migration 0010.

## [0.3.0] - 2026-12-19

Single sign-on with roles from groups (Keycloak, Active Directory, Entra ID), a separate administrator
right, a root account, and an optional config file.

**Upgrading from 0.1.0:** migration 0009 makes every existing owner an administrator, so nothing changes until you
want it to. Existing installs get no root account (it is only created when there are no users); an
existing administrator plays that part.

### Added
- Single sign-on with OpenID Connect (Keycloak, Entra ID, Okta, ...): PKCE, verified ID tokens, SSO button
  on the sign-in page, and `SBOMINATOR_LOCAL_LOGIN=false` to turn passwords off.
- Group links on the Admin page: a group gets a role (reporter, owner or admin), and the highest role wins,
  as in GitLab.
- Group sync from Keycloak (Admin API) or Active Directory/LDAP (nested groups, disabled accounts), at
  sign-in and hourly in the worker. Users who leave every linked group are blocked until they are back.
  New CLI command `group-sync` and a **Sync now** button.
- A `root` account is created on first start (password from `SBOMINATOR_INITIAL_ROOT_PASSWORD` or set with
  `set-password root`). It needs no SSO group and can sign in even with local sign-in off. New commands `init` and
  `set-password`, and an Account page to change your password.
- Administrator right, separate from the role: administrators manage users, group links, keys and
  settings, and owners decide on dependencies.
- Optional config file `/etc/sbominator/config.toml` (`SBOMINATOR_CONFIG_FILE`) with tables per area, and
  secrets read from files in `/run/secrets` (`SBOMINATOR_SECRETS_DIR`). Environment variables still win.
  Empty variables now count as not set. See `config.example.toml`.

### Changed
- Image tags: `latest` now points at the newest release; builds of `main` are tagged `edge`.

## [0.1.0] - 2026-12-18

Namespace rules, vulnerability data (online and airgapped) and a much faster verdict path, with the API, UI and
worker running as separate services.

**Upgrading from 0.0.1:** database migrations run automatically. `POST /api/v1/sbom` now returns `job_id`
(registration happens right after the answer) instead of `submission_id`; set `SBOMINATOR_INGEST=inline` if a
client relies on the old behaviour. `docker-compose.yml` now has `api`, `web`, `worker`, `proxy` and
`migrate` instead of `app`.

### Added
- Namespace rules: allow or block everything under part of a purl path (e.g. maven `org.springframework`),
  including packages never seen before. The most specific rule wins; a package's own decision beats it.
- Namespaces view: a drill-down tree per ecosystem with new/blocked counts and rules per level.
- Namespace rules in policy export/import (`namespaces`).
- Mark a namespace as in-house in the Namespaces view; packages under it (also future ones) get origin
  "in-house". Included in export/import as `internal_namespaces`.
- Known vulnerabilities from OSV.dev per version: in API responses, on the overview, project and package pages.
  Optional automatic blocking with `SBOMINATOR_BLOCK_ON_SEVERITY`; `wait_for_vulnerabilities` on `/sbom`;
  `scan-vulns` CLI command.
- Offline vulnerability data for airgapped installations: `SBOMINATOR_OSV_SOURCE=local` matches versions against
  an imported copy of the OSV database. New CLI commands `osv-import` (zip files) and `osv-sync` (download and
  import, or `--download-only`). Import status on the Admin page. `osv-sync` can fetch from an internal mirror
  such as a Nexus raw proxy (`SBOMINATOR_OSV_DOWNLOAD_URL`, `--url`, basic auth or bearer token, custom CA).
- `osv-mirror --to <url>` copies the OSV database into a Nexus raw (hosted) repository from a machine with
  internet access, for internal servers to `osv-sync` from. Needs no database.
- `SBOMINATOR_OSV_TIMEOUT_SECONDS` (default 10) so a slow api.osv.dev does not hold up scans.
- Separate API, UI and worker processes: `create_api_app` / `create_web_app` factories and
  `python -m sbominator.worker`. Docker Compose now runs Caddy, api, web, worker, a migration step and a tuned
  Postgres. See docs/architecture.md.
- CI: CodeQL scanning, test coverage with a 90 % minimum.

### Changed
- Packages covered by a namespace rule are no longer shown as new.
- `POST /api/v1/sbom` answers with the verdict straight away and a worker registers the SBOM afterwards
  (`job_id` instead of `submission_id`). `SBOMINATOR_INGEST=inline` or `wait_for_vulnerabilities=true`
  keep the old behaviour. About 11x faster for 2,000 components.
- Faster verdicts: four queries per SBOM with array parameters, only the SBOM's versions loaded, work off
  the event loop, purl parsing cached, API key usage written at most every 5 minutes.

### Fixed
- Parallel API calls could exhaust the database connection pool.
- CLI commands leave no open database transaction behind.

## [0.0.1] - 2026-12-18

First release.

### Added
- API to receive CycloneDX (JSON/XML) and SPDX (JSON) SBOMs per project path (`POST /api/v1/sbom`) and to
  check an SBOM without storing anything (`POST /api/v1/check`).
- Unknown dependencies are allowed until blocked and highlighted as new until an owner reviews them.
- Allow/block per package, per exact version and per version range (ecosystem-aware, purl `vers` notation).
- Web UI with `owner` and `reporter` roles, filtering by project path, status, origin and "only new", and full history.
- Lookup, list, export and import API (`/api/v1/lookup`, `/api/v1/packages`, `/api/v1/policy`) and scoped API keys.
- Hardening: required secret key, secure sessions, security headers, sign-in throttling, SECURITY.md.
- Docker image published to `ghcr.io/m1su-consulting/sbominator`.
