# Administrator guide

*Svenska: [admin-guide.md](../admin-guide.md)*

For the people with the **admin** role, who run SBOMinator: users and groups, API keys, notifications,
vulnerability data and the health of the system. The admin role makes no decisions on dependencies or licences;
that is the security and license roles' work, described in the [user guide](user-guide.md).

Installing, configuring, upgrading and backing up are in [install.md](install.md). This guide covers what you do
once the system runs, mostly on the **Admin** page.

> **From 0.9.** Before 1.0 the roles were called `owner` and `reporter`, and administrator was a separate flag.
> The upgrade turns owners into security, reporters into read and administrators into admin, so everyone keeps
> the same rights. The old names work in group links and on the command line until 2.0.

## 1. Getting in the first time

The `root` account is created on the first start. It has every role, needs no group, and can always sign in with
its password, also when password sign-in is turned off (unless `SBOMINATOR_ROOT_LOGIN=false`). Give it a password if none was set:

```sh
docker compose exec api python -m sbominator.cli set-password root     # single server
kubectl exec deploy/sbominator-api -- python -m sbominator.cli set-password root   # Kubernetes
```

Use `root` to set up single sign-on and group links, then sign in as yourself. When sign-in goes straight to
SSO (`SBOMINATOR_SSO_AUTO_REDIRECT`), root signs in at `/login/local`. Keep its password in your password
vault.

## 2. Users and roles

![Admin, the Users tab: adding users with roles and changing their roles. The other tabs: single sign-on and group links, API keys, Verdict, notifications, vulnerability data, processing, export and import](../images/admin.png)

### With single sign-on

People's roles come from their groups in Keycloak, Active Directory or another OpenID Connect provider. Under
**Admin → Single sign-on and group links**, link a group to a role, for example:

| Group | Role |
| --- | --- |
| `sec-appsec` | security |
| `arch-licensing` | license |
| `dev-all` | read |
| `ops-sbominator` | admin |

A person in several linked groups gets all their roles. A person in no linked group cannot sign in.

With group sync turned on (Keycloak or LDAP/AD, see [sso.md](sso.md)), roles are updated in the background, and
people who leave every linked group, or are disabled in the directory, are blocked and signed out. **Sync now**
runs it at once. Without sync, roles are updated at each sign-in.

### Local users

Without single sign-on, add people under **Admin → Users** and tick their roles. Change roles in the
**Users** list; for SSO users they follow their groups. You cannot remove your own admin role, and `root` always
has every role. **Deactivate** stops a person from signing in. People change their own password under **Account**; reset a forgotten one with
`python -m sbominator.cli set-password <user>`.

## 3. API keys for builds

Builds send SBOMs with an API key.

1. Under **Admin → API keys**, give it a name that says which build or team uses it.
2. The key is shown **once**. Put it in the CI system's secret store, for example as `SBOMINATOR_API_KEY`.
3. The list shows when each key was last used. **Revoke** a key that has leaked or is no longer used; builds using
   it get `401` at once.

An *admin-scoped* key can also import decisions through the API. Give those out sparingly.

`/api/v1/check` needs no key by default, so developers can check from their own machines. It is limited to 60
calls a minute per address (`SBOMINATOR_ANONYMOUS_CHECK_PER_MINUTE`). Turn on
`SBOMINATOR_CHECK_REQUIRES_KEY=true` if the system can be reached from the internet.

## 4. Notifications

Under **Admin → Notifications**, add a rule per channel: Slack, Microsoft Teams, email or a signed webhook. A rule
chooses which events it sends and can be limited to a project path, such as `acme/payments/`. Events can be
sent at once or collected into a digest. **Test** sends a test message, **Pause** stops a rule for a while.

Notices only ever go to the roles they concern: security events to security, licence events to license.
Each person can also turn on email to themselves under **Account**. Email needs SMTP settings, see
[notifications.md](notifications.md).

## 5. Vulnerability data

**Admin → Vulnerability data** shows where the data comes from and whether blocking is on.

- **OSV.dev** (default) needs internet access from the server.
- **Local** (`SBOMINATOR_OSV_SOURCE=local`) works offline. A separate machine with internet downloads OSV data and
  uploads it to Nexus or Artifactory; the worker fetches it from there every six hours and imports only what changed.
  The page shows the number of records per ecosystem, when they were imported, when the worker last asked and
  what the answer was, and warns when nothing has been imported. **Sync now** has a worker ask within a minute.
  See [vulnerability-data.md](vulnerability-data.md).

Blocking on vulnerabilities is off by default. Turn it on with the switch under **Admin → Verdict**, and choose
from which severity or CVSS score, only if your organisation wants SBOMinator, rather than the build system, to stop
builds for vulnerabilities. The change applies on every instance within a few seconds, without a restart, and goes
into the audit log. If `SBOMINATOR_BLOCK_ON_SEVERITY` or `SBOMINATOR_BLOCK_ON_CVSS` is set in the environment or in
`config.toml`, that value applies and the field on the page is locked.

## 6. The licence policy

![Admin, the Verdict tab: switches for the licence policy and for blocking on vulnerabilities](../images/admin-verdict.png)

Licences are always read and shown. The policy that stops builds for licences that are not approved is off by
default, and is turned on with the switch under **Admin → Verdict** (or locked with `SBOMINATOR_LICENCE_POLICY`). Turning it on blocks every build whose licences nobody has approved, so
agree with the license role first, and let them approve the licences in use on the **Licences** page before you
turn it on. The page shows which projects would be blocked, and with the policy on which ones are.

Licence rules are part of the policy export and import (`GET`/`POST /api/v1/policy`, or **Admin → Export and import**), so
they can be moved between installations. Developers checking an SBOM locally with `/check` can pass
`?project=<path>` to get the project's licence rules; without it only rules for all projects apply.

## 7. Watching the system

| What | Where |
| --- | --- |
| Is it up? | `GET /healthz` on the API and the web interface answers `{"ok": true, "version": "…"}` |
| Queue of received SBOMs | **Admin → Processing**: received, waiting and failed jobs. A failed job has given up after 5 attempts; the worker log says why |
| Group sync, vulnerability data, notifications | Their sections on **Admin** show the last run and any error |
| Metrics | `/metrics` on the API, in Prometheus format (see below) |
| Logs | `docker compose logs -f api web worker`, or `kubectl logs` |

Builds pass when SBOMinator cannot be reached (the CI examples treat it as a skipped check), so an outage does
not stop development, but builds go unchecked while it lasts. Alert on `/healthz`.

### Metrics

The API has `/metrics` in Prometheus format. It can't be reached through Caddy from outside, only directly on
`api:8000` inside the network, so let Prometheus scrape the container or pod. Set `SBOMINATOR_METRICS_TOKEN` to
require a bearer token, or `SBOMINATOR_METRICS_ENABLED=false` to turn it off.

| Metric | What |
| --- | --- |
| `sbominator_http_requests_total{method,route,status}` | API calls |
| `sbominator_http_request_duration_seconds{route}` | Response times (histogram), e.g. p99 for `/api/v1/sbom` |
| `sbominator_verdicts_total{endpoint,verdict}` | Verdicts from `/check` and `/sbom`, `allowed` or `blocked` |
| `sbominator_ingest_queue_jobs`, `sbominator_ingest_queue_oldest_seconds` | SBOMs waiting for a worker, and how long the oldest has waited |
| `sbominator_ingest_failed_jobs` | SBOMs that gave up after 5 attempts |
| `sbominator_vulnerability_data_age_seconds` | Age of the vulnerability data |
| `sbominator_group_sync_last_success_timestamp_seconds` | When group sync last updated a user |
| `sbominator_notification_rules_failing` | Notification rules whose last delivery failed |
| `sbominator_database_up` | 0 if the database didn't answer when Prometheus scraped |

Alert thresholds are in the [operations handover](project/08-handover.md#alerts).

## 8. Moving and keeping decisions

**Admin → Export and import** downloads every decision as a JSON file, and imports one. Use it to move
decisions between installations, to keep them in git, or as an extra backup. An import creates or updates what it
lists and leaves everything else unchanged.

Backups of the whole database, restore, and upgrades are in [install.md](install.md), parts 9 and 10.

## 9. When something is wrong

Start with the logs and the **Admin** page, then the troubleshooting table in
[install.md, part 12](install.md#12-troubleshooting). Report bugs with the *Bug report* form on GitHub, and
security problems privately as [SECURITY.md](../../SECURITY.md) says.
