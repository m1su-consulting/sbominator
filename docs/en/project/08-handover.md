# SBOMinator – Handover to operations

| | |
| --- | --- |
| Step | 8 of 9 (operations and maintenance) |
| Status | Approved by the ordering party, 2026-12-20 |
| Builds on | [02 – Requirements](02-requirements.md), [03 – Solution architecture](03-solution-architecture.md), [07 – Code review](07-code-review.md), [installation guide](../install.md), [administrator guide](../admin-guide.md) |
| Next | 09 – Acceptance |

*Svenska: [docs/project/08-handover.md](../../project/08-handover.md)*

This document is what operations needs: what runs and where, what is done regularly, what is monitored and what to
do when something goes wrong. Step-by-step installation is in the [installation guide](../install.md); this covers
what comes after installation. Things built for 1.0 are marked *(1.0)*.

## 1. Runtime environments

### Parts

| Part | Job | State | Count |
| --- | --- | --- | --- |
| `api` | Answers the builds: `/api/v1/sbom`, `/check`, `/lookup` | None | 1 or more (Kubernetes: 2 or more for NFR-5) |
| `web` | The web UI and sign-in | None (the session is a signed cookie) | 1 or more |
| `worker` | Registers SBOMs from the queue, fetches vulnerability data, syncs groups, sends notifications, cleans up | None | 1 or more. Periodic jobs run in one worker at a time. |
| `migrate` | Updates the database and creates the root account, then exits | None | Runs at every start and upgrade |
| PostgreSQL | All data: decisions, registry, history, queue, notifications | **Everything** | 1 (version 16 is tested) |
| Reverse proxy | HTTPS | Certificates | Caddy on a server, ingress in Kubernetes |

Everything that needs backing up is in PostgreSQL. Settings and secrets live outside the database and are backed up
separately.

### Single Linux server

The Docker Compose files in the repository, as in the [installation guide](../install.md). The database is either
the bundled one (`docker-compose.db.yml`) or the organisation's own.

### Kubernetes

The Helm chart in `deploy/helm/sbominator` ([ADR 0012](adr/0012-kubernetes-helm-chart.md)): Deployments for api,
web and worker, the migration as a pre-install and pre-upgrade Job, Services and an Ingress. The chart has no
database; it uses an existing PostgreSQL. Secrets come from existing Kubernetes Secrets.
Installing and upgrading: [installation guide, part 14](../install.md#14-kubernetes-with-helm). Example values:
`deploy/helm/sbominator/values.example.yaml`.

### Size

The design target in the requirements is 2,000 projects, 50,000 packages, 500,000 versions and 20,000 SBOMs a day.

| Installation | Server / replicas | Database |
| --- | --- | --- |
| Small (up to 200 projects) | 2 vCPU, 4 GB memory, 1 api and 1 worker process | 20 GB disk |
| Design target | 4 vCPU, 8 GB memory, `API_WORKERS=4`, 2 workers. Kubernetes: 2 api, 1 web, 2 worker. | 4 vCPU, 8 GB memory, 110 GB disk |

Measured in the load test: one api container with four processes handles about 137 SBOMs a second with 200
components (p99 220 ms) on an empty database. Against a design-size database it handles 75–85 SBOMs a second with
300 components (p99 under 400 ms), and one worker registers about 3,400 dependencies a second
([installation guide, part 11](../install.md#11-capacity-and-scaling)). The design target averages under one SBOM a
second, so the margin is large.

What grows is the history: every SBOM stores one row per dependency. At the design target that is in the order of
1 GB a day. So set `SBOMINATOR_HISTORY_RETENTION_DAYS` (for example 90) unless the history should be kept forever.
The summary of each SBOM is kept regardless. Measured: about 200 bytes per dependency and SBOM, so 1.2 GB a day
with 300 dependencies per SBOM.

### Network

| From | To | Port | When |
| --- | --- | --- | --- |
| Build servers and browsers | Proxy or ingress | 443 | Always |
| api, web, worker | PostgreSQL | 5432 | Always |
| web | The OIDC issuer (Keycloak, Entra ID) | 443 | With single sign-on |
| worker | Keycloak admin API or AD (LDAPS) | 443 / 636 | With group sync |
| worker | `api.osv.dev`, or the internal mirror (Nexus, Artifactory) | 443 | With vulnerability data |
| worker | SMTP, webhook, Slack and Teams addresses | 587 / 443 | With notifications |
| The machine with internet | `osv-vulnerabilities.storage.googleapis.com` and the internal mirror | 443 | With a mirror for environments without internet |

## 2. Operating routines

| Routine | How often | How |
| --- | --- | --- |
| Look at the **Admin** page | Daily, or when an alert fires | The queue, vulnerability data, group sync and notifications should show no errors. |
| Backup | Every night, kept 30 days | `pg_dump -Fc` (see the [installation guide, part 10](../install.md#10-backup-and-restore)), or the database platform's own backups. In Kubernetes: the chart's CronJob (`backup.enabled`) with `pg_dump` to a volume, see [part 14](../install.md#14-kubernetes-with-helm). Copy `.env`, `config/` and the secret files to the same safe place. |
| Test restore | Every quarter and after every major version | Restore last night's copy into an empty installation and check that decisions and projects are there. Must take under 4 hours (RTO). The CI job *Restore* does the same automatically on every database schema change and every week. |
| Upgrade | When a release comes out | Read the release notes, back up, change the version, start. `migrate` updates the database. Versions can be skipped. See [stability.md](../stability.md) for what may change. |
| Vulnerability data without internet | Every night | `osv-download` on the machine with internet and `osv-upload` to the mirror; the worker on the servers fetches what changed by itself, every six hours ([vulnerability-data.md](../vulnerability-data.md)). |
| Rotate secrets | Per the organisation's rules, and when someone with access leaves | `SBOMINATOR_SECRET_KEY` (signs everyone out), the database password, the OIDC client secret, the LDAP password, the SMTP password. Change the secret file or `.env` and restart. |
| API keys | When a pipeline or person leaves, otherwise yearly | Revoke and create new ones under **Admin → API keys**. The page shows when each key was last used. |
| Failed jobs | Weekly | See section 4, "The queue grows or jobs fail". |

## 3. Monitoring

### What exists today

- **Health check:** `GET /healthz` on api and web answers `{"ok": true, "version": "..."}`. Use it in the load
  balancer and as the liveness probe. It does not check the database.
- **Logs:** every container logs to stdout. Errors are logged with stack traces; secrets are never logged (NFR-11).
- **The Admin page:** the queue, vulnerability data, last group sync and notification rules with errors.
- **The database:** the queries below give the figures the alerts need.

```sql
-- The queue: pending, failed and the oldest job
SELECT count(*) FILTER (WHERE attempts < 5) AS pending,
       count(*) FILTER (WHERE attempts >= 5) AS failed,
       min(received_at) FILTER (WHERE attempts < 5) AS oldest
FROM ingest_jobs;

-- Vulnerability data: when a version was last checked
SELECT max(vulns_checked_at) FROM package_versions;
```

### Metrics

Prometheus metrics on the API's `/metrics` (NFR-14); the list is in the
[administrator's guide](../admin-guide.md#metrics). The alerts below as PromQL:

```
histogram_quantile(0.99, sum by (le) (rate(sbominator_http_request_duration_seconds_bucket{route="/api/v1/sbom"}[10m]))) > 0.5
sbominator_ingest_queue_oldest_seconds > 900
sbominator_ingest_failed_jobs > 0
sbominator_vulnerability_data_age_seconds > 172800
time() - sbominator_group_sync_last_success_timestamp_seconds > 3 * <sync interval in seconds>
sbominator_database_up == 0
```

### Alerts

| Alert | Threshold | Severity | Means |
| --- | --- | --- | --- |
| `/healthz` does not answer | 3 attempts in a row | Critical | The API is down. Builds pass, so nothing is stopped, but nothing is checked either. |
| `/sbom` response time | p99 over 500 ms for 10 minutes | Warning | NFR-1 is not met. See section 4. |
| The queue grows | Oldest job older than 15 minutes | Warning | New dependencies don't show in the UI. The verdict is not affected. |
| Failed jobs | More than 0 | Warning | An SBOM has not been registered. |
| Vulnerability data | Older than 48 hours | Warning | New vulnerabilities don't show. |
| Group sync | No successful sync in 3 intervals | Warning | Roles and blocks don't follow the directory. |
| Database disk | Over 80 % | Warning | Set or lower the history retention, or grow the disk. |
| Backup | No new copy in 26 hours | Critical | RPO 24 hours is not met. |

## 4. Troubleshooting

Always start with the logs: `docker compose logs -f <part>` or `kubectl logs deploy/<part>`. Common installation
errors are in the [installation guide, part 12](../install.md#12-troubleshooting).

### The database is down

- **Seen as:** `/sbom` and `/check` answer 5xx, the web UI shows errors.
- **Effect:** builds using the CI examples pass, and the log says the check was skipped (NFR-6).
- **Do:** start the database. api, web and worker reconnect by themselves. Jobs in the queue stay. If the database
  must be restored, follow the routine in section 2.

### Answers are slow

- Check the CPU on api and the database. More api processes (`API_WORKERS`) or replicas help if api is saturated.
- Check that `migrate` finished (`docker compose ps`): a missing index makes the queries slow.
- Very large SBOMs (thousands of components) take longer. The limit is set with `SBOMINATOR_MAX_SBOM_BYTES`.

### The queue grows or jobs fail

- **Seen as:** new dependencies don't show in the UI, and Admin shows pending or failed jobs.
- **Do:** check that worker runs (`docker compose logs worker`). Start more workers if the queue is just long.
- A job is tried five times with a growing pause. The error is in `ingest_jobs.last_error`. Once the cause is
  fixed, run the jobs again:

  ```sql
  UPDATE ingest_jobs SET attempts = 0, run_after = now() WHERE attempts >= 5;
  ```

### Single sign-on does not work

- **Seen as:** "The sign-in service could not be reached", or everyone is sent back to the sign-in page.
- **Do:** `docker compose logs web` gives the cause (certificate, wrong address, wrong client secret). See
  [sso.md](../sso.md).
- **Getting in meanwhile:** the root account signs in with a password even when local sign-in is off
  (`SBOMINATOR_ROOT_LOGIN`, on by default). Builds are not affected; they use API keys.

### Group sync has stopped

- **Seen as:** Admin shows an old "Last sync", and the log says "Group sync stopped".
- **Effect:** users keep their roles. Nobody is blocked or gets new roles until the sync works again.
- **Do:** check that the worker reaches Keycloak or AD, and that the bind password has not expired.

### Vulnerability data is not updated

- **Seen as:** the vulnerability data age alert, or "OSV lookup failed" in the worker log.
- **Effect:** the verdict is not affected (vulnerabilities only block if that is turned on). New vulnerabilities
  don't show.
- **Do:** check that `api.osv.dev` or the mirror can be reached. If there is no internet or OSV is down for long,
  switch to the mirror (`SBOMINATOR_OSV_SOURCE=local`, see [vulnerability-data.md](../vulnerability-data.md)).

### Notifications don't arrive

- **Seen as:** under **Admin → Notifications** the rule shows the number of failed attempts and the last error.
- **Do:** check the SMTP settings, or that the webhook address can be reached from the worker. A failing rule is
  retried with a growing pause, at most an hour. Events are removed after `SBOMINATOR_NOTIFICATION_RETENTION_DAYS`
  (30 days).
