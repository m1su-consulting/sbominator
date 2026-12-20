# SBOMinator – System architecture and API specification

*Svenska: [04-system-architecture.md](../../project/04-system-architecture.md)*

| | |
| --- | --- |
| Step | 4 of 9 (software architect) |
| Status | Approved by the ordering party, 2026-12-20 |
| Based on | [02 – Requirements](02-requirements.md), [03 – Solution architecture](03-solution-architecture.md) |
| Next | [05 – Test plan](05-test-plan.md) |

This document describes how SBOMinator is built inside. It covers its parts, its data, how a verdict is
reached, and its public interfaces. The reasons for each choice are in the
[architecture decision records](adr/README.md). The verdict path and its measurements are described in more
detail in [architecture.md](../architecture.md).

## 1. Parts

```mermaid
flowchart TB
    subgraph entry["Entry points (one image, ADR 0004)"]
        apiapp["API app<br/>sbominator/api"]
        webapp["Web UI app<br/>sbominator/web"]
        worker["Worker<br/>sbominator/worker.py"]
        cli["Command line<br/>sbominator/cli.py"]
    end
    subgraph services["Services (sbominator/services)"]
        sbom["sbom<br/>parse CycloneDX, SPDX"]
        evaluate["evaluate<br/>verdict, registration"]
        ranges["ranges<br/>version rules, precedence"]
        ns["namespaces<br/>namespace rules"]
        osv["osv, osv_local<br/>vulnerabilities"]
        ingest["ingest<br/>job queue"]
        history["history<br/>snapshots, diffs"]
        notify["notify<br/>notices"]
        oidc["oidc, groupsync<br/>sign-in, roles"]
        policy["policy<br/>export, import"]
    end
    core["models, db, config, security, deps"]
    db[("PostgreSQL")]

    apiapp --> sbom & evaluate & ingest & history & policy
    webapp --> evaluate & ns & ranges & history & notify & oidc & policy
    worker --> ingest & evaluate & osv & notify & oidc
    cli --> osv & oidc & policy
    services --> core --> db
```

| Part | Responsibility | Requirements |
| --- | --- | --- |
| API app | REST API under `/api/v1`: check, submit, lookup, packages, history, policy | FR-1–6, FR-15, FR-34 |
| Web UI app | Pages for every role, sign-in, CSRF, sessions | FR-10–33, FR-40–42 |
| Worker | Takes SBOM jobs, registers dependencies, looks up vulnerabilities, sends notices, syncs groups, prunes history | NFR-4, FR-6, FR-40, FR-50 |
| Command line | `init`, `create-user`, `set-password`, `create-api-key`, `group-sync`, `scan-vulns`, `osv-*` | FR-33, FR-51, FR-52 |
| `sbom` | Turns CycloneDX (JSON, XML) and SPDX (JSON) into a list of dependencies with package URLs | FR-1 |
| `evaluate` + `ranges` + `namespaces` | Decides each dependency's status by the precedence in [ADR 0006](adr/0006-decision-precedence.md) | FR-2, FR-3, FR-10–13 |
| `osv`, `osv_local` | Vulnerabilities from the OSV API or a local copy, CVSS, optional blocking | FR-50–53 |
| `notify` | Turns audit events into notices, groups them, retries delivery | FR-40–42 |
| `oidc`, `groupsync` | OIDC sign-in, group links, sync from Keycloak or LDAP, combinable roles ([ADR 0013](adr/0013-combinable-roles.md)) | FR-30–33, FR-35 |

## 2. Data

```mermaid
erDiagram
    PROJECT ||--o{ SBOM_SUBMISSION : "receives"
    SBOM_SUBMISSION ||--o{ SUBMISSION_DEPENDENCY : "snapshot"
    PROJECT ||--o{ PROJECT_DEPENDENCY : "uses now"
    PACKAGE ||--o{ PACKAGE_VERSION : "has"
    PACKAGE ||--o{ RANGE_RULE : "rules"
    PACKAGE_VERSION ||--o{ VERSION_VULNERABILITY : ""
    VULNERABILITY ||--o{ VERSION_VULNERABILITY : ""
    PACKAGE_VERSION ||--o{ PROJECT_DEPENDENCY : ""
    PACKAGE_VERSION ||--o{ SUBMISSION_DEPENDENCY : ""
    NAMESPACE_RULE }o..o{ PACKAGE : "covers by prefix"
    USER ||--o{ AUDIT_EVENT : "acts"
    GROUP_LINK }o..o{ USER : "gives role"
```

| Table | Holds |
| --- | --- |
| `packages`, `package_versions` | The register: each package (by package URL without version) and version, its decision and reason |
| `range_rules`, `namespace_rules`, `internal_namespaces` | Rules for version ranges and namespaces, and which namespaces are in-house |
| `projects`, `project_dependencies` | Projects by path, and what each uses now |
| `sbom_submissions`, `submission_dependencies` | Every submitted SBOM with branch, commit and pipeline, and each dependency's status at that time |
| `vulnerabilities`, `version_vulnerabilities`, `osv_affected`, `osv_imports` | OSV data, matched versions, and the local copy |
| `users`, `group_links`, `api_keys` | Accounts, group-to-role links, hashed API keys |
| `audit_events` | Every change: who, when, what, why |
| `ingest_jobs`, `notification_events`, `notification_rules` | Job queue, notices waiting to be sent, notice rules |

The schema changes only through numbered Alembic migrations (`migrations/versions`, 0001–0012 today). Each
release runs them on start, and the CI upgrade test installs every release since 0.1.0 and upgrades it to the
current code (NFR-13).

## 3. Reaching a verdict

1. The SBOM is parsed into package URLs. Unknown formats and broken files get a 4xx answer.
2. Four queries fetch the packages, their rules, the versions in the SBOM and their vulnerabilities.
3. Each dependency gets a status, a reason and a note by the precedence in [ADR 0006](adr/0006-decision-precedence.md).
4. The verdict is *blocked* if any dependency is blocked, otherwise *allowed*.
5. For `/sbom`, the parsed SBOM is queued, and the worker registers it afterwards ([ADR 0003](adr/0003-read-only-verdict-and-worker.md)).

The sequence and timings are in [architecture.md](../architecture.md#the-verdict-path).

## 4. Public interfaces

These are the interfaces others build on. They change only by the [stability promise](../stability.md): no
breaking change within a major version (NFR-15).

| Interface | Specification |
| --- | --- |
| REST API `/api/v1` | **[openapi.json](../../project/openapi.json)** (OpenAPI 3.1). It is generated from the code by `scripts/export_openapi.py`, and a test fails if it is out of date. It can also be browsed on a running system at `/docs`. |
| Settings | The settings table in the [README](../README.md#running) and [config.example.toml](../../../config.example.toml) ([ADR 0010](adr/0010-configuration.md)) |
| Command line | `python -m sbominator.cli --help` and [stability.md](../stability.md) |
| Webhook payloads | [notifications.md](../notifications.md#webhook-format) |
| Container image | `ghcr.io/m1su-consulting/sbominator:<version>` for amd64 and arm64 |

### REST API overview

| Method and path | Auth | What it does | Requirement |
| --- | --- | --- | --- |
| `POST /api/v1/check` | None (rate limited) or key | Verdict for an SBOM, stores nothing | FR-4 |
| `POST /api/v1/sbom?project=…` | API key | Verdict for a project's SBOM, queued for registration. Optional `ref`, `commit`, `pipeline_url`. | FR-2, FR-6, FR-23 |
| `GET /api/v1/lookup?purl=…` | Key or session | Status of one package version | FR-5 |
| `GET /api/v1/packages` | Key or session | Packages and their status, filterable | FR-20 |
| `GET /api/v1/submissions?project=…` | Key or session | A project's SBOM history | FR-23 |
| `GET /api/v1/submissions/{id}` | Key or session | One SBOM as it was, and what changed | FR-23 |
| `GET /api/v1/policy` | Key or session | Export of every decision | FR-15 |
| `POST /api/v1/policy` | Admin-scoped key | Import of decisions | FR-15 |

Every answer that judges dependencies has the same shape: `verdict`, counts, and per dependency its `purl`,
`status` (`allowed`, `blocked` or `unverified`), `reason`, `note`, whether it is `new`, and its
`vulnerabilities`.

## 5. Changes needed for 1.0.0

The requirements not yet met (02, section 5) need these changes. Each is described in its own record or below.

| Change | Requirements | Design |
| --- | --- | --- |
| Licences in the SBOM parser, a licence column per version, and approved-licence rules for all projects or per project path, on a Licences page for the license role | FR-60–66 | [ADR 0011](adr/0011-licence-policy.md) |
| Four combinable roles (security, license, read, admin) instead of owner, reporter and an admin flag. Migration of existing users | FR-30, FR-35 | [ADR 0013](adr/0013-combinable-roles.md) |
| Helm chart, tested in CI on kind | NFR-7, NFR-17 | [ADR 0012](adr/0012-kubernetes-helm-chart.md) |
| CI examples that let the build pass when SBOMinator can't be reached | NFR-6 | Each example treats a timeout, a connection error or a 5xx answer as a skipped check and prints a warning. Only `verdict: blocked` fails the job. |
| Metrics | NFR-14 | A `/metrics` endpoint in Prometheus format: request count and duration per route, verdicts by outcome, queue length, worker lag, notice failures. Served by the API only, and can be switched off. |
| Several API instances | NFR-5 | The sign-in throttle and the limit on anonymous checks are kept per process today. They move to a table in PostgreSQL, so every instance counts the same. Tested with two API containers behind the proxy. |
| SPDX tag-value | FR-1a | A second SPDX parser for the text form, producing the same dependencies. |
| Restore test | NFR-12 | A CI job that backs up a filled database, restores it into a new one and runs the upgrade test against it. |

## 6. Decisions by the ordering party

Decided on 2026-12-20:

- **Licence expressions (ADR 0011):** two licences are treated as two licences. Each licence in an expression must
  be approved, also with `OR`.
- **No package exceptions to the licence policy (FR-62),** and `unknown` is a licence that can be approved (FR-63).
- **Metrics:** Prometheus format is enough for monitoring.
- **Roles:** four roles that can be combined ([ADR 0013](adr/0013-combinable-roles.md)).
