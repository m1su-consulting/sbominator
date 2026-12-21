# SBOMinator – Code review

| | |
| --- | --- |
| Step | 7 of 9 (senior developer) |
| Status | Approved by the ordering party, 2026-12-20 |
| Builds on | [02 – Requirements](02-requirements.md), [03 – Solution architecture](03-solution-architecture.md), [04 – System architecture](04-system-architecture.md), [05 – Test plan](05-test-plan.md) |
| Reviewed version | `main` at 0.9.4 (commit 2d6e530), about 5,700 lines in `sbominator/` |
| Next | 08 – Operations handover |

*Svenska: [docs/project/07-code-review.md](../../project/07-code-review.md)*

The review answers three questions: does the code match the requirements and the architecture, is it good enough
for performance, and can it be maintained after 1.0? Findings that could be fixed straight away are fixed in a
separate PR ([#47](https://github.com/m1su-consulting/sbominator/pull/47)). The rest are planned for the 1.0 work
below.

## 1. Summary

The code is in good shape. The fast path (verdict) does what the architecture promises: it only reads, with four
queries whatever the SBOM size, and registration happens in a queue that works with several workers. Tests cover
more than 90 %, and CI runs the migration check, an upgrade test from every earlier version and e2e against
Keycloak, Samba AD and Nexus.

What needed fixing was a missing index that made every registration slower the more projects there are, periodic
jobs that ran in every worker at once, and a case where an incomplete answer from OSV could mean "no
vulnerabilities". All three are fixed in #47. The biggest maintainability issue is that the web UI is one file of
1,169 lines; it is split up when the roles are rebuilt (FR-30), since every page gets new permission checks then
anyway.

## 2. Method

- Reading the core modules: `services/evaluate.py` (verdict and registration), `services/ingest.py` and
  `worker.py` (the queue), `api/routes.py`, `deps.py` (sign-in and keys), `services/namespaces.py`,
  `services/osv.py`, `throttle.py`, `models.py` and the migrations.
- Static analysis with `ruff` (errors, bug patterns, complexity) and `mypy`.
- Comparison with the requirements in 02, the decisions in ADR 0001–0013 and the traceability in 05.
- Query plans: every query on the fast path and in registration checked against the indexes.

## 3. Conformance with requirements and architecture

| Area | Requirement / ADR | Assessment |
| --- | --- | --- |
| Fast verdict, /check stores nothing | FR-2, FR-4, NFR-1, ADR 0004 | Met. `check()` only reads; `/sbom` adds one queue row and answers. |
| Registration exactly once | FR-6, ADR 0004 | Met. The job is deleted in the same transaction as the registration. |
| Several workers | ADR 0004, NFR-5 | Met for the queue and notifications (`SKIP LOCKED`). Periodic jobs fixed in #47 (K-2). |
| Decision order | ADR 0006 | Met for what exists. The licence rule goes in its place when FR-60–66 are built. |
| Unknown dependency allowed but flagged | FR-3 | Met (status `unverified`). |
| Fail open in CI | NFR-6 | Met in the CI examples, tested in `test_ci_examples`. |
| Several API instances | NFR-5 | Met in the code: the limits are counted in the database (K-6). |
| Roles | FR-30, FR-35, ADR 0013 | Not built. The code still has `owner`/`reporter` plus `is_admin` (K-9). |
| Licence policy | FR-60–66, ADR 0011 | Not built. |
| No secrets in logs | NFR-11 | The test `test_logs_hold_no_secrets` found a leak: httpx logged the whole webhook URL (a secret for Slack and Teams) at INFO in the worker. Fixed: httpx logs warnings only. |

No code goes against a decision in the ADRs. The gaps are the ones already listed in 05, section 4.

## 4. Findings

Severity: **High** affects performance or correctness in normal operation, **Medium** at larger volume or for
maintenance, **Low** are improvements.

| No | Finding | Severity | Action |
| --- | --- | --- | --- |
| K-1 | `project_dependencies.last_submission_id` had no index. Every registered SBOM and the vulnerability scan looked rows up by that column: a full table scan that grows with the number of projects. | High | Fixed in #47 (migration 0013). |
| K-2 | OSV refresh, group sync and clean-up ran in every worker. With three workers, three group syncs hit AD at once. | Medium | Fixed in #47: Postgres advisory lock, one job at a time. |
| K-3 | If OSV answered with fewer results than queries, the missing packages were marked as checked with no vulnerabilities. | Medium | Fixed in #47: the answer must be complete, otherwise it is retried later. |
| K-4 | Non-multipart uploads copied the whole body for every chunk (`bytes +=`), quadratic time for large SBOMs. | Low | Fixed in #47 (`bytearray`). |
| K-5 | No lint in CI. | Medium | Fixed in #47: `ruff` (errors, bug patterns, complexity at most 17). |
| K-6 | Sign-in throttling and the anonymous /check limit live in process memory. With two API instances the limit doubles. | High for NFR-5 | Fixed: the counters live in the unlogged table `rate_limits` (sliding window), tested with two instances and another process. |
| K-7 | `GET /api/v1/packages` with `status=allowed` or `blocked` loads every unreviewed package under a namespace rule into Python to work out its status. Slow with many packages. | Medium | Fixed: `effective_status_clause` works out the status in SQL, most specific rule first. |
| K-8 | `web/routes.py` has 1,169 lines and about 100 functions. Hard to find and change things. | Medium | Fixed: split into `web/auth.py`, `projects.py`, `packages.py`, `rules.py`, `admin.py` and `common.py`. |
| K-9 | Permissions are checked in several ways (`Role.owner`, `is_admin`). ADR 0013 needs a set of roles. | Medium | Fixed: `require(role)` in `deps.py`, used by every page through the `Security`, `License` and `Admin` types. |
| K-10 | The periodic OSV refresh loads every version due for a check at once. The first time OSV is turned on in a large database this uses a lot of memory. | Low | Fixed: versions are read and checked 1,000 at a time. |
| K-11 | Jobs that failed five times stay in the queue and only show in the statistics. | Low | Fixed: the admin page shows them and can run them again or drop them; the metric `sbominator_ingest_failed_jobs` counts them. |
| K-12 | `mypy` reports 74 errors. Most are typing noise (SQLAlchemy, pydantic); none turned out to be bugs. | Low | After 1.0: type checking in CI, new modules first. |
| K-13 | Namespace rules are matched linearly per dependency. Rules are cached per call, so it is fast with hundreds of rules. | Low | Accepted. |

## 5. What is good and should stay

- The fast path only reads and uses `= ANY(array)`, so the number of queries does not depend on the SBOM size.
- The PostgreSQL queue with `SKIP LOCKED` and `LISTEN/NOTIFY` needs no extra service and survives restarts.
- `alembic check`, the upgrade test and the e2e test in CI catch the errors that cost most in operation.
- Settings in one place (`config.py`) with a clear order: environment variable, secret file, `config.toml`, default.
- The code comments explain *why*, not *what*.

## 6. Rules for the 1.0 work

The review gives some rules for the code built for 1.0:

1. Every column that is searched or filtered on gets an index in the same migration.
2. Periodic jobs in the worker take a lock with `only_one()`.
3. Status is worked out in SQL when a list is filtered, never by loading every row.
4. New web code goes in the new module for its area, not in `web/routes.py`.
5. Permissions are checked only with `require(role)`.
6. `ruff` must be green; no function above complexity 17.
