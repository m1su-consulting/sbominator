# SBOMinator – Test report for 1.0.0

| | |
| --- | --- |
| Step | Input to step 9 (acceptance) |
| Status | Draft: the manual tests remain |
| Builds on | [05 – Test plan](05-test-plan.md), [02 – Requirements](02-requirements.md) |
| Version tested | 1.0.0-rc3, commit `bc5d97e` (tag `v1.0.0-rc3`, 2026-12-31) |

*Svenska: [docs/project/test-report-1.0.0.md](../../project/test-report-1.0.0.md)*

The report collects the results of the test plan for the acceptance. It is completed with the manual tests
(section 4) before the ordering party decides. If anything changes after rc3, the new version is tested the same
way and the report is updated.

## 1. Summary

| Area | Result |
| --- | --- |
| Automated tests | 315 passed, 0 failed. Coverage 94 % (requirement: at least 90 %) |
| CI on the tested commit | Every job green (section 2) |
| Must requirements | All met and verified, except those waiting for manual tests (section 4) |
| Should requirements | Met, except FR-1a and NFR-16, which the ordering party moved to after 1.0 |
| Load test | Within the requirements with a wide margin (section 3) |
| Open bugs | None (section 5) |
| Remaining | Install on a clean server and in Kubernetes, install without internet, timed restore |

## 2. Automated tests

Every job ran on commit `bc5d97e`, which is `v1.0.0-rc3`:

| Job | What it shows | Result |
| --- | --- | --- |
| [CI](https://github.com/m1su-consulting/sbominator/actions/runs/52970589624) | Unit and integration (315 tests), coverage, `alembic check`, the API specification, ruff, licence check of dependencies | Green |
| [Upgrade](https://github.com/m1su-consulting/sbominator/actions/runs/52970589531) | Installations from every release since 0.1.0 are upgraded and keep users, keys, decisions and history | Green |
| [End-to-end](https://github.com/m1su-consulting/sbominator/actions/runs/52970589580) | The whole stack with real Keycloak, Samba AD and Nexus | Green |
| [Helm](https://github.com/m1su-consulting/sbominator/actions/runs/52970589573) | The chart on kind: install, `helm test`, an API pod removed under load without errors, restore of the backup, upgrade | Green |
| [Restore](https://github.com/m1su-consulting/sbominator/actions/runs/52970589611) | `pg_dump` and `pg_restore` into an empty database, then `alembic check` and the upgrade check's verification | Green |
| [Docker image](https://github.com/m1su-consulting/sbominator/actions/runs/52970804129) | The image is built for amd64 and arm64, starts and answers. Published as `1.0.0-rc3` (`sha256:feb73e3b…`) | Green |
| [CodeQL](https://github.com/m1su-consulting/sbominator/actions/runs/52970589666) | Code scanning, with accepted findings in `.github/codeql/accepted-alerts.toml` | Green |

Traceability requirement by requirement is in [the test plan, section 4](05-test-plan.md#4-traceability). There
every Must requirement is *Covered* or *Automated*, except the manual parts below. FR-68 to FR-70 (accepted
vulnerabilities, a reason for every decision, and how the CI examples treat branches) were added after rc2 and are
covered by their own tests.

## 3. Load test (NFR-1 to NFR-3)

Run 2026-12-31 on commit `984f4fe`, which has the same verdict code as rc3. The database was filled to the design
target with `scripts/fill_design_size.py`: 2,000 projects, 50,000 packages, 500,000 versions and 4.4 million
history rows, 924 MB in all. Everything ran on one server with 4 vCPU and 16 GB: PostgreSQL 16, the API with 4
processes, and one worker. 10 parallel clients, 300 dependencies per SBOM, 60 seconds per measurement.

| Call | Calls per second | p50 | p95 | p99 | Max | Errors |
| --- | --- | --- | --- | --- | --- | --- |
| `POST /api/v1/check` | 165 | 48 ms | 109 ms | 134 ms | 323 ms | 0 |
| `POST /api/v1/sbom` | 100 | 81 ms | 212 ms | 278 ms | 471 ms | 0 |

The requirements are p99 under 500 ms at 300 dependencies (NFR-1), and a throughput that handles the design target
of 20,000 SBOMs a day, under one a second on average (NFR-2 and NFR-3). Both are met with a wide margin. The
measurement on rc2 on 2026-12-21 (install guide, part 11) gave lower figures, 85 and 75 calls a second, on a server
with shared vCPUs. The difference comes from the server, not the code.

## 4. Manual tests

The test plan's section 5. Each row is filled in by whoever runs the test.

| No | Test | Requirement | Date | Version | Run by | Result |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Install on a clean Linux server following [install.md](../install.md), with the bundled and with an external database | NFR-17 | | 1.0.0-rc3 | | Remaining |
| 2 | Install in Kubernetes (kind or k3s) with an external PostgreSQL, following the Helm instructions | NFR-17 | | 1.0.0-rc3 | | Remaining. Covered automatically by the Helm job |
| 3 | Install without internet, with the image and OSV data from an internal registry and Nexus | NFR-9 | | 1.0.0-rc3 | | Remaining. Covered automatically by the end-to-end job via Nexus |
| 4 | Restore drill: the night's backup, delete the database, restore and time it. Target under 4 h | NFR-12 | | 1.0.0-rc3 | | Remaining. Covered automatically by the Restore and Helm jobs |
| 5 | SSO against the organisation's own Keycloak or AD | FR-31, FR-32 | | 1.0.0-rc3 | | Optional. Covered automatically by the end-to-end job |

The ordering party may accept the automated tests for nos 2, 3 and 5 and run only nos 1 and 4 by hand.

## 5. Bugs

There are no open bugs on GitHub (2026-12-31). Bugs found and fixed during the release-candidate period, each with
a test that fails without the fix:

- Signing out after SSO did nothing in the browser, because CSP stopped the redirect to the identity provider (PR 69).
- Old CSS and JavaScript stayed in the browser's cache after an upgrade (PR 65).
- Users recreated in Keycloak or AD couldn't sign in with SSO (PR 64).
- The CI examples' scripts sent every pipeline that wasn't a merge request to `/sbom`, not just the default branch's (PR 74).

## 6. Known gaps the ordering party accepted

| Requirement | Gap | Decision |
| --- | --- | --- |
| FR-1a | SPDX tag-value isn't read, only SPDX JSON and CycloneDX | Out of 1.0 (ordering party 2026-12-20) |
| NFR-16 | Accessibility isn't verified | After 1.0, as a feature request (ordering party 2026-12-20) |
