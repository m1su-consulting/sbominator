# SBOMinator – Documentation

*Svenska: [06-documentation.md](../../project/06-documentation.md)*

| | |
| --- | --- |
| Step | 6 of 9 (documentation specialist) |
| Status | Approved by the ordering party, 2026-12-20 |
| Based on | [01 – Order](01-order.md), [02 – Requirements](02-requirements.md), [05 – Test plan](05-test-plan.md) |
| Next | 07 – Code review |

This document lists the documentation SBOMinator has, who each part is for, what it still lacks for 1.0.0, and
the rules that keep it correct. The order requires documentation for both environments, Kubernetes and a single
Linux server (01, Constraints; NFR-17).

## 1. Readers

| Reader | Needs | Starts at |
| --- | --- | --- |
| Security staff (security role) | Review new dependencies, allow and block, understand vulnerabilities | [User guide](../user-guide.md) |
| Licence reviewers (license role) | Approve licences, see where a licence is used | [User guide](../user-guide.md), section 6 |
| Developers and CI owners | Call the API from a pipeline, understand a blocked build, check locally | [README](../README.md): API, CI pipelines |
| Administrators (admin role) | Users, groups, keys, notifications, vulnerability data, health | [Administrator guide](../admin-guide.md) |
| Operators | Install, configure, upgrade, back up, scale, troubleshoot, on a server or in Kubernetes | [Installation](../install.md) |
| Contributors | Build, test and change the code | [CONTRIBUTING](../../../CONTRIBUTING.md), [architecture](../architecture.md) |
| The ordering party and auditors | What was ordered, decided and verified | [Project documents](README.md) |

## 2. The document set

| Document | Reader | Content | State for 1.0.0 |
| --- | --- | --- | --- |
| [README](../README.md) | Everyone, developers | What it is, roles, every API call, CI jobs for GitHub Actions, GitLab CI and Jenkins, how decisions work, configuration table | CI examples must fail open (NFR-6); roles and licences to add |
| [User guide](../user-guide.md) | security, license, read | Pages, deciding on dependencies, vulnerabilities, licences, projects, history, notices, local check | **New.** Licence and role sections marked *1.0* until built |
| [Administrator guide](../admin-guide.md) | admin | Root, users and group links, API keys, notifications, vulnerability data, licence policy, monitoring, export | **New.** Metrics and Kubernetes commands marked *1.0* |
| [Installation](../install.md) | Operators | Single server with Docker Compose: quick start, database, HTTPS, settings, SSO, notices, OSV, CI, upgrade, backup, capacity, troubleshooting | Kubernetes with Helm is in part 14. Sizing table from NFR-3. Backup times against RPO/RTO |
| [Single sign-on](../sso.md) | Operators, admin | Keycloak, Keycloak in front of AD, AD over LDAP, Entra ID, group sync | Role names of 1.0 |
| [Notifications](../notifications.md) | Operators, admin | Channels, events, rules, digests, email | Licence events, per-role notices |
| [Vulnerability data](../vulnerability-data.md) | Operators | OSV online and offline, the standalone download and upload tool, Nexus and Artifactory | Complete |
| [Stability promise](../stability.md) | Integrators | What may change in minor and major versions | Add licence API and role names (old names until 2.0) |
| [Architecture](../architecture.md) | Contributors, operators | Processes, queue, diagrams, measurements | Link the project documents |
| [Local testing](../local-testing.md) and [demo](../../../demo/README.md) | Contributors, evaluators | Running the stack and a demo with Keycloak and Nexus | Complete |
| [CHANGELOG](../../../CHANGELOG.md) and GitHub releases | Operators | What changed in each version, upgrade notes | 1.0.0 notes, see section 4 |
| [CONTRIBUTING](../../../CONTRIBUTING.md), issue forms, [SECURITY](../../../SECURITY.md) | Contributors, reporters | How to report, ask and contribute | Done in PR 46 (NFR-19) |
| [API specification](../../project/openapi.json) | Integrators | Every endpoint and schema | Kept current by a test |
| [Project documents](README.md) | Ordering party | Steps 1 to 9 | In progress |

## 3. Rules for the documentation

- **Language:** Swedish, with an English copy of every document under `docs/en/`. Both are updated in the same
  pull request. Plain and short. One task per section, numbered steps where order matters. Files GitHub shows
  to every visitor (CHANGELOG, CONTRIBUTING, SECURITY, issue forms), and the UI, code and commit messages, are in
  English.
- **Both environments:** every operating task (install, configure, upgrade, back up, restore, scale, troubleshoot)
  is described for a single Linux server and for Kubernetes. Commands are for Linux.
- **Tested examples:** commands and settings in the docs are taken from what the tests and the end-to-end job run.
  `config.example.toml` is checked by a test, and the API specification by another.
- **With the code:** a pull request that changes behaviour, a setting, the API or the UI updates the docs in the
  same pull request, and adds a line to the CHANGELOG (CONTRIBUTING.md says so).
- **Version-marked:** a feature not yet released is marked with the version it comes in, such as *(1.0)*. The
  marks are removed in the release that brings it.
- **Screenshots:** the README and the guides have screenshots in `docs/images/`, shared by both languages since
  the UI is in English. They are taken with the demo data (`scripts/demo_data.py`) at 1280 points wide and double
  resolution. A pull request that changes a page noticeably retakes its picture.
- **No secrets:** examples use `example.com`, `acme` and placeholder keys (`sbom_...`).

## 4. Release notes

Every release has notes in `CHANGELOG.md`, in the [Keep a Changelog](https://keepachangelog.com) layout:

- **Upgrade notes** first: migrations, changed defaults, anything an operator must do.
- Then *Added*, *Changed*, *Deprecated*, *Removed*, *Fixed* and *Security*.
- The Docker workflow copies the section into the GitHub release when the release is created.

The **1.0.0 notes** will also hold:

- the stability promise from 1.0.0 on, with a link to stability.md;
- the role change (owner to security, reporter to read) and the old names accepted until 2.0;
- the licence policy, off by default;
- the Helm chart;
- a summary of the test report (step 9) and the known gaps the ordering party accepted.

## 5. Work left for 1.0.0

1. Kubernetes part of the installation guide, written with the Helm chart (NFR-7, NFR-17), including backup and
   restore with the times measured in the restore drill (NFR-12). *Done (part 14), except the times
   from the drill.*
2. Sizing table from the capacity test (NFR-3), and running several API instances (NFR-5).
3. Fail-open CI examples in the README and `examples/` (NFR-6).
4. Roles and licences in the README, sso.md, notifications.md and stability.md, when they are built.
5. Metrics in the administrator guide (NFR-14).
6. Remove the *(1.0)* marks, and write the 1.0.0 release notes.

The documentation is checked at acceptance (step 9) by following the installation guide on a clean server and a
clean cluster (test plan, section 5).
