# SBOMinator – Requirements specification

*Svenska: [02-requirements.md](../../project/02-requirements.md)*

| | |
| --- | --- |
| Step | 2 of 9 (requirements analyst) |
| Status | Approved by the ordering party, 2026-12-20 |
| Based on | [01 – Order](01-order.md) |
| Next | [03 – Solution architecture and security analysis](03-solution-architecture.md) |

This specification turns the order into requirements that can be tested. Each requirement has an ID, a
priority, an acceptance criterion and its status in version 0.9.4, so the remaining work is visible.

- **Priority:** *Must* is needed for version 1.0.0. *Should* is wanted for 1.0.0, but does not stop the release.
  *Later* comes after 1.0.0, as a feature request.
- **Status in 0.9.4:** *Met*, *Partly* or *Not met*. The test plan (step 5) links each requirement to the tests
  that prove it.

## 1. Answers to the order's open questions

The ordering party answered on 2026-12-20. Where the ordering party asked for help, the requirements analyst
proposed an answer, with the reasoning below the table.

| Question | Answer | Used in |
| --- | --- | --- |
| How fast must the answer be? | p99 under 500 ms per SBOM of 300 dependencies, at 100 SBOMs per second. | NFR-1, NFR-2 |
| Volumes in the coming years? | Not known. The system is sized for a design target (below), and its limits are measured and published, so each organisation can size its own installation. | NFR-3 |
| What happens to builds when the system is down? | **The builds pass.** A build that cannot reach the system is let through, and the pipeline log says so. | NFR-5, NFR-6 |
| Backup and restore? | At most 24 hours of decisions may be lost (RPO), and the system is back within 4 hours (RTO). Nightly backups are kept for 30 days. | NFR-12 |
| SBOM formats? | Both CycloneDX and SPDX. | FR-1 |
| Who owns and maintains it? | The ordering party (M1SU Consulting) owns the open-source project. Anyone may take the code and build on it under Apache-2.0. Feature requests are sent as GitHub issues. | NFR-19 |
| Language of the documentation? | Swedish, with an English copy of every document under `docs/en/` (changed by the ordering party, 2026-12-20). The UI, code and commit messages stay in English. | All |

**Design target for volumes.** 2,000 projects, 50,000 packages, 500,000 versions and 20,000 SBOMs a day. That
is a large organisation with many builds a day. A smaller one is well inside it. The load test is run against a
database of this size, and the results go in the installation guide as a sizing table.

**Why RPO 24 hours and RTO 4 hours.** Since builds pass when the system is down, an outage stops no one: new
dependencies just aren't checked for a while. Decisions change slowly, a handful a day, so losing a day means
redoing a few decisions, which the audit log of the restored copy and the notices sent help with. The register
and history come back by themselves as builds send their SBOMs again. A nightly database backup therefore
covers the need, and four hours is enough time to restore it on a new server or in the cluster.

## 2. Users and use cases

| ID | Actor | Use case |
| --- | --- | --- |
| UC-1 | Build system | Sends the build's SBOM and gets allowed or blocked, with the reason per dependency. |
| UC-2 | Developer | Checks an SBOM from their own machine without storing anything. |
| UC-3 | security | Sees new and unverified dependencies, and allows or blocks them. |
| UC-4 | security | Blocks a whole namespace, or a range of versions, ahead of time. |
| UC-5 | security | When a vulnerability becomes known, finds the projects that use the component and blocks it. |
| UC-6 | security | Gets notices about new dependencies, blocked builds and new vulnerabilities. |
| UC-6a | license | Approves licences for all projects or per project, and gets notices about licences not yet approved. |
| UC-7 | read | Follows the status of their own projects and their history. |
| UC-8 | admin | Manages users, group links, API keys and settings. |
| UC-9 | Operations | Installs, upgrades, backs up and monitors the system, also without internet. |

## 3. Functional requirements

### SBOM intake and verdict

| ID | Requirement | Acceptance criterion | Prio | 0.9.4 |
| --- | --- | --- | --- | --- |
| FR-1 | The system accepts SBOMs in both CycloneDX (JSON, XML) and SPDX (JSON). | One SBOM of each format gives the same dependencies. A broken or unknown file gets a clear 4xx answer. | Must | Met |
| FR-1a | The system also accepts SPDX in its tag-value text form. | An SPDX tag-value file gives the same dependencies as the same SBOM in SPDX JSON. | Should | Dropped from 1.0 (ordering party 2026-12-20); can be requested as a feature later |
| FR-2 | A build sends its SBOM with a project path and gets one verdict: allowed or blocked. | The answer has the verdict, and per dependency its status and reason. | Must | Met |
| FR-3 | A dependency nobody has decided on is allowed, but shown as unverified and new. | An unknown dependency gives verdict allowed, status unverified, and is marked new in the UI. | Must | Met |
| FR-4 | A check call gives the same answer without storing anything, and needs no API key. | After a check, the database has no new rows. A check without a key works, within a per-IP limit. | Must | Met |
| FR-5 | A single package version can be looked up without an SBOM. | A lookup by purl gives the same status as in an SBOM. | Should | Met |
| FR-6 | Dependencies in an SBOM are registered automatically. | After a submission, every dependency is in the register, linked to the project. | Must | Met |

### Decisions

| ID | Requirement | Acceptance criterion | Prio | 0.9.4 |
| --- | --- | --- | --- | --- |
| FR-10 | The security role can allow or block a package. | The next SBOM with the package gets the new status. | Must | Met |
| FR-11 | The security role can allow or block a version, or a range of versions. | A range such as `<2.17.1` blocks those versions and no others. | Must | Met |
| FR-12 | The security role can allow or block a whole namespace, also before any package in it has been seen. | A package seen later under the namespace gets its status. The package's own decision wins over the namespace rule. | Must | Met |
| FR-13 | In-house namespaces can be marked, so in-house packages are not treated as new. | A package under an in-house namespace is not marked new. | Should | Met |
| FR-14 | Every decision records who, when and why. | The audit log shows the user, the time and the reason for every change. | Must | Met |
| FR-15 | All decisions can be exported and imported. | An export imported into an empty installation gives the same verdicts. | Should | Met |

### Web interface

| ID | Requirement | Acceptance criterion | Prio | 0.9.4 |
| --- | --- | --- | --- | --- |
| FR-20 | Dependencies can be listed and filtered by project, type, status and text, as you type. | The list updates without a page load and shows the effective status, namespace rules included. | Must | Met |
| FR-21 | One page shows all rules: namespaces, packages and versions. | Every rule in force is on the Rules page and can be removed there. | Must | Met |
| FR-22 | When you enter a rule, the system suggests namespaces and packages it already knows. | Typing part of a name lists matches from the register. | Should | Met |
| FR-23 | A project page shows its dependencies and its SBOM history. | Each submission shows branch, commit and pipeline, and what changed since the previous one. | Must | Met |

### Roles, sign-in and access

| ID | Requirement | Acceptance criterion | Prio | 0.9.4 |
| --- | --- | --- | --- | --- |
| FR-30 | There are four roles, which can be combined: **security** allows and blocks dependencies, **license** approves licences, **read** only reads, and **admin** manages users, group links, keys and settings but decides nothing. A user gets every role their groups are linked to. | A read-only user gets 403 on every change. admin alone cannot allow, block or approve. A user in both the security and license groups can do both. | Must | Met |
| FR-35 | Existing installations keep working when the roles change: owners become security, reporters become read, administrators keep admin. `owner` and `reporter` are accepted as old names in group links and the API until 2.0. | After the upgrade, every user has the same rights as before. | Must | Met |
| FR-31 | Users sign in through OIDC (Keycloak), and their role comes from their groups in Keycloak or AD. | A user in a linked group gets that role at sign-in. A user removed from the group loses it at the next sync. | Must | Met |
| FR-32 | The admin role links a group to a role in the UI. | A new group link takes effect at the next sign-in or sync. | Must | Met |
| FR-33 | A built-in root account can sign in without a group, to set the system up. | Root can sign in when SSO is not set up yet. | Must | Met |
| FR-34 | Builds authenticate with API keys that the admin role creates and can revoke. | A revoked key gets 401. The key is shown only once. | Must | Met |

### Notices

| ID | Requirement | Acceptance criterion | Prio | 0.9.4 |
| --- | --- | --- | --- | --- |
| FR-40 | The security role gets notices about new dependencies, blocked builds, new vulnerabilities and decisions. The license role gets notices about licences not yet approved and licence decisions. | Each event reaches the configured channel. Events that arrive together come as one message. | Must | Met |
| FR-41 | Notices go by webhook, Slack, Teams or email, with rules per project path. | One test message per channel arrives. A rule for `acme/` gets no events from other projects. | Must | Met |
| FR-42 | Only the security and license roles get notices, each about its own area. | A user with only the read or admin role cannot set up personal notices. | Must | Met |

### Vulnerabilities

| ID | Requirement | Acceptance criterion | Prio | 0.9.4 |
| --- | --- | --- | --- | --- |
| FR-50 | Known vulnerabilities are shown per version, with severity and CVSS score. | A version with a known OSV entry shows its ID, severity and score. | Must | Met |
| FR-51 | Vulnerability data can come from OSV.dev, or from a local copy that works without internet. | With the local source and no internet, the same vulnerabilities are found. | Must | Met |
| FR-52 | A separate tool downloads OSV data on a machine with internet and uploads it to Nexus or Artifactory, without a database. | The download and upload work on a machine with no SBOMinator database. | Must | Met |
| FR-53 | Blocking on vulnerabilities can be turned on, by severity or CVSS score. It is off by default. | With the setting off, a vulnerable version is allowed. With it on at 9.0, a version scoring 9.8 is blocked. | Must | Met |

### Licences

| ID | Requirement | Acceptance criterion | Prio | 0.9.4 |
| --- | --- | --- | --- | --- |
| FR-60 | The licence of each dependency is read from the SBOM and shown. | A component with an SPDX licence ID or expression shows it in the UI and the API. | Must | Met |
| FR-61 | A licence policy, on its own Licences page, lists the approved licences. It can be turned on, and is off by default. With it on, a licence is approved only when someone has approved it, the opposite of dependencies: an unverified licence blocks. | With the policy off, the verdict is unchanged. With it on, a licence nobody has approved blocks the build, and the reason names it. Each licence in an expression is judged on its own: `MIT OR GPL-3.0` passes only if both are approved. | Must | Met |
| FR-64 | The license role approves licences either for all projects or only for some, by project path. A licence can also be withdrawn for a project path where it is approved more widely. | With `MIT` approved for all and `GPL-3.0-only` approved only for `acme/tools/`, a GPL dependency passes in `acme/tools/cli` and is blocked in `acme/shop`. | Must | Met |
| FR-65 | Before the policy is turned on, the license role sees which licences are in use, in which projects, and which builds would be blocked. | The Licences page lists every licence in use with its number of packages and projects, and whether it is approved. | Must | Met |
| FR-66 | Licences are stored like dependencies: per version, per project and in each SBOM's history, whether or not the policy is on. Anyone who can read can see which projects and packages use a given licence, and filter the dependency list by licence. | Searching for a licence on the Licences page lists every project and package that uses it, with the latest SBOM it came from. The history shows when a licence first appeared in a project. | Must | Met |
| FR-67 | An administrator switches the licence policy and blocking on vulnerabilities (severity, CVSS) on and off in the web interface, without a restart (ordering party 2026-12-21). Values in the environment or `config.toml` win and lock the switch. | The change applies to the next verdict on every instance within a few seconds and goes into the audit log. Only the admin role can change it. | Must | Met |
| FR-68 | Someone with the security role accepts one vulnerability for a package, in one version or all, with a reason and an optional end date (ordering party 2026-12-23). | The vulnerability doesn't block while the exception lasts. Other vulnerabilities in the same version still block, and it blocks again the day after the end date. The exception shows on the package page and in the API's answer, and is part of export and import. | Must | Met |
| FR-69 | Every decision needs a reason: block, allow, unblock, version, range, namespace and licence rules, removing a rule, exceptions and importing decisions (ordering party 2026-12-23). | Without a reason nothing is saved. The reason is in the History with who and when. | Must | Met |
| FR-70 | The CI examples (GitHub Actions, GitLab CI, Jenkins) register only the default branch. A merge or pull request is checked and fails the build, and other branches are checked and warn (ordering party 2026-12-31). | The default branch calls `/sbom` and fails on blocked. A merge request calls `/check` and fails on blocked. Another branch calls `/check` and goes on with a warning. Nothing but the default branch is saved. | Must | Met |
| FR-62 | With the licence policy on, no dependency decision overrides it: an allowed package or version is still blocked when its licence is not approved. An exception, such as a separate agreement by legal, is made by approving the licence, for all projects or for the projects concerned (FR-64). | An allowed package with a licence that is not approved is blocked, and the reason names the licence. | Must | Met |
| FR-63 | Dependencies with a missing or unreadable licence get the licence *unknown*. It is listed and approved like any other licence: not approved until the license role approves it, for all projects or by project path. | A component without a licence shows *unknown*, blocks with the policy on, and passes once *unknown* is approved for its project. | Must | Met |

## 4. Non-functional requirements

| ID | Area | Requirement | Acceptance criterion | Prio | 0.9.4 |
| --- | --- | --- | --- | --- | --- |
| NFR-1 | Performance | The verdict is fast enough not to be noticed in a pipeline. | p99 under 500 ms for an SBOM of 300 dependencies. | Must | Met (220 ms) |
| NFR-2 | Performance | It handles many builds at once. | 100 SBOMs per second on one server with 4 vCPU, without errors. | Must | Met (137/s) |
| NFR-3 | Capacity | It handles the design target in section 1, and its limits are published. | A load test on a database of that size meets NFR-1, and the installation guide has a sizing table. | Should | Met |
| NFR-4 | Performance | Registering new dependencies does not slow down the verdict. | The verdict does not wait for registration or for vulnerability lookups. | Must | Met |
| NFR-5 | Availability | Several instances can run side by side, so one can be upgraded or fail without an outage. | Two API instances behind a load balancer give the same answers, and one can stop without errors. | Must | Met |
| NFR-6 | Availability | A build that cannot reach the system passes, and its log says the check was skipped. Only a verdict of blocked stops a build. | The CI examples let the build pass on a timeout, a connection error or a 5xx answer, and stop it only on a blocked verdict. | Must | Met |
| NFR-7 | Environment | It runs both in Kubernetes and on a single Linux server. | Installation following the docs works in both. | Must | Met |
| NFR-8 | Environment | It runs on x86 and ARM. | The images run on amd64 and arm64. | Must | Met |
| NFR-9 | Environment | It works with no internet access. | A full installation with no internet gives verdicts, and vulnerabilities through the internal mirror. | Must | Met |
| NFR-10 | Security | Every write needs a sign-in or an API key. Sessions, CSRF and redirects are protected. | A security review finds no high-severity problems. Code scanning is green. | Must | Met |
| NFR-11 | Security | Secrets are never logged and can come from files (`/run/secrets`). | Logs contain no keys or passwords. Settings from secret files work. | Must | Met |
| NFR-12 | Operations | Backup and restore within RPO 24 h and RTO 4 h, for both environments. | The docs describe nightly backups kept 30 days, and restore, for a single server and Kubernetes. A restore test meets the times. | Must | Met (restore drill against RTO: manual test) |
| NFR-13 | Operations | Upgrades keep all data, and the database is migrated automatically. | The CI upgrade test from every release since 0.1.0 passes. | Must | Met |
| NFR-14 | Operations | Health can be checked, and errors are logged. | A health endpoint answers. Errors are logged with enough context to act on. | Must | Met |
| NFR-15 | Maintainability | Public interfaces (API, settings, command line, webhooks) change only by the stability promise. | [stability.md](../stability.md) is followed. Breaking changes come only in a new major version. | Must | Met |
| NFR-16 | Usability | The interface is simple and readable, and works with keyboard and screen readers. | The main tasks (UC-3, UC-4, UC-7) can be done by keyboard. Contrast meets WCAG 2.1 AA. | Later | Not verified. After 1.0, as a feature request (ordering party, 2026-12-20) |
| NFR-17 | Documentation | Installation, upgrade and operation are described for Kubernetes and a single server. | The docs cover both environments step by step. | Must | Met (walk-through on a clean server: manual test) |
| NFR-18 | Licensing | Open source under Apache-2.0, with M1SU Consulting as author. | LICENSE and NOTICE are in the repository. Dependencies have compatible licences. | Must | Met |
| NFR-19 | Maintenance | Anyone can report bugs and ask for features, and knows how. | The repository has issue templates for bugs and feature requests, and the README says how to contribute. | Must | Met |

## 5. What is left for version 1.0.0

All *Must* requirements are met. The Helm chart (NFR-7, NFR-17) is installed on kind in the CI job *Helm*,
which also verifies NFR-5 (one of two API pods stopped under load) and NFR-12 (backup in Kubernetes).

The load test against a design-size database (NFR-3) meets NFR-1; the figures and a sizing table are in the
installation guide, part 11. FR-1a (SPDX tag-value) is dropped from 1.0 by the
ordering party's decision of 2026-12-20.

The ordering party went through the *Should* requirements on 2026-12-20: FR-62, FR-63, FR-65, NFR-5 and NFR-19
became *Must*, FR-62 and FR-63 were changed (no package exceptions; *unknown* is a licence like any other), and
NFR-16 moved to after 1.0.0.

## 6. Approval

The ordering party approves this specification, and the answers in section 1, before step 3 starts.
