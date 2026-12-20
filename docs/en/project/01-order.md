# SBOMinator – Order

*Svenska: [01-order.md](../../project/01-order.md)*

| | |
| --- | --- |
| Step | 1 of 9 (ordering party) |
| Status | Approved by the ordering party, 2026-12-20 (roles and licences revised the same day) |
| Owner | M1SU Consulting (Mikael) |
| Next | [02 – Requirements specification](02-requirements.md) |

## Background and problem

Our builds pull in hundreds of dependencies, from third parties and in-house, without the security function
having an overall picture or a way to stop them. The builds already produce SBOM files (CycloneDX), but nothing
uses them.

When a serious vulnerability becomes known, such as Log4Shell, there is today no fast way to see where the
component is used, or to stop it in every build at once.

## Goals and expected benefit

We order a system in which security staff decide centrally which dependencies may be used, and every build gets
an answer automatically.

- **Central control.** Security staff can allow or block a package, a whole namespace or certain versions, and
  the decision applies at once in every build.
- **No stop for the new.** A dependency nobody has decided on passes, but is clearly marked as new and
  unverified.
- **Fast answer.** The answer to the build is so fast that it isn't noticed in the pipeline.
- **Visible vulnerabilities.** Known vulnerabilities and their severity are shown. Blocking on vulnerabilities
  is done in the build system.
- **Licences.** The dependencies' licences are shown. Blocking on licence can be turned on by those who don't
  already do it in their build system, but is off by default.
- **Traceability.** It is possible to see which dependencies a project had at a given build, and what has
  changed since.

The benefit is that unknown dependencies are found at once, and a dangerous component can be stopped in every
build within minutes. It also gives evidence for audits and incidents.

## Scope

**Included:**

- Receive SBOM files from builds through an API and give an answer (verdict) per build.
- A check call that gives the answer but stores nothing, so developers can try it locally.
- A register of all dependencies. New dependencies are registered automatically.
- A web interface to see, filter and decide per project, package, namespace and version.
- Four roles that can be combined: security (decides on dependencies), license (decides on licences), read
  (reads) and admin (runs the system). A user in several groups gets all their roles.
- Sign-in with the company identity (SSO), with roles from groups.
- Notices about new dependencies, blocked builds and new vulnerabilities to the security role, and about
  licences not yet approved to the license role.
- Vulnerability data that also works without internet, through an internal repository.
- History per submitted SBOM.
- Licence information per dependency, and a licence policy on its own page, where approved licences are chosen for all projects
  or per project. It can be turned on, and is off by default.
- Installation and upgrade in our own environment, both on a single server and in Kubernetes.

**Not included in this order:**

- Producing SBOM files. The build tools do that.

## Stakeholders and roles

| Stakeholder | Role in the system | Needs |
| --- | --- | --- |
| Ordering party (M1SU Consulting, Mikael) | – | Approves requirements, architecture and delivery. The only one who approves changes to the main branch. |
| Security staff | security | Allow and block dependencies; get notices about new dependencies and vulnerabilities. |
| Architects (or legal) | license | Approve licences for all projects or per project; get notices about licences not yet approved. |
| Development teams and maintenance | read | See the status of their projects and dependencies, filter per project. |
| System administrator | admin | Users, group links, API keys and settings. Makes no decisions about dependencies or licences. |
| Build system (CI) | API client | Send an SBOM and get an answer fast. |
| Operations | – | Install, upgrade, back up and monitor. |

## Constraints

- **Environment:** the system must run in our own environment, both in our Kubernetes cluster and on a single
  Linux server, on both x86 and ARM servers.
- **Without internet:** the system must work with no internet access at all. Vulnerability data must then come
  through our internal Nexus or Artifactory repository.
- **Identity:** sign-in goes through our existing identity services (Keycloak and AD), and access is controlled
  by groups there.
- **Maintainability:** the technology must be established and maintainable with common skills. New versions
  must install without data loss.
- **Usability:** the interface is simple but good-looking.
- **Open source:** public on GitHub under the Apache-2.0 licence, with M1SU Consulting as author.
- **Documentation:** installation, upgrade and operation are described for both environments, Kubernetes and a
  single Linux server.
- **Changes:** go through pull requests, and only the ordering party approves that they are merged.

The architects choose the programming language, the database and how the system is packaged and installed, in
steps 3 and 4, within these constraints.

## Deliveries

The work runs in nine steps. Each step delivers a document that the ordering party approves before the next
step starts. The status refers to the documentation; the system itself already exists in version 0.9.4.

| Step | Role | Delivery | Status |
| --- | --- | --- | --- |
| 1 | Ordering party | Order (this document) | Approved |
| 2 | Requirements analyst | Requirements specification with acceptance criteria | Not started |
| 3 | IT architect | Solution architecture and security analysis | Partly exists |
| 4 | Software architect | System architecture, decision records (ADR) and API specification | Partly exists |
| 5 | Development and test | Test plan traced to the requirements, security review and load test | Partly exists |
| 6 | Documentation specialist | User guide, administrator guide, installation and release notes | Approved |
| 7 | Senior developer | Code review against the requirements and the architecture, with fixes for performance and maintainability | Approved |
| 8 | Operations and maintenance | Handover to operations (the maintenance plan belongs to development, ordering party 2026-12-20) | In progress |
| 9 | Ordering party | Acceptance against the requirements, then version 1.0.0 | Not started |

Steps 2–8 are taken one at a time, at the pace of the ordering party's review. Version 1.0.0 is released after
the acceptance is approved.

## Open questions for the ordering party

These are answered in the requirements specification (step 2), where each has a proposed answer for the ordering
party to confirm.

- How fast must the answer to the build be? (Proposal: p99 under 500 ms at 100 SBOMs per second. The load test
  shows p99 220 ms at 137 per second today.)
- How many builds per day, projects and dependencies must the system handle in the coming years?
- What availability is needed, and what happens to the builds if the system is down: pass or stop?
- What are the backup and restore needs: how much data may be lost, and how fast must the system be back?
- Which SBOM formats must be supported: CycloneDX only, or SPDX too?
- Who takes over maintenance after version 1.0.0?
