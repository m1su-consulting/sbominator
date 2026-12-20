# SBOMinator – Solution architecture and security analysis

*Svenska: [03-solution-architecture.md](../../project/03-solution-architecture.md)*

| | |
| --- | --- |
| Step | 3 of 9 (IT architect) |
| Status | Approved by the ordering party, 2026-12-20 |
| Based on | [01 – Order](01-order.md), [02 – Requirements](02-requirements.md) |
| Next | [04 – System architecture, decision records and API specification](04-system-architecture.md) |

This document places SBOMinator in the organisation's landscape: what it talks to, where it runs, which
information it holds and how it is protected. How the system is built inside is step 4.

## 1. Summary

SBOMinator is a self-hosted web service with its own database. Build pipelines call it over HTTPS, people use
it in a browser, and sign-in goes through the existing identity services. It runs from the same container image
in Kubernetes or on a single Linux server. It needs no internet access: vulnerability data comes through the
internal artifact repository, which a separate job keeps up to date.

Builds pass when SBOMinator can't be reached (NFR-6), so it is not on the critical path of software delivery.
That keeps the availability and backup needs moderate. The information it holds is classified as
**internal, moderate integrity**: the main risk is that someone changes decisions, not that someone reads them.

## 2. Context

```mermaid
flowchart LR
    subgraph users["People"]
        owner["Security staff<br/>(security)"]
        lic["Architects<br/>(license)"]
        reader["Developers, maintenance<br/>(read)"]
        admin["Administrators<br/>(admin)"]
    end
    ci["Build pipelines<br/>GitHub Actions, GitLab CI, Jenkins"]
    dev["Developer machine<br/>(check only)"]

    sbom["SBOMinator"]

    idp["Keycloak<br/>(OIDC sign-in)"]
    ad["Active Directory<br/>(groups, LDAP)"]
    repo["Nexus / Artifactory<br/>(OSV vulnerability data)"]
    chat["Slack, Teams,<br/>webhooks, email"]
    feeder["OSV transfer job<br/>(machine with internet)"]
    osv["osv.dev<br/>(internet)"]

    owner & lic & reader & admin -->|HTTPS, browser| sbom
    ci -->|HTTPS, API key| sbom
    dev -->|HTTPS, no key, rate limited| sbom
    sbom -->|OIDC| idp
    sbom -->|LDAPS, read only| ad
    sbom -->|HTTPS download| repo
    sbom -->|notices| chat
    feeder -->|download| osv
    feeder -->|HTTPS upload| repo
```

| Integration | Direction | Protocol | Purpose | If it is down |
| --- | --- | --- | --- | --- |
| Build pipelines | In | HTTPS, API key per pipeline | Send SBOMs, get the verdict | – |
| Developer machines | In | HTTPS, no key (can be required) | Check an SBOM, store nothing | – |
| Browsers | In | HTTPS, session cookie | UI for all roles | – |
| Keycloak | Out | OIDC (authorization code + PKCE) | Sign-in | Only root and local accounts can sign in. Verdicts continue. |
| Active Directory or Keycloak | Out | LDAPS or Keycloak admin API, read only | Group sync into roles | Roles keep their last synced state. |
| Nexus or Artifactory | Out | HTTPS download | OSV vulnerability data, daily | Vulnerability data ages. Verdicts continue. |
| Slack, Teams, webhooks, SMTP | Out | HTTPS, SMTP with TLS | Notices to the security and license roles | Notices are retried later. Nothing is lost. |
| OSV transfer job | Separate | HTTPS | Copies OSV data from the internet to the repository | Vulnerability data ages. |

## 3. Deployment

The same container image runs in both environments (NFR-7, NFR-8). It is published for amd64 and arm64.

```mermaid
flowchart TB
    subgraph single["Single Linux server (Docker Compose)"]
        p1["Reverse proxy<br/>HTTPS"] --> a1["API"] & w1["Web UI"]
        a1 & w1 & k1["Worker"] --> d1[("PostgreSQL<br/>in a container or external")]
    end
    subgraph k8s["Kubernetes (Helm chart)"]
        i2["Ingress<br/>HTTPS"] --> a2["API<br/>Deployment, 2+ replicas"] & w2["Web UI<br/>Deployment"]
        a2 & w2 & k2["Worker<br/>Deployment, 1+ replicas"] --> d2[("PostgreSQL<br/>managed or operator")]
        m2["Migration Job<br/>runs before upgrade"] --> d2
    end
```

| | Single Linux server | Kubernetes |
| --- | --- | --- |
| Package | Docker Compose files in the repository | Helm chart in `deploy/helm/sbominator` |
| HTTPS | Bundled reverse proxy (Caddy) or the organisation's own | The cluster's ingress controller and certificate management |
| Database | PostgreSQL in a container, or an existing PostgreSQL | An existing PostgreSQL (managed service or operator). Not bundled. |
| Scaling | More API processes and workers on the same host | More replicas. API and web are stateless. |
| Database migrations | A one-off `migrate` service before start | A pre-upgrade Job |
| Secrets | Files in `/run/secrets` or environment variables | Kubernetes Secrets mounted as files |
| Backup | Nightly `pg_dump`, kept 30 days | The database platform's backups, or a CronJob with `pg_dump` |

**Platform choices.** These are the IT architect's choices, within the order's constraints.

- **Container images**, so the same build runs in both environments and on both CPU architectures.
- **PostgreSQL**, because it is the most common open-source relational database, and most organisations already
  run and back it up. It also holds the job queue, so there is no separate message broker to operate.
- **No bundled database in Kubernetes**, because a database in a cluster needs its own operations. The
  organisation's existing platform does that better.
- **Stateless API and UI processes**, so instances can be added, removed and upgraded one at a time (NFR-5).

## 4. Information

| Information | Examples | Confidentiality | Integrity | Availability |
| --- | --- | --- | --- | --- |
| Decisions and rules | Allowed or blocked, reasons, version ranges | Internal | **High**: a changed decision lets a dangerous package through, or stops builds | Moderate |
| Dependency register and history | Packages, versions, which project used what and when | Internal: shows the organisation's technology | Moderate | Low: rebuilt by the next builds |
| Vulnerability data | OSV entries, CVSS | Public | Moderate | Low |
| Users and group links | Names, email addresses, roles | Internal, personal data (GDPR) | High | Moderate |
| Audit log | Who changed what and when | Internal | High | Moderate |
| Secrets | API key hashes, session key, SSO and LDAP credentials | Secret | High | Moderate |

**Personal data.** The system stores user names, display names and email addresses for sign-in, the audit log
and notices. The legal basis is the employer's legitimate interest in running the service. Users are kept
when deactivated, so the audit log stays complete. Each organisation's own retention rules apply to them.

## 5. Security analysis

The analysis follows the information classification above. The threats are ordered by risk before the measures
are taken. The residual risk is what remains with the measures in place.

| # | Threat | Consequence | Measures | Residual risk |
| --- | --- | --- | --- | --- |
| T1 | Someone without the right changes a decision | A dangerous package passes, or builds stop | Roles from groups (FR-30–32). CSRF on every form. Every change in the audit log (FR-14). Notices on decisions (FR-40). | Low |
| T2 | A leaked API key | Someone sends SBOMs in a pipeline's name, or imports a whole policy | One key per pipeline. Keys are hashed and shown once. Separate submit and admin scopes. Revocation (FR-34). | Low |
| T3 | Manipulated or oversized SBOM | Denial of service, or a parser exploited | Size limits before reading. Hardened XML parser. No code from the SBOM is run. | Low |
| T4 | Session theft | Someone acts as security or license | Secure, HttpOnly and SameSite cookies, HTTPS with HSTS. Sessions end on a password change, deactivation or loss of groups. | Low |
| T5 | Anonymous check reveals information | Anyone who can reach the system learns the status and the security staff's notes on packages they name | Rate limit per IP. Can be switched off (`CHECK_REQUIRES_KEY`). Recommended when the system can be reached from the internet. | Accepted, low |
| T6 | Tampered vulnerability data in the repository | Vulnerabilities hidden or invented | Write access to the repository only for the transfer job. TLS with the internal CA. Data is only shown, and blocks only if turned on. | Low |
| T7 | Administrator misuses rights | Gives themselves or others the security or license role | Group links are audited. Few administrators. The security model in SECURITY.md says administrators are the most trusted. | Accepted, low |
| T8 | SBOMinator is unreachable | Builds run without a check for a while | Builds pass by design (NFR-6), and the log says the check was skipped. Monitoring and multiple instances (NFR-5, NFR-14). | Accepted, moderate |
| T9 | Vulnerabilities in SBOMinator or its dependencies | Any of the above | Code scanning (CodeQL), automatic dependency update PRs (Dependabot, to be turned on), a private reporting channel (SECURITY.md). Fixes go into the latest release. | Low |
| T10 | Database lost or corrupted | Decisions and audit log lost | Nightly backups kept 30 days, a restore test (NFR-12). | Low |

**Recommendations to operations.**

- Only reachable on the internal network. If it must be reachable from the internet, require a key for checks
  and put it behind the organisation's web application firewall.
- At most two or three administrators. The security and license roles come only from dedicated groups.
- An alert when no SBOM has arrived for a while during working hours, since builds pass silently when the
  system is down.
- Keep the database backups apart from the database server.

## 6. Decisions by the ordering party

Decided on 2026-12-20:

- The Kubernetes package always uses an existing PostgreSQL. It bundles no database.
- The check without a key stays on by default. The installation guide recommends switching it off
  (`SBOMINATOR_CHECK_REQUIRES_KEY=true`) when the system can be reached from the internet.
