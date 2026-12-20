# ADR 0012: A Helm chart for Kubernetes, without a database

**Status:** Accepted (Helm without a bundled database, decided by the ordering party in step 3, 2026-12-20)

## Context

The system must run in Kubernetes (NFR-7), and the ordering party decided that the package bundles no database (03, section 6).

## Decision

Publish a Helm chart in the repository (`deploy/helm/sbominator`) that installs: API, web and worker Deployments, a migration Job run as a pre-install and pre-upgrade hook, Services, an Ingress, and a ServiceAccount. Settings come from values, and secrets from existing Kubernetes Secrets. The chart is tested in CI on a temporary cluster (kind).

## Consequences

- The chart is versioned with the image.
- The database is the organisation's: its URL comes from a Secret.
- Backups are the database platform's responsibility (NFR-12). The docs show a `pg_dump` CronJob for those without one.
