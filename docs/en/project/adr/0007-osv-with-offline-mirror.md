# ADR 0007: Vulnerability data from OSV, also offline

**Status:** Accepted

## Context

Vulnerabilities must be shown (FR-50) also without internet (NFR-9). Blocking on them is optional (FR-53).

## Decision

Use OSV as the only source, either through its API or through a local copy imported from OSV's per-ecosystem zip files. A separate command (`osv-download`, `osv-upload`) copies the files to a Nexus or Artifactory raw repository from a machine with internet. It needs no database.

## Consequences

- One source with all major ecosystems and CVSS scores.
- The air-gapped flow needs one scheduled job on the outside.
- Blocking on vulnerabilities is off by default. Many organisations do that in the build system.
