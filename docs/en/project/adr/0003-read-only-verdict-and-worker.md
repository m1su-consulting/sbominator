# ADR 0003: A read-only verdict, with registration in a worker

**Status:** Accepted

## Context

The verdict must be fast (NFR-1). Unknown dependencies are allowed until someone blocks them (FR-3), so the verdict does not need them in the database first.

## Decision

`POST /api/v1/sbom` runs a handful of read-only queries, stores the parsed SBOM as one job and answers. A worker then registers packages, versions, the submission and its history, and looks up vulnerabilities.

## Consequences

- The verdict does not wait for writes or for OSV (NFR-4). It takes about 10–70 ms.
- The register is a few seconds behind the verdict. `?wait_for_vulnerabilities=true` waits when needed, for example in tests.
- Workers scale on their own: `--scale worker=3` or more replicas.
