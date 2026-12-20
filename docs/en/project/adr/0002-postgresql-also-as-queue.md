# ADR 0002: PostgreSQL as the database and the job queue

**Status:** Accepted

## Context

Decisions, the register, history and the audit log are relational and need transactions. Registration is moved to a worker ([0003](0003-read-only-verdict-and-worker.md)), which needs a queue. Operations should not need to run more than one stateful service.

## Decision

Use PostgreSQL (16 or later) for all data, and as the job queue: a table `ingest_jobs` read with `FOR UPDATE SKIP LOCKED` and woken by `LISTEN/NOTIFY`.

## Consequences

- One stateful service to back up and monitor (NFR-12, NFR-14).
- A job and its result are committed in the same transaction, so a job is done exactly once.
- At very high volumes a dedicated queue could be needed. The load test shows about 5,900 dependencies per second per worker, far above the design target.
