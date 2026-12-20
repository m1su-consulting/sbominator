# ADR 0004: One image, run as separate API, UI and worker processes

**Status:** Accepted

## Context

CI calls must not compete with slow UI pages, and the system runs both on a single server and in Kubernetes (NFR-7).

## Decision

Build one container image. Its command picks the part to run: API, web UI, worker or migrations. The default command runs everything in one process, for trials and small installations.

## Consequences

- The same image in Docker Compose and Kubernetes, for amd64 and arm64.
- API and UI are stateless and scale on their own (NFR-5).
- Migrations run once, before the other parts start.
