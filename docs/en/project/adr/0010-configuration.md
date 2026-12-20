# ADR 0010: Configuration through environment, secret files and an optional file

**Status:** Accepted

## Context

The same image runs under Docker Compose and Kubernetes, which pass settings in different ways (NFR-7, NFR-11).

## Decision

Read every setting, in order of precedence, from: an environment variable, a file in `/run/secrets`, `/etc/sbominator/config.toml`, and the built-in default. An empty environment variable counts as unset.

## Consequences

- Kubernetes Secrets and Docker secrets work without extra code.
- Long settings (SSO, LDAP) fit better in a file.
- The names of the settings are part of the stability promise ([stability.md](../../stability.md)).
