# ADR 0009: API keys stored as SHA-256 hashes

**Status:** Accepted

## Context

Every API call must find its key fast (NFR-1). Keys must not be readable from the database (NFR-11).

## Decision

Generate keys with 256 bits of randomness (`secrets.token_urlsafe(32)`), show them once, and store only their SHA-256 hash. Mark CodeQL's warning on this as accepted in `.github/codeql/accepted-alerts.toml`.

## Consequences

- A lookup is one indexed query.
- A slow password hash (bcrypt, Argon2) protects guessable passwords. These keys can't be guessed, so it would only cost time on every call.
- User passwords are hashed with bcrypt, as usual.
