# ADR 0005: A server-rendered UI with little JavaScript

**Status:** Accepted

## Context

The UI is simple: lists, filters and forms (01, Usability). It must be safe (NFR-10) and easy to maintain.

## Decision

Render pages on the server with Jinja. Use a small script file for live filtering, folding and suggestions, and allow no inline script (the Content-Security-Policy allows scripts only from the site itself). Every form carries a CSRF token.

## Consequences

- No front-end build chain to maintain.
- A strict CSP makes cross-site scripting much harder.
- Very rich interactions would need more script. None are planned.
