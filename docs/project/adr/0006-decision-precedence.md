# ADR 0006: How a dependency's status is decided

**Status:** Accepted

## Context

Decisions exist at several levels: a version, a range, a package and a namespace. Optionally vulnerabilities and licences can block too. The result must be predictable and explainable (FR-2).

## Decision

The first rule that applies wins, in this order:

1. A decision on the exact version.
2. A known vulnerability at or above the blocking threshold, if turned on (FR-53).
3. A licence that is not approved, if the licence policy is on (FR-61, see [0011](0011-licence-policy.md)). This
   is checked for every dependency, so no allow decision overrides it (FR-62).
4. Version range rules. Blocked wins over allowed.
5. The package's own decision.
6. The most specific namespace rule.
7. Otherwise allowed, shown as *unverified*.

Every answer carries the reason, for example `range <2.17.1 blocked`.

## Consequences

- A specific decision always wins over a general one, so an exception for one package is always possible. The
  licence policy is the one exception to that rule: licences are approved per licence and project, not per package.
- The reason in every answer lets a developer understand a blocked build without asking.
