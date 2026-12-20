# ADR 0008: Sign-in with OIDC, and roles from group links

**Status:** Accepted

## Context

Sign-in must use Keycloak and AD (01, Identity), and roles must follow groups (FR-31, FR-32).

## Decision

Sign in with OIDC (authorization code and PKCE). Administrators link a group to a role, as in GitLab's group links. Groups come from the token, or by sync from Keycloak or LDAP. An administrator is a separate flag that gives no right to decide. A built-in `root` account can always sign in, for set-up and emergencies.

## Consequences

- Access is managed where the organisation already manages it.
- A user who leaves a group loses the role at the next sync, and their session ends.
- The root account must be protected with a strong password.
