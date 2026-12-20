# ADR 0013: Four roles that can be combined

**Status:** Accepted (decided by the ordering party, 2026-12-20). Replaces the role part of [ADR 0008](0008-identity-and-group-links.md).

## Context

Version 0.9 has two roles, owner and reporter, plus an admin flag. Licence decisions (FR-60 to FR-65) are usually made by architects or legal, not by the security staff who allow and block dependencies. One "owner" role cannot tell the two apart (01, Scope; FR-30).

## Decision

There are four roles:

| Role | May |
| --- | --- |
| **security** | Allow and block dependencies, manage namespace and range rules, receive security notices |
| **license** | Approve and forbid licences, globally or per project path, on the Licences page; receive licence notices |
| **read** | Read everything, change nothing |
| **admin** | Manage users, group links, API keys and settings. Makes no allow, block or licence decision |

- Each group link gives one role. A user gets every role that their groups are linked to, so a user in both the security and the license groups may do both.
- Every signed-in user can read; read is the role for those who need nothing more.
- Notices go to the roles they concern: dependency and vulnerability events to security, licence events to license, administrative events to admin.
- The built-in `root` account has all four roles.

## Migration

- A database migration turns owner into security, reporter into read, and the admin flag into the admin role. Group links are converted the same way.
- `owner` and `reporter` are accepted as old names in group links, the CLI and the API until 2.0, and are logged as deprecated.
- After the upgrade every user has the same rights as before (FR-35). The upgrade test in CI checks this.

## Consequences

- Licence decisions can be given to people who are not security staff, without giving them dependency decisions.
- Rights are checked per role, not by a rank, so code that asked "owner or better" must ask for the specific role.
- The old names are part of the stability promise and can only be removed in 2.0.
