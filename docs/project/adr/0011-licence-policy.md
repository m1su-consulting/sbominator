# ADR 0011: Licence information and an optional licence policy

**Status:** Accepted (decided by the ordering party, 2026-12-20)

## Context

Licences must be shown (FR-60), and a policy of approved licences can be turned on (FR-61), for all projects or only for some (FR-64). It is off by default. SBOMs carry licences as SPDX IDs, SPDX expressions (`MIT OR Apache-2.0`) or free text.

## Decision

- Read the licences per component from the SBOM and store them per version, with the SBOM as the source, and in
  each submission's history snapshot. Projects link to versions as for dependencies, so the Licences page can show
  which projects and packages use a licence, also with the policy off (FR-66).
- Normalise them to SPDX expressions. A missing licence, or free text that can't be normalised, is shown as
  the licence `unknown`.
- **Approved means approved by someone.** This is the opposite of dependencies: with the policy on, a licence
  nobody has approved is not approved, and blocks (FR-61). A dependency is let through until someone blocks it;
  a licence is stopped until someone approves it.
- A missing licence, or one that can't be read, gets the licence `unknown`. It is approved like any other
  licence, and is not approved until someone does (FR-63).
- The policy is a set of licence rules. Each rule approves a licence ID, or withdraws it, either for all
  projects or for one project path and everything under it (`acme/tools/` covers `acme/tools/cli`) (FR-64).
- For a project, the most specific rule for a licence wins: a rule for `acme/tools/` beats one for `acme/`,
  which beats the rule for all projects. With no rule anywhere, the licence is not approved.
- Every licence named in an expression is judged on its own, and each must be approved. This holds for `OR` as well as
  `AND`: `MIT OR GPL-3.0` passes only if both MIT and GPL-3.0 are approved (decided by the ordering party, 2026-12-20).
  The reason names each licence that is not approved.
- A call without a project, such as `/check` without `project` or `/lookup`, uses only the rules for all
  projects. `/check` accepts an optional `project` so a developer can check against their project's rules.
- The rules are edited on the Licences page, listed by licence and project path, and exported with the other
  decisions (FR-15). Before turning the policy on, that page shows every licence in use, how many packages and
  projects use it, and whether it is approved (FR-65).
- No dependency decision overrides the policy: an allowed package or version is still blocked if its licence is not
  approved (FR-62, decided by the ordering party 2026-12-20). An exception, such as a separate agreement made by
  legal, is made by approving the licence for the projects concerned.
- Off by default (`SBOMINATOR_LICENCE_POLICY=false`).

## Consequences

- Turning the policy on with no approved licences would block every build. The overview (FR-65) and a warning on the settings page prevent that.
- A new database migration (licences per version, licence rules with an optional project path) and a new section on the Rules page.
- The verdict for the same SBOM can differ between projects. The answer's reason names the rule, for example `licence GPL-3.0-only not approved for acme/shop`.
- Shown everywhere a status is shown: UI, API and notices.
