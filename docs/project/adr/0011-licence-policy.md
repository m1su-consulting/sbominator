# ADR 0011: Licence information and an optional licence policy

**Status:** Proposed

## Context

Licences must be shown (FR-60), and a policy of allowed and forbidden licences can be turned on (FR-61), for all projects or only for some (FR-64). It is off by default. SBOMs carry licences as SPDX IDs, SPDX expressions (`MIT OR Apache-2.0`) or free text.

## Decision

- Read the licences per component from the SBOM and store them per version, with the SBOM as the source.
- Normalise them to SPDX expressions. Free text that can't be normalised is shown as *unknown*.
- The policy is a set of licence rules. Each rule says that a licence ID is allowed or forbidden, either for all projects or for one project path and everything under it (`acme/tools/` covers `acme/tools/cli`). How unknown licences are treated is a rule too (FR-63, FR-64).
- For a project, the most specific rule for a licence wins: a rule for `acme/tools/` beats one for `acme/`, which beats the rule for all projects. A licence with no rule anywhere counts as unknown.
- A call without a project, such as `/check` without `project` or `/lookup`, uses only the rules for all projects. `/check` accepts an optional `project` so a developer can check against their project's rules.
- The rules are edited on the Rules page, listed by licence and project path, and exported with the other decisions (FR-15).
- An expression with `OR` passes if one choice is allowed. One with `AND` passes only if every part is allowed.
- The policy comes third in [0006](0006-decision-precedence.md). A decision on the exact version wins, so an exception for one version is possible. A package's own decision wins over the policy (FR-62).
- Off by default (`SBOMINATOR_LICENCE_POLICY=false`).

## Consequences

- A new database migration (licences per version, licence rules with an optional project path) and a new section on the Rules page.
- The verdict for the same SBOM can differ between projects. The answer's reason names the rule, for example `licence GPL-3.0-only forbidden (all projects)`.
- Shown everywhere a status is shown: UI, API and notices.
