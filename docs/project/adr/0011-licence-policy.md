# ADR 0011: Licence information and an optional licence policy

**Status:** Proposed

## Context

Licences must be shown (FR-60), and a policy of allowed and forbidden licences can be turned on (FR-61). It is off by default. SBOMs carry licences as SPDX IDs, SPDX expressions (`MIT OR Apache-2.0`) or free text.

## Decision

- Read the licences per component from the SBOM and store them per version, with the SBOM as the source.
- Normalise them to SPDX expressions. Free text that can't be normalised is shown as *unknown*.
- The policy is a list of allowed and forbidden licence IDs, plus how unknown ones are treated. It is edited on the Rules page and exported with the other decisions (FR-15).
- An expression with `OR` passes if one choice is allowed. One with `AND` passes only if every part is allowed.
- The policy comes third in [0006](0006-decision-precedence.md). A decision on the exact version wins, so an exception for one version is possible. A package's own decision wins over the policy (FR-62).
- Off by default (`SBOMINATOR_LICENCE_POLICY=false`).

## Consequences

- A new database migration and a new section on the Rules page.
- Shown everywhere a status is shown: UI, API and notices.
