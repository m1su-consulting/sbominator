# SBOMinator – Test plan

*Svenska: [05-test-plan.md](../../project/05-test-plan.md)*

| | |
| --- | --- |
| Step | 5 of 9 (development and test) |
| Status | Approved by the ordering party, 2026-12-20 |
| Based on | [02 – Requirements](02-requirements.md), [04 – System architecture](04-system-architecture.md) |
| Next | [06 – Documentation](06-documentation.md) |

This plan says how each requirement is verified, links it to the tests that do it, and names the tests still
missing for 1.0.0. The acceptance in step 9 uses the test report this plan describes.

## 1. Test levels

| Level | What it covers | Where it runs | When |
| --- | --- | --- | --- |
| Unit and integration | Parsing, decisions, API, UI, roles, notices, OSV, configuration. Real PostgreSQL, HTTP calls to Keycloak, LDAP, Nexus and OSV replaced by fakes | `pytest` in `tests/`, job *CI* | Every push and pull request |
| Coverage | At least 90 % of the code is run by the tests | `pytest --cov`, job *CI* | Every push and pull request |
| Schema | The migrations match the data model | `alembic check`, job *CI* | Every push and pull request |
| API specification | `docs/project/openapi.json` matches the code | `tests/test_openapi_doc.py` | Every push and pull request |
| Upgrade | An installation made with every release since 0.1.0 keeps its users, keys, decisions and history after upgrading | `scripts/upgrade_check.py`, job *Upgrade* | Pushes to main, and pull requests that touch migrations, models, the API or the CLI |
| End to end | The whole stack with real Keycloak, Samba AD and Nexus: SSO roles, group sync, nested AD groups, disabled accounts, vulnerabilities through the Nexus mirror | `e2e/run.py`, job *End-to-end* | Pushes to main, pull requests that change code, and weekly |
| Image | The image builds for amd64 and arm64, starts against PostgreSQL and gives a verdict | Smoke test, job *Docker image* | Every pull request, main and release tags |
| Code scanning | Security problems in the code, with accepted findings listed in `.github/codeql/accepted-alerts.toml` | CodeQL, job *CodeQL* | Every pull request and weekly |
| Load | Throughput and p99 latency of the verdict | `scripts/loadtest.py` | Before each minor release, and before 1.0.0 |
| Manual | Installation by the docs, offline installation, restore drill | A person, following section 5 | Before 1.0.0 |

## 2. Environments

| Environment | Used for |
| --- | --- |
| GitHub Actions, Ubuntu, PostgreSQL 16 service | Unit, integration, schema, upgrade, image |
| GitHub Actions with Docker Compose (`demo/` plus `e2e/`) | End to end |
| kind (Kubernetes in Docker) in GitHub Actions | Helm chart: CI job *Helm* (NFR-5, NFR-7, NFR-12, NFR-17) |
| One Linux server, 4 vCPU, 8 GB, PostgreSQL on the same host | Load test (NFR-1 to NFR-3) |
| A network with no internet access | Offline installation (NFR-9), before 1.0.0 |

## 3. Entry and exit criteria

- **A pull request** may be merged when every job above that runs on pull requests is green.
- **A release** may be made from main when every job, the upgrade and end-to-end jobs included, is green on that commit, and the CHANGELOG is updated.
- **1.0.0** may be accepted (step 9) when:
  - every *Must* requirement is met and verified by an automated test or a recorded manual test;
  - every *Should* requirement is met, or the ordering party has accepted it as a known gap;
  - no open bug of severity high or critical remains (section 6);
  - the test report (section 7) is attached to the acceptance.

## 4. Traceability

*Covered* means a test proves the acceptance criterion. *Gap* names the test to write; it is written together
with the feature.

### Functional requirements

| Req | Verified by | State |
| --- | --- | --- |
| FR-1 | `test_parse`: `test_cyclonedx_json_flattens_nested_and_skips_root`, `test_cyclonedx_xml_and_pypi_normalisation`, `test_spdx_json`, `test_rejects_garbage`, `test_rejects_xml_entity_expansion` | Covered |
| FR-1a | Dropped from 1.0 (ordering party 2026-12-20) | – |
| FR-2 | `test_api`: `test_submit_registers_new_as_allowed`, `test_blocked_package_and_version_override`, `test_multipart_upload_and_bad_input`; image smoke test | Covered |
| FR-3 | `test_unverified_until_someone_allows`, `test_submit_registers_new_as_allowed` | Covered |
| FR-4 | `test_check_stores_nothing`, `test_check_without_a_key`, `test_check_can_require_a_key`, `test_anonymous_checks_are_rate_limited`, `test_check_only_stores_no_events` | Covered |
| FR-5 | `test_policy_api::test_lookup_and_list` | Covered |
| FR-6 | `test_ingest`: `test_verdict_first_then_worker_registers`, `test_older_sbom_processed_late_does_not_replace_newer`, `test_failed_job_is_retried_with_backoff` | Covered |
| FR-10 | `test_blocked_package_and_version_override`, `test_owner_bulk_block_and_audit` | Covered |
| FR-11 | `test_ranges` (all), `test_exact_version_rule_beats_range`, `test_version_ranges_from_the_rules_page` | Covered |
| FR-12 | `test_namespaces`: `test_namespace_block_applies_to_known_and_unknown`, `test_most_specific_and_package_decision_win`; `test_block_a_package_before_it_is_seen_and_remove_rules` | Covered |
| FR-13 | `test_inhouse` (all) | Covered |
| FR-14 | `test_owner_bulk_block_and_audit`, `test_decisions_and_admin_changes_come_from_the_audit_log` | Covered |
| FR-15 | `test_export_import_roundtrip`, `test_ui_import`, `test_in_house_in_export_import`, `test_namespaces_in_export_import`, `test_ranges_in_export_import`, `test_policy_export_and_import_include_licence_rules` | Covered |
| FR-20 | `test_live_filter_returns_only_the_results`, `test_reporter_can_view_and_filter_but_not_decide`, `test_namespace_block_shows_on_every_package_under_it` | Covered |
| FR-21 | `test_rules_page` (all) | Covered |
| FR-22 | `test_rules_form_suggests_what_is_in_the_database`, `test_only_owners_get_rule_suggestions` | Covered |
| FR-23 | `test_project_pages_and_filters`, `test_history` (all) | Covered |
| FR-30 | `test_roles`: `test_read_role_gets_403_on_every_change` (every page that changes something), `test_license_role_alone_cannot_decide_dependencies`, `test_security_and_license_together`; `test_roles_combine_across_group_links`, `test_admin_without_security_cannot_decide`, `test_admin_sets_roles_for_local_users` | Covered |
| FR-31 | `test_sso` (sign-in, groups, Keycloak, LDAP, AD); end to end `test_sso_roles`, `test_keycloak_group_sync`, `test_active_directory` | Covered |
| FR-32 | `test_admin_manages_group_links`, `test_admin_group_link_and_bootstrap_admin_groups` | Covered |
| FR-33 | `test_init_creates_root_once_without_a_password`, `test_root_signs_in_without_groups_even_with_local_login_off`, `test_root_cannot_be_deactivated_or_demoted` | Covered |
| FR-34 | `test_requires_api_key`, `test_owner_creates_api_key_shown_once`, `test_admin_users_and_keys`, `test_create_user_and_key` | Covered |
| FR-35 | `test_old_role_names_are_accepted`, `test_create_user_and_key` (old names on the command line); the upgrade job seeds an owner and a reporter with every release since 0.1.0 and checks they keep the same rights after the migration | Covered |
| FR-40 | `test_notify`: `test_new_dependencies_once_per_package`, `test_project_becoming_blocked`, `test_new_vulnerability_on_a_version_in_use`, `test_decisions_and_admin_changes_come_from_the_audit_log`; `test_licences`: `test_licence_news_goes_to_the_license_role`, `test_licence_decisions_are_notified` | Covered |
| FR-41 | `test_webhook_is_signed_and_batched`, `test_slack_and_teams_messages`, `test_email_to_a_list`, `test_rule_filters`, `test_failures_are_retried_later_without_losing_events` | Covered |
| FR-42 | `test_reporters_get_no_notifications`, `test_owner_who_loses_the_role_stops_getting_email`, `test_licence_news_goes_to_the_license_role` (security gets dependency events, license gets licence events, read gets none), `test_license_role_turns_on_email_for_licence_news` | Covered |
| FR-50 | `test_osv` (all), `test_cvss` (all) | Covered |
| FR-51 | `test_osv_local` (import, offline scan, sync); end to end `test_vulnerabilities_from_nexus` | Covered |
| FR-52 | `test_download_to_a_folder_then_upload`, `test_mirror_to_nexus_and_sync_from_it`, `test_download_from_mirror_with_credentials` | Covered |
| FR-53 | `test_block_on_cvss_is_off_by_default_and_can_be_turned_on`, `test_block_on_severity_and_override` | Covered |
| FR-60 | `test_licences`: `test_licences_read_from_cyclonedx_and_spdx` (ID, expression, name, free text, CycloneDX JSON/XML and SPDX), `test_licence_ids_and_rule_names` | Covered |
| FR-61 | `test_licence_policy_off_changes_nothing`, `test_unapproved_licence_blocks_and_reason_names_it`, `test_each_licence_in_an_or_expression_must_be_approved`, `test_licences_page_and_rules_need_the_license_role` | Covered |
| FR-62 | `test_allowed_package_with_unapproved_licence_is_blocked` (allowed package and allowed exact version), `test_a_blocked_dependency_keeps_its_own_reason` | Covered |
| FR-63 | `test_missing_licence_is_unknown`, `test_unknown_licence_can_be_approved_per_project`, `test_known_licence_is_not_overwritten_by_unknown` | Covered |
| FR-64 | `test_most_specific_licence_rule_wins`, `test_check_with_project_uses_its_licence_rules`, `test_queued_sbom_keeps_the_licence` | Covered |
| FR-65 | `test_licence_overview_counts_packages_and_projects` (also which projects would be blocked) | Covered |
| FR-66 | `test_projects_using_a_licence`, `test_filter_dependencies_by_licence`, `test_history_shows_when_a_licence_appeared` | Covered |
| FR-67 | `test_admin_switches_the_licence_policy_on_and_off`, `test_admin_sets_vulnerability_blocking`, `test_settings_from_the_environment_win_and_are_shown_as_fixed`, `test_only_admins_change_settings` | Covered |
| FR-68 | `test_accept_one_vulnerability_for_a_package` | Covered |
| FR-69 | `test_dependencies_show_the_versions_in_use_and_block_one`, `test_accept_one_vulnerability_for_a_package`, `test_policy_api.py` | Covered |
| FR-70 | `test_merge_requests_fail_and_other_branches_only_warn`, `test_only_blocked_stops_the_build` | Covered |

### Non-functional requirements

| Req | Verified by | State |
| --- | --- | --- |
| NFR-1 | Load test: p99 220 ms at 300 dependencies (0.9.0). Repeat before 1.0.0, with `--max-p99-ms 500` | Covered, to repeat |
| NFR-2 | Load test: 137 SBOMs per second on 4 vCPU (0.9.0). Repeat before 1.0.0 | Covered, to repeat |
| NFR-3 | `scripts/fill_design_size.py` fills an empty database to the design target (02, section 1), then `scripts/loadtest.py` runs. Results in the installation guide, part 11 | Covered (manually, 2026-12-21) |
| NFR-4 | `test_verdict_first_then_worker_registers`, `test_background_scan_after_submit_and_report` | Covered |
| NFR-5 | `test_api_and_web_run_separately`; `test_shared_limits`: `test_anonymous_check_limit_is_shared_by_two_instances`, `test_sign_in_throttle_is_shared_by_two_instances`, `test_another_process_counts_too`. CI job *Helm*: two API pods, one deleted during 45 s of `/check` calls, no call may fail | Automated |
| NFR-6 | `test_ci_examples`: each example (GitHub Actions, GitLab CI, Jenkins) runs against a server answering allowed, blocked, 503, 500, 401, something that isn't JSON, too slowly, and against a closed port; only blocked fails. `test_readme_shows_the_same_check` | Covered |
| NFR-7 | Single server: image smoke test, end to end. Kubernetes: CI job *Helm* (lint with default and example values, install on kind, `helm test`, an SBOM registered, upgrade); `test_helm_chart` | Automated |
| NFR-8 | Image job builds amd64 and arm64 and starts the arm64 image under QEMU | Covered |
| NFR-9 | `test_import_and_offline_scan`, end to end through Nexus. Manual: installation in a network with no internet (section 5) | Covered, manual to do |
| NFR-10 | `test_security` (all), `test_csrf_required`, `test_redirects_stay_on_this_site`, `test_login_never_redirects_off_site`, `test_bad_tokens_are_rejected`; CodeQL green; security review of 0.9.0 | Covered |
| NFR-11 | `test_secret_files_beat_the_config_file`, `test_refuses_weak_secret`, `test_logs_hold_no_secrets` (captures every log line from sign-in, API keys, SSO, the CLI, notices and metrics and searches for passwords, keys, tokens and webhook URLs) | Covered |
| NFR-12 | CI job *Restore*: fills an installation, `pg_dump -Fc`, `pg_restore` into an empty database, `alembic check` and the upgrade check's `verify`. CI job *Helm*: the backup CronJob's dump restored into an empty database. Gap: a manual restore drill, timed against RTO 4 h | Automated; manual drill to do |
| NFR-13 | Upgrade job from every release since 0.1.0; `alembic check` | Covered |
| NFR-14 | `/healthz` in `test_api_and_web_run_separately`; `test_metrics`: `test_requests_verdicts_and_queue`, `test_token_and_switch`, `test_web_part_has_no_metrics`, `test_worker_processes_are_added_up` | Covered |
| NFR-15 | Upgrade job (public interfaces only), `test_api_specification_is_up_to_date`, `test_example_file_is_valid_and_complete` | Covered |
| NFR-16 | After 1.0.0. Then: UC-3, UC-4 and UC-7 by keyboard only, with a screen reader; contrast check with axe | Later |
| NFR-17 | Manual: a person follows the docs on a clean server and on kind/k3s | Manual to do |
| NFR-18 | LICENSE and NOTICE in the repository. `scripts/check_licences.py` in CI fails on dependencies whose licence is not compatible with Apache-2.0; `test_check_licences.py` | Covered |
| NFR-19 | Review: issue templates (`.github/ISSUE_TEMPLATE/`), CONTRIBUTING.md and SECURITY.md exist | Covered |

## 5. Manual tests before 1.0.0

Each is recorded in the test report with date, version, who ran it and the result.

1. **Single server installation.** A clean Ubuntu LTS server, following [install.md](../install.md) word for word, both with the bundled and an external database. Done when the first SBOM gets a verdict.
2. **Kubernetes installation.** A clean kind or k3s cluster with an external PostgreSQL, following the Helm instructions. Same goal.
3. **Offline installation.** A network with no internet. Images and OSV data come from an internal registry and Nexus. Done when a verdict and a vulnerability show.
4. **Restore drill.** On each environment: take the nightly backup, delete the database, restore, and time it. Done when it takes under 4 hours and nothing is lost but changes since the backup.
5. **SSO against the organisation's own Keycloak or AD**, if available, with the admin role linking real groups.

## 6. Bugs

- Bugs are GitHub issues, labelled with a severity: *critical* (wrong verdict, data loss, security hole), *high* (a main task fails, no workaround), *medium* (a workaround exists), *low* (cosmetic).
- A security hole is reported privately through GitHub's vulnerability reporting, as SECURITY.md says.
- Every fixed bug gets a test that fails without the fix.
- Critical and high bugs stop a release. Medium and low bugs may be released if listed in the release notes.

## 7. Test report

For the acceptance (step 9) a report is written in `docs/project/test-report-1.0.0.md`. It holds:

- the commit and version tested, and links to the green CI runs;
- this traceability table with every *Gap* turned into *Covered*, or accepted as a known gap by the ordering party;
- the load test figures;
- the results of the manual tests in section 5;
- open bugs with their severity.

## 8. Summary of gaps

All gaps for 1.0.0 are closed: NFR-11 and NFR-18 have automated tests, and NFR-3 is measured (installation guide,
part 11). What remains are the manual tests in section 5.

Manual tests: section 5, items 1 to 5.
