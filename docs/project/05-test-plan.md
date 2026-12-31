# SBOMinator – Testplan

| | |
| --- | --- |
| Steg | 5 av 9 (utveckling och test) |
| Status | Godkänd av beställaren 2026-12-20 |
| Bygger på | [02 – Kravspecifikation](02-requirements.md), [04 – Systemarkitektur](04-system-architecture.md) |
| Nästa | [06 – Dokumentation](06-documentation.md) |

*English: [docs/en/project/05-test-plan.md](../en/project/05-test-plan.md)*

Planen beskriver hur varje krav verifieras, kopplar det till testerna som gör det, och namnger de tester som
fortfarande saknas till 1.0.0. Acceptansen i steg 9 använder testrapporten som planen beskriver.

## 1. Testnivåer

| Nivå | Vad den täcker | Var den körs | När |
| --- | --- | --- | --- |
| Enhet och integration | Tolkning, beslut, API, gränssnitt, roller, notiser, OSV, konfiguration. Riktig PostgreSQL; HTTP-anrop till Keycloak, LDAP, Nexus och OSV ersatta med attrapper | `pytest` i `tests/`, jobbet *CI* | Varje push och pull request |
| Täckning | Minst 90 % av koden körs av testerna | `pytest --cov`, jobbet *CI* | Varje push och pull request |
| Schema | Migreringarna stämmer med datamodellen | `alembic check`, jobbet *CI* | Varje push och pull request |
| API-specifikation | `docs/project/openapi.json` stämmer med koden | `tests/test_openapi_doc.py` | Varje push och pull request |
| Uppgradering | En installation gjord med varje release sedan 0.1.0 behåller användare, nycklar, beslut och historik efter uppgradering | `scripts/upgrade_check.py`, jobbet *Upgrade* | Push till main, och pull requests som rör migreringar, modeller, API eller kommandorad |
| End-to-end | Hela stacken med riktiga Keycloak, Samba AD och Nexus: SSO-roller, gruppsynk, nästlade AD-grupper, inaktiverade konton, sårbarheter via Nexus-spegeln | `e2e/run.py`, jobbet *End-to-end* | Push till main, pull requests som ändrar kod, och varje vecka |
| Avbildning | Avbildningen byggs för amd64 och arm64, startar mot PostgreSQL och ger ett svar | Röktest, jobbet *Docker image* | Varje pull request, main och release-taggar |
| Kodskanning | Säkerhetsproblem i koden, med accepterade fynd listade i `.github/codeql/accepted-alerts.toml` | CodeQL, jobbet *CodeQL* | Varje pull request och varje vecka |
| Last | Genomströmning och p99-svarstid för svaret | `scripts/loadtest.py` | Före varje mindre release, och före 1.0.0 |
| Manuell | Installation enligt dokumentationen, installation utan internet, återläsningsövning | En person, enligt avsnitt 5 | Före 1.0.0 |

## 2. Miljöer

| Miljö | Används för |
| --- | --- |
| GitHub Actions, Ubuntu, PostgreSQL 16 som tjänst | Enhet, integration, schema, uppgradering, avbildning |
| GitHub Actions med Docker Compose (`demo/` och `e2e/`) | End-to-end |
| kind (Kubernetes i Docker) i GitHub Actions | Helm-chartet: CI-jobbet *Helm* (NFR-5, NFR-7, NFR-12, NFR-17) |
| En Linuxserver, 4 vCPU, 8 GB, PostgreSQL på samma värd | Lasttest (NFR-1 till NFR-3) |
| Ett nät utan internetåtkomst | Installation utan internet (NFR-9), före 1.0.0 |

## 3. Kriterier för start och avslut

- **En pull request** får slås ihop när varje jobb ovan som körs på pull requests är grönt.
- **En release** får göras från main när varje jobb, även uppgraderings- och end-to-end-jobben, är grönt på den
  committen, och CHANGELOG är uppdaterad.
- **1.0.0** får accepteras (steg 9) när:
  - varje *Ska*-krav är uppfyllt och verifierat av ett automatiskt test eller ett dokumenterat manuellt test;
  - varje *Bör*-krav är uppfyllt, eller beställaren har accepterat det som en känd lucka;
  - inga öppna buggar med allvarlighetsgrad hög eller kritisk finns kvar (avsnitt 6);
  - testrapporten (avsnitt 7) bifogas acceptansen.

## 4. Spårbarhet

*Täckt* betyder att ett test visar acceptanskriteriet. *Lucka* namnger testet som ska skrivas; det skrivs
tillsammans med funktionen.

### Funktionella krav

| Krav | Verifieras av | Läge |
| --- | --- | --- |
| FR-1 | `test_parse`: `test_cyclonedx_json_flattens_nested_and_skips_root`, `test_cyclonedx_xml_and_pypi_normalisation`, `test_spdx_json`, `test_rejects_garbage`, `test_rejects_xml_entity_expansion` | Täckt |
| FR-1a | Utgår ur 1.0 (beställaren 2026-12-20) | – |
| FR-2 | `test_api`: `test_submit_registers_new_as_allowed`, `test_blocked_package_and_version_override`, `test_multipart_upload_and_bad_input`; röktest av avbildningen | Täckt |
| FR-3 | `test_unverified_until_someone_allows`, `test_submit_registers_new_as_allowed` | Täckt |
| FR-4 | `test_check_stores_nothing`, `test_check_without_a_key`, `test_check_can_require_a_key`, `test_anonymous_checks_are_rate_limited`, `test_check_only_stores_no_events` | Täckt |
| FR-5 | `test_policy_api::test_lookup_and_list` | Täckt |
| FR-6 | `test_ingest`: `test_verdict_first_then_worker_registers`, `test_older_sbom_processed_late_does_not_replace_newer`, `test_failed_job_is_retried_with_backoff` | Täckt |
| FR-10 | `test_blocked_package_and_version_override`, `test_owner_bulk_block_and_audit` | Täckt |
| FR-11 | `test_ranges` (alla), `test_exact_version_rule_beats_range`, `test_version_ranges_from_the_rules_page` | Täckt |
| FR-12 | `test_namespaces`: `test_namespace_block_applies_to_known_and_unknown`, `test_most_specific_and_package_decision_win`; `test_block_a_package_before_it_is_seen_and_remove_rules` | Täckt |
| FR-13 | `test_inhouse` (alla) | Täckt |
| FR-14 | `test_owner_bulk_block_and_audit`, `test_decisions_and_admin_changes_come_from_the_audit_log` | Täckt |
| FR-15 | `test_export_import_roundtrip`, `test_ui_import`, `test_in_house_in_export_import`, `test_namespaces_in_export_import`, `test_ranges_in_export_import`, `test_policy_export_and_import_include_licence_rules` | Täckt |
| FR-20 | `test_live_filter_returns_only_the_results`, `test_reporter_can_view_and_filter_but_not_decide`, `test_namespace_block_shows_on_every_package_under_it` | Täckt |
| FR-21 | `test_rules_page` (alla) | Täckt |
| FR-22 | `test_rules_form_suggests_what_is_in_the_database`, `test_only_owners_get_rule_suggestions` | Täckt |
| FR-23 | `test_project_pages_and_filters`, `test_history` (alla) | Täckt |
| FR-30 | `test_roles`: `test_read_role_gets_403_on_every_change` (alla skrivande sidor), `test_license_role_alone_cannot_decide_dependencies`, `test_security_and_license_together`; `test_roles_combine_across_group_links`, `test_admin_without_security_cannot_decide`, `test_admin_sets_roles_for_local_users` | Täckt |
| FR-31 | `test_sso` (inloggning, grupper, Keycloak, LDAP, AD); end-to-end `test_sso_roles`, `test_keycloak_group_sync`, `test_active_directory` | Täckt |
| FR-32 | `test_admin_manages_group_links`, `test_admin_group_link_and_bootstrap_admin_groups` | Täckt |
| FR-33 | `test_init_creates_root_once_without_a_password`, `test_root_signs_in_without_groups_even_with_local_login_off`, `test_root_cannot_be_deactivated_or_demoted` | Täckt |
| FR-34 | `test_requires_api_key`, `test_owner_creates_api_key_shown_once`, `test_admin_users_and_keys`, `test_create_user_and_key` | Täckt |
| FR-35 | `test_old_role_names_are_accepted`, `test_create_user_and_key` (gamla namn på kommandoraden); uppgraderingsjobbet lägger in en owner och en reporter med varje release sedan 0.1.0 och kontrollerar att de har samma rättigheter efter migreringen | Täckt |
| FR-40 | `test_notify`: `test_new_dependencies_once_per_package`, `test_project_becoming_blocked`, `test_new_vulnerability_on_a_version_in_use`, `test_decisions_and_admin_changes_come_from_the_audit_log`; `test_licences`: `test_licence_news_goes_to_the_license_role`, `test_licence_decisions_are_notified` | Täckt |
| FR-41 | `test_webhook_is_signed_and_batched`, `test_slack_and_teams_messages`, `test_email_to_a_list`, `test_rule_filters`, `test_failures_are_retried_later_without_losing_events` | Täckt |
| FR-42 | `test_reporters_get_no_notifications`, `test_owner_who_loses_the_role_stops_getting_email`, `test_licence_news_goes_to_the_license_role` (security får beroendehändelser, license licenshändelser, read inga), `test_license_role_turns_on_email_for_licence_news` | Täckt |
| FR-50 | `test_osv` (alla), `test_cvss` (alla) | Täckt |
| FR-51 | `test_osv_local` (import, skanning offline, synk); end-to-end `test_vulnerabilities_from_nexus` | Täckt |
| FR-52 | `test_download_to_a_folder_then_upload`, `test_mirror_to_nexus_and_sync_from_it`, `test_download_from_mirror_with_credentials` | Täckt |
| FR-53 | `test_block_on_cvss_is_off_by_default_and_can_be_turned_on`, `test_block_on_severity_and_override` | Täckt |
| FR-60 | `test_licences`: `test_licences_read_from_cyclonedx_and_spdx` (ID, uttryck, namn, fritext, CycloneDX JSON/XML och SPDX), `test_licence_ids_and_rule_names` | Täckt |
| FR-61 | `test_licence_policy_off_changes_nothing`, `test_unapproved_licence_blocks_and_reason_names_it`, `test_each_licence_in_an_or_expression_must_be_approved`, `test_licences_page_and_rules_need_the_license_role` | Täckt |
| FR-62 | `test_allowed_package_with_unapproved_licence_is_blocked` (tillåtet paket och tillåten exakt version), `test_a_blocked_dependency_keeps_its_own_reason` | Täckt |
| FR-63 | `test_missing_licence_is_unknown`, `test_unknown_licence_can_be_approved_per_project`, `test_known_licence_is_not_overwritten_by_unknown` | Täckt |
| FR-64 | `test_most_specific_licence_rule_wins`, `test_check_with_project_uses_its_licence_rules`, `test_queued_sbom_keeps_the_licence` | Täckt |
| FR-65 | `test_licence_overview_counts_packages_and_projects` (även vilka projekt som skulle blockeras) | Täckt |
| FR-66 | `test_projects_using_a_licence`, `test_filter_dependencies_by_licence`, `test_history_shows_when_a_licence_appeared` | Täckt |
| FR-67 | `test_admin_switches_the_licence_policy_on_and_off`, `test_admin_sets_vulnerability_blocking`, `test_settings_from_the_environment_win_and_are_shown_as_fixed`, `test_only_admins_change_settings` | Täckt |
| FR-68 | `test_accept_one_vulnerability_for_a_package` | Täckt |
| FR-69 | `test_dependencies_show_the_versions_in_use_and_block_one`, `test_accept_one_vulnerability_for_a_package`, `test_policy_api.py` | Täckt |
| FR-70 | `test_merge_requests_fail_and_other_branches_only_warn`, `test_only_blocked_stops_the_build` | Täckt |

### Icke-funktionella krav

| Krav | Verifieras av | Läge |
| --- | --- | --- |
| NFR-1 | Lasttest: p99 220 ms vid 300 beroenden (0.9.0). Upprepas före 1.0.0, med `--max-p99-ms 500` | Täckt, upprepas |
| NFR-2 | Lasttest: 137 SBOM:er per sekund på 4 vCPU (0.9.0). Upprepas före 1.0.0 | Täckt, upprepas |
| NFR-3 | `scripts/fill_design_size.py` fyller en tom databas till designmålet (02, avsnitt 1), sedan körs `scripts/loadtest.py`. Resultat i installationsguiden, del 11 | Täckt (manuellt, 2026-12-21) |
| NFR-4 | `test_verdict_first_then_worker_registers`, `test_background_scan_after_submit_and_report` | Täckt |
| NFR-5 | `test_api_and_web_run_separately`; `test_shared_limits`: `test_anonymous_check_limit_is_shared_by_two_instances`, `test_sign_in_throttle_is_shared_by_two_instances`, `test_another_process_counts_too`. CI-jobbet *Helm*: två API-poddar, en tas bort under 45 s av `/check`-anrop, inget anrop får fallera | Automatiskt |
| NFR-6 | `test_ci_examples`: varje exempel (GitHub Actions, GitLab CI, Jenkins) körs mot en server som svarar allowed, blocked, 503, 500, 401, något som inte är JSON, för långsamt, och mot en stängd port; bara blocked fäller. `test_readme_shows_the_same_check` | Täckt |
| NFR-7 | Enskild server: röktest av avbildningen, end to end. Kubernetes: CI-jobbet *Helm* (lint med standard- och exempelvärden, installation på kind, `helm test`, en SBOM registreras, uppgradering); `test_helm_chart` | Automatiskt |
| NFR-8 | Avbildningsjobbet bygger amd64 och arm64 och startar arm64-avbildningen under QEMU | Täckt |
| NFR-9 | `test_import_and_offline_scan`, end-to-end via Nexus. Manuellt: installation i ett nät utan internet (avsnitt 5) | Täckt, manuellt återstår |
| NFR-10 | `test_security` (alla), `test_csrf_required`, `test_redirects_stay_on_this_site`, `test_login_never_redirects_off_site`, `test_bad_tokens_are_rejected`; CodeQL grönt; säkerhetsgranskning av 0.9.0 | Täckt |
| NFR-11 | `test_secret_files_beat_the_config_file`, `test_refuses_weak_secret`, `test_logs_hold_no_secrets` (fångar varje loggrad från inloggning, API-nycklar, SSO, CLI, notiser och mätvärden och söker efter lösenord, nycklar, tokens och webhook-adresser) | Täckt |
| NFR-12 | CI-jobbet *Restore*: fyller en installation, `pg_dump -Fc`, `pg_restore` i en tom databas, `alembic check` och uppgraderingskontrollens `verify`. CI-jobbet *Helm*: säkerhetskopierings-CronJob:ets dump läses tillbaka i en tom databas. Lucka: manuell återläsningsövning, tidtagen mot RTO 4 h | Automatiskt; manuell övning återstår |
| NFR-13 | Uppgraderingsjobb från varje release sedan 0.1.0; `alembic check` | Täckt |
| NFR-14 | `/healthz` i `test_api_and_web_run_separately`; `test_metrics`: `test_requests_verdicts_and_queue`, `test_token_and_switch`, `test_web_part_has_no_metrics`, `test_worker_processes_are_added_up` | Täckt |
| NFR-15 | Uppgraderingsjobbet (bara publika gränssnitt), `test_api_specification_is_up_to_date`, `test_example_file_is_valid_and_complete` | Täckt |
| NFR-16 | Efter 1.0.0. Då: UC-3, UC-4 och UC-7 med enbart tangentbord, med skärmläsare; kontrastkontroll med axe | Senare |
| NFR-17 | Manuellt: en person följer dokumentationen på en ren server och på kind/k3s | Manuellt återstår |
| NFR-18 | LICENSE och NOTICE i repot. `scripts/check_licences.py` i CI fallerar på beroenden vars licens inte är förenlig med Apache-2.0; `test_check_licences.py` | Täckt |
| NFR-19 | Granskning: ärendemallar (`.github/ISSUE_TEMPLATE/`), CONTRIBUTING.md och SECURITY.md finns | Täckt |

## 5. Manuella tester före 1.0.0

Varje test dokumenteras i testrapporten med datum, version, vem som körde det och resultatet.

1. **Installation på en enskild server.** En ren Ubuntu LTS-server, enligt [install.md](../install.md) ord för
   ord, både med den medföljande och med en extern databas. Klart när den första SBOM:en får ett svar.
2. **Installation i Kubernetes.** Ett rent kind- eller k3s-kluster med en extern PostgreSQL, enligt
   Helm-instruktionerna. Samma mål.
3. **Installation utan internet.** Ett nät utan internet. Avbildningar och OSV-data kommer från ett internt
   register och Nexus. Klart när ett svar och en sårbarhet visas.
4. **Återläsningsövning.** I båda miljöerna: ta nattens säkerhetskopia, radera databasen, läs tillbaka och ta tid.
   Klart när det tar under 4 timmar och inget annat förlorats än ändringar sedan säkerhetskopian.
5. **SSO mot organisationens egen Keycloak eller AD**, om sådan finns, där admin-rollen kopplar riktiga grupper.

## 6. Buggar

- Buggar är ärenden på GitHub, märkta med en allvarlighetsgrad: *kritisk* (fel svar, dataförlust, säkerhetshål),
  *hög* (en huvuduppgift fungerar inte, ingen väg runt), *medel* (det finns en väg runt), *låg* (kosmetisk).
- Ett säkerhetshål rapporteras privat via GitHubs sårbarhetsrapportering, som SECURITY.md säger.
- Varje rättad bugg får ett test som fallerar utan rättningen.
- Kritiska buggar och buggar med hög allvarlighetsgrad stoppar en release. Buggar med medel eller låg allvarlighetsgrad får släppas
  om de listas i release notes.

## 7. Testrapport

Inför acceptansen (steg 9) skrivs en rapport i `docs/project/test-report-1.0.0.md`. Den innehåller:

- vilken commit och version som testats, och länkar till de gröna CI-körningarna;
- spårbarhetstabellen ovan, där varje *Lucka* har blivit *Täckt* eller accepterats som känd lucka av beställaren;
- siffrorna från lasttestet;
- resultaten av de manuella testerna i avsnitt 5;
- öppna buggar med deras allvarlighetsgrad.

## 8. Sammanfattning av luckorna

Alla luckor för 1.0.0 är stängda: NFR-11 och NFR-18 har automatiska tester, och NFR-3 är uppmätt (installationsguiden,
del 11). Kvar är de manuella testerna i avsnitt 5.

Manuella tester: avsnitt 5, punkt 1 till 5.
