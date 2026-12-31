# SBOMinator – Testrapport för 1.0.0

| | |
| --- | --- |
| Steg | Underlag för steg 9 (acceptans) |
| Status | Utkast: de manuella testerna återstår |
| Bygger på | [05 – Testplan](05-test-plan.md), [02 – Kravspecifikation](02-requirements.md) |
| Testad version | 1.0.0-rc3, commit `bc5d97e` (taggen `v1.0.0-rc3`, 2026-12-31) |

*English: [docs/en/project/test-report-1.0.0.md](../en/project/test-report-1.0.0.md)*

Rapporten samlar resultatet av testplanen inför acceptansen. Den fylls på med de manuella testerna (avsnitt 4)
innan beställaren tar ställning. Blir det ändringar efter rc3 testas den nya versionen på samma sätt, och
rapporten uppdateras.

## 1. Sammanfattning

| Område | Resultat |
| --- | --- |
| Automatiska tester | 315 godkända, 0 underkända. Täckning 94 % (krav: minst 90 %) |
| CI på den testade committen | Alla jobb gröna (avsnitt 2) |
| Ska-krav | Alla uppfyllda och verifierade, utom de som väntar på manuella tester (avsnitt 4) |
| Bör-krav | Uppfyllda, utom FR-1a och NFR-16 som beställaren flyttat till efter 1.0 |
| Lasttest | Inom kraven med god marginal (avsnitt 3) |
| Öppna buggar | Inga (avsnitt 5) |
| Återstår | Installation på ren server och i Kubernetes, installation utan internet, tidtagen återläsning |

## 2. Automatiska tester

Alla jobb kördes på commit `bc5d97e`, som är `v1.0.0-rc3`:

| Jobb | Vad det visar | Resultat |
| --- | --- | --- |
| [CI](https://github.com/m1su-consulting/sbominator/actions/runs/52970589624) | Enhet och integration (315 tester), täckning, `alembic check`, API-specifikationen, ruff, licenskontroll av beroenden | Grönt |
| [Upgrade](https://github.com/m1su-consulting/sbominator/actions/runs/52970589531) | Installationer från varje release sedan 0.1.0 uppgraderas och behåller användare, nycklar, beslut och historik | Grönt |
| [End-to-end](https://github.com/m1su-consulting/sbominator/actions/runs/52970589580) | Hela stacken med riktiga Keycloak, Samba AD och Nexus | Grönt |
| [Helm](https://github.com/m1su-consulting/sbominator/actions/runs/52970589573) | Chartet på kind: installation, `helm test`, en API-pod tas bort under last utan fel, återläsning av säkerhetskopian, uppgradering | Grönt |
| [Restore](https://github.com/m1su-consulting/sbominator/actions/runs/52970589611) | `pg_dump` och `pg_restore` till en tom databas, därefter `alembic check` och uppgraderingskontrollens verifiering | Grönt |
| [Docker image](https://github.com/m1su-consulting/sbominator/actions/runs/52970804129) | Avbildningen byggs för amd64 och arm64, startar och svarar. Publicerad som `1.0.0-rc3` (`sha256:feb73e3b…`) | Grönt |
| [CodeQL](https://github.com/m1su-consulting/sbominator/actions/runs/52970589666) | Kodskanning, med accepterade fynd i `.github/codeql/accepted-alerts.toml` | Grönt |

Spårbarheten krav för krav står i [testplanen, avsnitt 4](05-test-plan.md#4-spårbarhet). Där är varje Ska-krav
*Täckt* eller *Automatiskt*, utom de manuella delarna nedan. FR-68 till FR-70 (godkända sårbarheter, skäl för
varje beslut och CI-exemplens hantering av brancher) kom till efter rc2 och är täckta av egna tester.

## 3. Lasttest (NFR-1 till NFR-3)

Körd 2026-12-31 på commit `984f4fe`, som har samma kod för svaren som rc3. Databasen var fylld till designmålet med
`scripts/fill_design_size.py`: 2 000 projekt, 50 000 paket, 500 000 versioner och 4,4 miljoner historikrader,
totalt 924 MB. Allt kördes på samma server med 4 vCPU och 16 GB: PostgreSQL 16, API:t med 4 processer och en
worker. 10 parallella klienter, 300 beroenden per SBOM, 60 sekunder per mätning.

| Anrop | Anrop per sekund | p50 | p95 | p99 | Max | Fel |
| --- | --- | --- | --- | --- | --- | --- |
| `POST /api/v1/check` | 165 | 48 ms | 109 ms | 134 ms | 323 ms | 0 |
| `POST /api/v1/sbom` | 100 | 81 ms | 212 ms | 278 ms | 471 ms | 0 |

Kraven är p99 under 500 ms vid 300 beroenden (NFR-1), och en genomströmning som klarar designmålet på 20 000
SBOM:er per dygn, alltså i snitt under en per sekund (NFR-2 och NFR-3). Båda uppfylls med god marginal. Mätningen
2026-12-21 på rc2 (installationsguiden, del 11) gav lägre siffror, 85 och 75 anrop per sekund, på en server med
delade vCPU. Skillnaden beror på servern och inte på koden.

## 4. Manuella tester

Testplanens avsnitt 5. Varje rad fylls i av den som kör testet.

| Nr | Test | Krav | Datum | Version | Utfört av | Resultat |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Installation på en ren Linuxserver enligt [install.md](../install.md), med medföljande och med extern databas | NFR-17 | | 1.0.0-rc3 | | Återstår |
| 2 | Installation i Kubernetes (kind eller k3s) med extern PostgreSQL, enligt Helm-instruktionerna | NFR-17 | | 1.0.0-rc3 | | Återstår. Automatiskt täckt av Helm-jobbet |
| 3 | Installation utan internet, med avbildning och OSV-data från internt register och Nexus | NFR-9 | | 1.0.0-rc3 | | Återstår. Automatiskt täckt av end-to-end-jobbet via Nexus |
| 4 | Återläsningsövning: nattens säkerhetskopia, radera databasen, läs tillbaka och ta tid. Mål under 4 h | NFR-12 | | 1.0.0-rc3 | | Återstår. Automatiskt täckt av Restore- och Helm-jobben |
| 5 | SSO mot organisationens egen Keycloak eller AD | FR-31, FR-32 | | 1.0.0-rc3 | | Valfritt. Automatiskt täckt av end-to-end-jobbet |

Beställaren kan välja att godta de automatiska testerna för nr 2, 3 och 5 och bara köra nr 1 och 4 manuellt.

## 5. Buggar

Inga öppna buggar finns på GitHub (2026-12-31). Buggar som hittades och rättades under rc-perioden, alla med ett
test som fallerar utan rättningen:

- Utloggning efter SSO gjorde ingenting i webbläsaren, eftersom CSP stoppade omdirigeringen till identitetsleverantören (PR 69).
- Gamla CSS- och JavaScript-filer låg kvar i webbläsarens cache efter en uppgradering (PR 65).
- Användare som skapats om i Keycloak eller AD kunde inte logga in med SSO (PR 64).
- CI-exemplens skript skickade varje pipeline som inte var en merge request till `/sbom`, inte bara defaultbranchens (PR 74).

## 6. Kända luckor som beställaren accepterat

| Krav | Lucka | Beslut |
| --- | --- | --- |
| FR-1a | SPDX tag-value läses inte, bara SPDX JSON och CycloneDX | Utgår ur 1.0 (beställaren 2026-12-20) |
| NFR-16 | Tillgänglighet är inte verifierad | Efter 1.0, som önskemål (beställaren 2026-12-20) |
