# SBOMinator – Kodgranskning

| | |
| --- | --- |
| Steg | 7 av 9 (senior utvecklare) |
| Status | Godkänd av beställaren 2026-12-20 |
| Bygger på | [02 – Kravspecifikation](02-requirements.md), [03 – Lösningsarkitektur](03-solution-architecture.md), [04 – Systemarkitektur](04-system-architecture.md), [05 – Testplan](05-test-plan.md) |
| Granskad version | `main` vid 0.9.4 (commit 2d6e530), cirka 5 700 rader i `sbominator/` |
| Nästa | 08 – Driftöverlämning |

*English: [docs/en/project/07-code-review.md](../en/project/07-code-review.md)*

Granskningen svarar på tre frågor: stämmer koden med kraven och arkitekturen, håller den måttet för prestanda, och
går den att förvalta efter 1.0? Fynd som kunde rättas direkt är rättade i en egen PR
([#47](https://github.com/m1su-consulting/sbominator/pull/47)). Resten är planerade till 1.0-arbetet nedan.

## 1. Sammanfattning

Koden är i gott skick. Den snabba vägen (verdict) gör det arkitekturen lovar: den läser bara, med fyra frågor
oavsett SBOM-storlek, och registreringen sker i en kö som klarar flera workers. Testerna täcker över 90 %, CI
kör migreringskontroll, uppgraderingstest från alla tidigare versioner och e2e mot Keycloak, Samba AD och Nexus.

Det som behövde rättas var ett saknat index som gjorde varje registrering långsammare ju fler projekt som finns,
periodiska jobb som kördes i alla workers samtidigt, och ett fall där ett ofullständigt svar från OSV kunde ge
"inga sårbarheter". Alla tre är rättade i #47. Det största förvaltningsproblemet är att webbgränssnittet ligger i
en enda fil på 1 169 rader; den delas upp när rollerna byggs om (FR-30), eftersom varje sida ändå får nya
behörighetskontroller då.

## 2. Metod

- Läsning av kärnmodulerna: `services/evaluate.py` (verdict och registrering), `services/ingest.py` och
  `worker.py` (kön), `api/routes.py`, `deps.py` (inloggning och nycklar), `services/namespaces.py`,
  `services/osv.py`, `throttle.py`, `models.py` och migreringarna.
- Statisk analys med `ruff` (fel, buggmönster, komplexitet) och `mypy`.
- Jämförelse mot kraven i 02, besluten i ADR 0001–0013 och spårbarheten i 05.
- Frågeplaner: varje fråga på den snabba vägen och i registreringen kontrollerad mot index.

## 3. Överensstämmelse med krav och arkitektur

| Område | Krav / ADR | Bedömning |
| --- | --- | --- |
| Snabb verdict, inget sparas av /check | FR-2, FR-4, NFR-1, ADR 0004 | Uppfyllt. `check()` läser bara; `/sbom` lägger till en rad i kön och svarar. |
| Registrering exakt en gång | FR-6, ADR 0004 | Uppfyllt. Jobbet tas bort i samma transaktion som registreringen. |
| Flera workers | ADR 0004, NFR-5 | Uppfyllt för kön och notiser (`SKIP LOCKED`). Periodiska jobb rättade i #47 (K-2). |
| Beslutsordning | ADR 0006 | Uppfyllt för det som finns. Licensregeln läggs in på sin plats när FR-60–66 byggs. |
| Okänt beroende tillåts men markeras | FR-3 | Uppfyllt (status `unverified`). |
| Fail open i CI | NFR-6 | Uppfyllt i CI-exemplen, testat i `test_ci_examples`. |
| Flera API-instanser | NFR-5 | Uppfyllt i koden: gränserna räknas i databasen (K-6). |
| Roller | FR-30, FR-35, ADR 0013 | Ej byggt. Koden har fortfarande `owner`/`reporter` plus `is_admin` (K-9). |
| Licenspolicy | FR-60–66, ADR 0011 | Ej byggt. |
| Inga hemligheter i loggar | NFR-11 | Testet `test_logs_hold_no_secrets` hittade en läcka: httpx loggade hela webhook-adressen (en hemlighet för Slack och Teams) på INFO i worker. Rättat: httpx loggar bara varningar. |

Ingen kod bryter mot ett beslut i ADR:erna. Luckorna är de som redan står i 05, avsnitt 4.

## 4. Fynd

Allvarlighet: **Hög** påverkar prestanda eller korrekthet i normal drift, **Medel** vid större volym eller vid
förvaltning, **Låg** är förbättringar.

| Nr | Fynd | Allvar | Åtgärd |
| --- | --- | --- | --- |
| K-1 | `project_dependencies.last_submission_id` saknade index. Varje registrerad SBOM och sårbarhetsskanningen letade rader via den kolumnen, alltså en hel tabellskanning som växer med antalet projekt. | Hög | Rättat i #47 (migrering 0013). |
| K-2 | OSV-uppdatering, gruppsynk och rensning kördes i varje worker. Med tre workers gick tre gruppsynkar mot AD samtidigt. | Medel | Rättat i #47: Postgres advisory lock, ett jobb i taget. |
| K-3 | Om OSV svarade med färre resultat än frågor markerades de saknade paketen som kontrollerade utan sårbarheter. | Medel | Rättat i #47: svaret måste vara komplett, annars görs ett nytt försök senare. |
| K-4 | Uppladdning utan multipart kopierade hela kroppen för varje del (`bytes +=`), kvadratisk tid för stora SBOM:er. | Låg | Rättat i #47 (`bytearray`). |
| K-5 | Ingen lint i CI. | Medel | Rättat i #47: `ruff` (fel, buggmönster, komplexitet högst 17). |
| K-6 | Gränserna för inloggningsförsök och anonym /check ligger i processens minne. Med två API-instanser dubbleras gränsen. | Hög för NFR-5 | Rättat: räknarna ligger i den ologgade tabellen `rate_limits` (glidande fönster), testat med två instanser och en annan process. |
| K-7 | `GET /api/v1/packages` med `status=allowed` eller `blocked` hämtar alla oprövade paket under en namnrymdsregel till Python för att räkna ut status. Långsamt med många paket. | Medel | Rättat: `effective_status_clause` räknar ut status i SQL, mest specifika regeln först. |
| K-8 | `web/routes.py` har 1 169 rader och cirka 100 funktioner. Svårt att hitta och ändra. | Medel | Rättat: uppdelad i `web/auth.py`, `projects.py`, `packages.py`, `rules.py`, `admin.py` och `common.py`. |
| K-9 | Behörighet kontrolleras på flera sätt (`Role.owner`, `is_admin`). ADR 0013 kräver en uppsättning roller. | Medel | Rättat: `require(roll)` i `deps.py`, som alla sidor använder via typerna `Security`, `License` och `Admin`. |
| K-10 | Den periodiska OSV-uppdateringen läser in alla versioner som ska kontrolleras på en gång. Första gången OSV slås på i en stor databas blir det mycket minne. | Låg | Rättat: versionerna läses och kontrolleras 1 000 i taget. |
| K-11 | Jobb som misslyckats fem gånger ligger kvar i kön och syns bara i statistiken. | Låg | Rättat: admin-sidan visar dem och kan köra dem igen eller ta bort dem; mätvärdet `sbominator_ingest_failed_jobs` räknar dem. |
| K-12 | `mypy` ger 74 fel. De flesta är typningsbrus (SQLAlchemy, pydantic), inga visade sig vara buggar. | Låg | Efter 1.0: typkontroll i CI för nya moduler först. |
| K-13 | Namnrymdsregler matchas linjärt per beroende. Reglerna cachas per anrop, så det är snabbt med hundratals regler. | Låg | Accepterat. |

## 5. Det som är bra och ska behållas

- Den snabba vägen läser bara och använder `= ANY(array)`, så antalet frågor beror inte på SBOM:ens storlek.
- Kön i PostgreSQL med `SKIP LOCKED` och `LISTEN/NOTIFY` kräver ingen extra tjänst och tål omstarter.
- `alembic check`, uppgraderingstestet och e2e-testet i CI fångar de fel som är dyrast i drift.
- Inställningar på ett ställe (`config.py`) med tydlig ordning: miljövariabel, hemlig fil, `config.toml`, standard.
- Koden kommenterar *varför*, inte *vad*.

## 6. Regler för 1.0-arbetet

Granskningen ger några regler för koden som byggs till 1.0:

1. Varje kolumn som det söks eller filtreras på får ett index i samma migrering.
2. Periodiska jobb i workern tar ett lås med `only_one()`.
3. Status räknas ut i SQL när en lista filtreras, aldrig genom att hämta alla rader.
4. Ny webbkod läggs i den nya modulen för sitt område, inte i `web/routes.py`.
5. Behörighet kontrolleras bara med `require(roll)`.
6. `ruff` ska vara grönt; ingen funktion över komplexitet 17.
