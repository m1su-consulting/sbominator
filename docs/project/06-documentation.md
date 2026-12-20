# SBOMinator – Dokumentation

| | |
| --- | --- |
| Steg | 6 av 9 (dokumentationsspecialist) |
| Status | Godkänd av beställaren 2026-12-20 |
| Bygger på | [01 – Beställning](01-order.md), [02 – Kravspecifikation](02-requirements.md), [05 – Testplan](05-test-plan.md) |
| Nästa | 07 – Kodgranskning |

*English: [docs/en/project/06-documentation.md](../en/project/06-documentation.md)*

Dokumentet listar SBOMinators dokumentation, vem varje del är till för, vad som saknas till 1.0.0 och reglerna som
håller den korrekt. Beställningen kräver dokumentation för båda miljöerna, Kubernetes och en enskild Linuxserver
(01, Ramar; NFR-17), på svenska med en engelsk kopia.

## 1. Läsare

| Läsare | Behov | Börjar i |
| --- | --- | --- |
| Säkerhetspersonal (security) | Granska nya beroenden, tillåta och blockera, förstå sårbarheter | [Användarhandboken](../user-guide.md) |
| Licensgranskare (license) | Godkänna licenser, se var en licens används | [Användarhandboken](../user-guide.md), avsnitt 6 |
| Utvecklare och CI-ansvariga | Anropa API:et från en pipeline, förstå ett blockerat bygge, kontrollera lokalt | [README](../../README.md): API, CI-pipelines |
| Administratörer (admin) | Användare, grupper, nycklar, notiser, sårbarhetsdata, hälsa | [Administratörshandboken](../admin-guide.md) |
| Driftpersonal | Installera, konfigurera, uppgradera, säkerhetskopiera, skala, felsöka, på server eller i Kubernetes | [Installation](../install.md) |
| Bidragsgivare | Bygga, testa och ändra koden | [CONTRIBUTING](../../CONTRIBUTING.md), [arkitektur](../architecture.md) |
| Beställaren och revisorer | Vad som beställts, beslutats och verifierats | [Projektdokumenten](README.md) |

## 2. Dokumenten

| Dokument | Läsare | Innehåll | Läge inför 1.0.0 |
| --- | --- | --- | --- |
| [README](../../README.md) | Alla, utvecklare | Vad systemet är, roller, varje API-anrop, CI-jobb för GitHub Actions, GitLab CI och Jenkins, hur beslut fungerar, inställningstabell | CI-exemplen måste släppa igenom vid fel (NFR-6); roller och licenser ska in |
| [Användarhandbok](../user-guide.md) | security, license, read | Sidorna, beslut om beroenden, sårbarheter, licenser, projekt, historik, notiser, lokal kontroll | **Ny.** Avsnitt om licenser och roller märkta *1.0* tills de är byggda |
| [Administratörshandbok](../admin-guide.md) | admin | Root, användare och gruppkopplingar, API-nycklar, notiser, sårbarhetsdata, licenspolicy, övervakning, export | **Ny.** Mätvärden och Kubernetes-kommandon märkta *1.0* |
| [Installation](../install.md) | Driftpersonal | Enskild server med Docker Compose: snabbstart, databas, HTTPS, inställningar, SSO, notiser, OSV, CI, uppgradering, säkerhetskopiering, kapacitet, felsökning | Kubernetes med Helm finns i del 14. Dimensioneringstabell från NFR-3. Tider för återläsning mot RPO/RTO |
| [Single sign-on](../sso.md) | Driftpersonal, admin | Keycloak, Keycloak framför AD, AD via LDAP, Entra ID, gruppsynk | Rollnamnen i 1.0 |
| [Notiser](../notifications.md) | Driftpersonal, admin | Kanaler, händelser, regler, sammanställningar, e-post | Licenshändelser, notiser per roll |
| [Sårbarhetsdata](../vulnerability-data.md) | Driftpersonal | OSV online och offline, det fristående verktyget för hämtning och uppladdning, Nexus och Artifactory | Klar |
| [Stabilitetslöfte](../stability.md) | Integratörer | Vad som får ändras i mindre och större versioner | Licens-API och rollnamn (gamla namn till 2.0) |
| [Arkitektur](../architecture.md) | Bidragsgivare, driftpersonal | Processer, kö, diagram, mätningar | Länk till projektdokumenten |
| [Lokal testning](../local-testing.md) och [demo](../../demo/README.md) | Bidragsgivare, utvärderare | Köra stacken och en demo med Keycloak och Nexus | Klar |
| [CHANGELOG](../../CHANGELOG.md) och GitHub-releaser | Driftpersonal | Vad som ändrats i varje version, uppgraderingsanvisningar | Release notes för 1.0.0, se avsnitt 4 |
| [CONTRIBUTING](../../CONTRIBUTING.md), ärendeformulär, [SECURITY](../../SECURITY.md) | Bidragsgivare, rapportörer | Hur man rapporterar, önskar och bidrar | Klart i PR 46 (NFR-19) |
| [API-specifikation](openapi.json) | Integratörer | Varje endpoint och schema | Hålls aktuell av ett test |
| [Projektdokument](README.md) | Beställaren | Steg 1 till 9 | Pågår |

## 3. Regler för dokumentationen

- **Språk:** svenska, med en engelsk kopia av varje dokument under `docs/en/`. Båda uppdateras i samma pull
  request. Enkelt och kort. En uppgift per avsnitt, numrerade steg där ordningen spelar roll. Filer som GitHub
  visar för alla besökare (CHANGELOG, CONTRIBUTING, SECURITY, ärendeformulär) samt gränssnitt, kod och
  commit-meddelanden är på engelska.
- **Båda miljöerna:** varje driftuppgift (installera, konfigurera, uppgradera, säkerhetskopiera, läsa tillbaka,
  skala, felsöka) beskrivs för en enskild Linuxserver och för Kubernetes. Kommandona är för Linux.
- **Testade exempel:** kommandon och inställningar i dokumentationen hämtas från det som testerna och
  end-to-end-jobbet kör. `config.example.toml` kontrolleras av ett test, och API-specifikationen av ett annat.
- **Med koden:** en pull request som ändrar beteende, en inställning, API:et eller gränssnittet uppdaterar
  dokumentationen i samma pull request och lägger till en rad i CHANGELOG (CONTRIBUTING.md säger det).
- **Versionsmärkt:** en funktion som inte är släppt än märks med versionen den kommer i, till exempel *(1.0)*.
  Märkningen tas bort i releasen som för in den.
- **Skärmbilder:** README och handböckerna har skärmbilder i `docs/images/`, som båda språken delar eftersom
  gränssnittet är på engelska. De tas med demodatan (`scripts/demo_data.py`) i 1280 punkters bredd och dubbel
  upplösning. En pull request som ändrar en sida märkbart tar om bilden av den.
- **Inga hemligheter:** exemplen använder `example.com`, `acme` och platshållare för nycklar (`sbom_...`).

## 4. Release notes

Varje release har release notes i `CHANGELOG.md`, enligt upplägget i [Keep a Changelog](https://keepachangelog.com):

- **Upgrade notes** först: migreringar, ändrade standardvärden, allt som driften måste göra.
- Sedan *Added*, *Changed*, *Deprecated*, *Removed*, *Fixed* och *Security*.
- Docker-arbetsflödet kopierar avsnittet till GitHub-releasen när releasen skapas.

**Release notes för 1.0.0** innehåller dessutom:

- stabilitetslöftet från och med 1.0.0, med länk till stability.md;
- rollbytet (owner till security, reporter till read) och att de gamla namnen accepteras fram till 2.0;
- licenspolicyn, avstängd som standard;
- Helm-chartet;
- en sammanfattning av testrapporten (steg 9) och de kända luckor som beställaren accepterat.

## 5. Det som återstår till 1.0.0

1. Kubernetes-delen av installationsguiden, skriven tillsammans med Helm-chartet (NFR-7, NFR-17), inklusive
   säkerhetskopiering och återläsning med tiderna från återläsningsövningen (NFR-12). *Klart (del 14), utom
   tiderna från övningen.*
2. Dimensioneringstabell från kapacitetstestet (NFR-3), och drift med flera API-instanser (NFR-5).
3. CI-exempel i README och `examples/` som släpper igenom vid fel (NFR-6).
4. Roller och licenser i README, sso.md, notifications.md och stability.md, när de är byggda.
5. Mätvärden i administratörshandboken (NFR-14).
6. Ta bort märkningarna *(1.0)* och skriv release notes för 1.0.0.

Dokumentationen kontrolleras vid acceptansen (steg 9) genom att installationsguiden följs på en ren server och ett
rent kluster (testplanen, avsnitt 5).
