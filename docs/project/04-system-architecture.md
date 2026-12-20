# SBOMinator – Systemarkitektur och API-specifikation

| | |
| --- | --- |
| Steg | 4 av 9 (mjukvaruarkitekt) |
| Status | Godkänd av beställaren 2026-12-20 |
| Bygger på | [02 – Kravspecifikation](02-requirements.md), [03 – Lösningsarkitektur](03-solution-architecture.md) |
| Nästa | [05 – Testplan](05-test-plan.md) |

*English: [docs/en/project/04-system-architecture.md](../en/project/04-system-architecture.md)*

Dokumentet beskriver hur SBOMinator är byggt inuti: delarna, datan, hur ett svar tas fram och de publika
gränssnitten. Skälen till varje val finns i [beslutsposterna (ADR)](adr/README.md). Svarsvägen och dess mätningar
beskrivs mer ingående i [architecture.md](../architecture.md).

## 1. Delar

```mermaid
flowchart TB
    subgraph entry["Ingångar (en avbildning, ADR 0004)"]
        apiapp["API-app<br/>sbominator/api"]
        webapp["Webbgränssnitt<br/>sbominator/web"]
        worker["Worker<br/>sbominator/worker.py"]
        cli["Kommandorad<br/>sbominator/cli.py"]
    end
    subgraph services["Tjänster (sbominator/services)"]
        sbom["sbom<br/>tolkar CycloneDX, SPDX"]
        evaluate["evaluate<br/>svar, registrering"]
        ranges["ranges<br/>versionsregler, företräde"]
        ns["namespaces<br/>namespace-regler"]
        osv["osv, osv_local<br/>sårbarheter"]
        ingest["ingest<br/>jobbkö"]
        history["history<br/>ögonblicksbilder, skillnader"]
        notify["notify<br/>notiser"]
        oidc["oidc, groupsync<br/>inloggning, roller"]
        policy["policy<br/>export, import"]
    end
    core["models, db, config, security, deps"]
    db[("PostgreSQL")]

    apiapp --> sbom & evaluate & ingest & history & policy
    webapp --> evaluate & ns & ranges & history & notify & oidc & policy
    worker --> ingest & evaluate & osv & notify & oidc
    cli --> osv & oidc & policy
    services --> core --> db
```

| Del | Ansvar | Krav |
| --- | --- | --- |
| API-app | REST-API under `/api/v1`: check, sbom, lookup, packages, historik, policy | FR-1–6, FR-15, FR-34 |
| Webbgränssnitt | Sidor för varje roll, inloggning, CSRF, sessioner | FR-10–33, FR-40–42 |
| Worker | Tar SBOM-jobb, registrerar beroenden, slår upp sårbarheter, skickar notiser, synkar grupper, gallrar historik | NFR-4, FR-6, FR-40, FR-50 |
| Kommandorad | `init`, `create-user`, `set-password`, `create-api-key`, `group-sync`, `scan-vulns`, `osv-*` | FR-33, FR-51, FR-52 |
| `sbom` | Gör om CycloneDX (JSON, XML) och SPDX (JSON) till en lista med beroenden som package URL:er | FR-1 |
| `evaluate` + `ranges` + `namespaces` | Bestämmer varje beroendes status enligt företrädesordningen i [ADR 0006](adr/0006-decision-precedence.md) | FR-2, FR-3, FR-10–13 |
| `osv`, `osv_local` | Sårbarheter från OSV-API:et eller en lokal kopia, CVSS, valfri blockering | FR-50–53 |
| `notify` | Gör om granskningshändelser till notiser, grupperar dem, försöker leverera igen | FR-40–42 |
| `oidc`, `groupsync` | OIDC-inloggning, gruppkopplingar, synk från Keycloak eller LDAP, kombinerbara roller ([ADR 0013](adr/0013-combinable-roles.md)) | FR-30–33, FR-35 |

## 2. Data

```mermaid
erDiagram
    PROJECT ||--o{ SBOM_SUBMISSION : "tar emot"
    SBOM_SUBMISSION ||--o{ SUBMISSION_DEPENDENCY : "ögonblicksbild"
    PROJECT ||--o{ PROJECT_DEPENDENCY : "använder nu"
    PACKAGE ||--o{ PACKAGE_VERSION : "har"
    PACKAGE ||--o{ RANGE_RULE : "regler"
    PACKAGE_VERSION ||--o{ VERSION_VULNERABILITY : ""
    VULNERABILITY ||--o{ VERSION_VULNERABILITY : ""
    PACKAGE_VERSION ||--o{ PROJECT_DEPENDENCY : ""
    PACKAGE_VERSION ||--o{ SUBMISSION_DEPENDENCY : ""
    NAMESPACE_RULE }o..o{ PACKAGE : "täcker via prefix"
    USER ||--o{ AUDIT_EVENT : "utför"
    GROUP_LINK }o..o{ USER : "ger roll"
```

| Tabell | Innehåller |
| --- | --- |
| `packages`, `package_versions` | Registret: varje paket (package URL utan version) och version, dess beslut och skäl |
| `range_rules`, `namespace_rules`, `internal_namespaces` | Regler för versionsintervall och namespaces, och vilka namespaces som är egna |
| `projects`, `project_dependencies` | Projekt per sökväg, och vad varje projekt använder nu |
| `sbom_submissions`, `submission_dependencies` | Varje inskickad SBOM med gren, commit och pipeline, och varje beroendes status vid tillfället |
| `vulnerabilities`, `version_vulnerabilities`, `osv_affected`, `osv_imports` | OSV-data, matchade versioner och den lokala kopian |
| `users`, `group_links`, `api_keys` | Konton, kopplingar från grupp till roll, hashade API-nycklar |
| `audit_events` | Varje ändring: vem, när, vad, varför |
| `ingest_jobs`, `notification_events`, `notification_rules` | Jobbkö, notiser som väntar på att skickas, notisregler |

Schemat ändras bara genom numrerade Alembic-migreringar (`migrations/versions`, i dag 0001–0012). Varje release
kör dem vid start, och uppgraderingstestet i CI installerar varje release sedan 0.1.0 och uppgraderar den till den
aktuella koden (NFR-13).

## 3. Så tas ett svar fram

1. SBOM:en tolkas till package URL:er. Okända format och trasiga filer får ett 4xx-svar.
2. Fyra frågor hämtar paketen, deras regler, versionerna i SBOM:en och deras sårbarheter.
3. Varje beroende får status, skäl och anteckning enligt företrädesordningen i [ADR 0006](adr/0006-decision-precedence.md).
4. Svaret är *blocked* om något beroende är blockerat, annars *allowed*.
5. För `/sbom` läggs den tolkade SBOM:en i kö, och workern registrerar den efteråt ([ADR 0003](adr/0003-read-only-verdict-and-worker.md)).

Förloppet och tiderna finns i [architecture.md](../architecture.md).

## 4. Publika gränssnitt

Det här är gränssnitten som andra bygger på. De ändras bara enligt [stabilitetslöftet](../stability.md): inga
bakåtinkompatibla ändringar inom en huvudversion (NFR-15).

| Gränssnitt | Specifikation |
| --- | --- |
| REST-API `/api/v1` | **[openapi.json](openapi.json)** (OpenAPI 3.1). Den genereras från koden av `scripts/export_openapi.py`, och ett test fallerar om den är inaktuell. Den kan också bläddras i på ett körande system under `/docs`. |
| Inställningar | Inställningstabellen i [README](../../README.md) och [config.example.toml](../../config.example.toml) ([ADR 0010](adr/0010-configuration.md)) |
| Kommandorad | `python -m sbominator.cli --help` och [stability.md](../stability.md) |
| Webhook-meddelanden | [notifications.md](../notifications.md) |
| Containeravbildning | `ghcr.io/m1su-consulting/sbominator:<version>` för amd64 och arm64 |

### Översikt över REST-API:et

| Metod och sökväg | Behörighet | Vad den gör | Krav |
| --- | --- | --- | --- |
| `POST /api/v1/check` | Ingen (begränsad) eller nyckel | Svar för en SBOM, sparar inget | FR-4 |
| `POST /api/v1/sbom?project=…` | API-nyckel | Svar för ett projekts SBOM, köas för registrering. Valfria `ref`, `commit`, `pipeline_url`. | FR-2, FR-6, FR-23 |
| `GET /api/v1/lookup?purl=…` | Nyckel eller session | Status för en paketversion | FR-5 |
| `GET /api/v1/packages` | Nyckel eller session | Paket och deras status, filtrerbart | FR-20 |
| `GET /api/v1/submissions?project=…` | Nyckel eller session | Ett projekts SBOM-historik | FR-23 |
| `GET /api/v1/submissions/{id}` | Nyckel eller session | En SBOM som den var, och vad som ändrats | FR-23 |
| `GET /api/v1/policy` | Nyckel eller session | Export av alla beslut | FR-15 |
| `POST /api/v1/policy` | Nyckel med admin-behörighet | Import av beslut | FR-15 |

Varje svar som bedömer beroenden har samma form: `verdict`, antal, och per beroende dess `purl`, `status`
(`allowed`, `blocked` eller `unverified`), `reason`, `note`, om det är nytt (`new`) och dess `vulnerabilities`.

## 5. Ändringar som behövs till 1.0.0

Kraven som inte är uppfyllda än (02, avsnitt 5) kräver de här ändringarna. Var och en beskrivs i en egen
beslutspost eller nedan.

| Ändring | Krav | Utformning |
| --- | --- | --- |
| Licenser i SBOM-tolken, en licenskolumn per version, och regler för godkända licenser för alla projekt eller per projektsökväg, på en licenssida för license-rollen | FR-60–66 | [ADR 0011](adr/0011-licence-policy.md) |
| Fyra kombinerbara roller (security, license, read, admin) i stället för owner, reporter och en admin-flagga. Migrering av befintliga användare | FR-30, FR-35 | [ADR 0013](adr/0013-combinable-roles.md) |
| Helm-chart, testat i CI på kind | NFR-7, NFR-17 | [ADR 0012](adr/0012-kubernetes-helm-chart.md) |
| CI-exempel som släpper igenom bygget när SBOMinator inte går att nå | NFR-6 | Varje exempel behandlar timeout, anslutningsfel eller 5xx-svar som en överhoppad kontroll och skriver en varning. Bara `verdict: blocked` fäller jobbet. |
| Mätvärden | NFR-14 | En `/metrics`-endpoint i Prometheus-format: antal anrop och svarstid per route, svar per utfall, köns längd, workerns eftersläpning, misslyckade notiser. Bara API:et har den, och den kan stängas av. |
| Flera API-instanser | NFR-5 | Inloggningsspärren och gränsen för anonyma kontroller räknas i dag per process. De flyttas till en tabell i PostgreSQL, så att alla instanser räknar lika. Testas med två API-containrar bakom proxyn. |
| SPDX tag-value | FR-1a | En andra SPDX-tolk för textformatet, som ger samma beroenden. |
| Återläsningstest | NFR-12 | Ett CI-jobb som säkerhetskopierar en fylld databas, läser tillbaka den i en ny och kör uppgraderingstestet mot den. |

## 6. Beställarens beslut

Beslutat 2026-12-20:

- **Licensuttryck (ADR 0011):** två licenser behandlas som två licenser. Varje licens i ett uttryck måste vara
  godkänd, även med `OR`.
- **Inga undantag per paket från licenspolicyn (FR-62),** och `unknown` är en licens som kan godkännas (FR-63).
- **Mätvärden:** Prometheus-format räcker för övervakning.
- **Roller:** fyra roller som kan kombineras ([ADR 0013](adr/0013-combinable-roles.md)).
