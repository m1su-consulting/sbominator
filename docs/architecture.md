# Arkitektur och prestanda

*English: [docs/en/architecture.md](en/architecture.md)*

SBOMinator körs som fyra sorters processer från **en avbildning**. Svarsvägen för CI hålls kort och läser bara;
allt som skriver sker efteråt i en worker. Den formella systemarkitekturen finns i
[projektdokumenten](project/04-system-architecture.md).

![Containrar](architecture.png)

```mermaid
flowchart LR
    ci["CI-pipelines<br/>POST /api/v1/sbom, /check"]
    users["Säkerhetspersonal och läsare<br/>webbläsare"]
    nexus[("Nexus raw-repo<br/>OSV-zip-filer (offline)")]
    osv["api.osv.dev<br/>(online)"]

    subgraph compose["docker compose"]
        proxy["proxy<br/>Caddy: HTTPS, gzip,<br/>routar per sökväg"]
        api["api<br/>uvicorn x 4 processer<br/>svar som bara läser"]
        web["web<br/>uvicorn x 2<br/>gränssnitt"]
        worker["worker x N<br/>registrerar SBOM:er,<br/>skannar sårbarheter"]
        migrate["migrate<br/>alembic, körs en gång"]
        db[("Postgres 16<br/>inställd<br/>+ kön ingest_jobs")]
    end

    ci -- "/api/*" --> proxy
    users -- "/*" --> proxy
    proxy -- "/api/*, /docs" --> api
    proxy -- "allt annat" --> web
    api -- "SELECT (svar)<br/>INSERT jobb + NOTIFY" --> db
    web -- "läser / skriver beslut" --> db
    db -- "LISTEN/NOTIFY<br/>SKIP LOCKED" --> worker
    worker -- "paket, versioner,<br/>inskickningar" --> db
    worker -. "osv-sync" .-> nexus
    worker -. "API-läge" .-> osv
    migrate --> db
```

| Tjänst | Kommando | Vad den gör |
|---|---|---|
| `proxy` | Caddy | En adress med HTTPS och komprimering. `/api/*`, `/docs` och `/openapi.json` går till `api`, resten till `web`. |
| `api` | `uvicorn --factory sbominator.main:create_api_app --workers 4` | Bara REST-API:et. Bedömer SBOM:er och lägger dem i kö. Skala med `API_WORKERS`. |
| `web` | `uvicorn --factory sbominator.main:create_web_app --workers 2` | Bara gränssnittet. Långsamma sidor konkurrerar aldrig med CI-anrop. |
| `worker` | `python -m sbominator.worker` | Registrerar köade SBOM:er och slår upp sårbarheter. Skala med `docker compose up --scale worker=3`. |
| `migrate` | `alembic upgrade head` | Körs en gång innan de andra startar, så att flera containrar aldrig migrerar samtidigt. |
| `db` | Postgres 16 | Inställd för en liten OLTP-last (se `docker-compose.db.yml`; eller använd en egen PostgreSQL). Håller också jobbkön. |

Avbildningens standardkommando kör fortfarande allt i en process (API, gränssnitt och en worker-tråd), vilket
räcker för att prova eller för små installationer.

## Svarsvägen

![POST /api/v1/sbom](sbom-flow.png)

```mermaid
sequenceDiagram
    autonumber
    participant CI as CI-pipeline
    participant P as proxy
    participant A as api
    participant DB as Postgres
    participant W as worker
    CI->>P: POST /api/v1/sbom?project=acme/shop
    P->>A: skickar vidare
    A->>A: tolkar SBOM (purl-cache)
    A->>DB: 4 SELECT: paket, regler, versioner, sårbarheter
    A->>DB: INSERT ingest_jobs + NOTIFY
    A-->>CI: svar (allowed / blocked), ungefär 10–70 ms
    DB-->>W: NOTIFY väcker workern
    W->>DB: tar jobbet (FOR UPDATE SKIP LOCKED)
    W->>DB: registrerar nya paket och versioner, inskickning, projektets användning, raderar jobbet (en transaktion)
    W->>DB: sårbarheter för de nya versionerna (OSV, lokalt eller API)
```

Okända beroenden tillåts tills någon blockerar dem, så svaret behöver inte ha dem i databasen.
`POST /api/v1/sbom` gör därför exakt det som `/check` gör, ett fåtal frågor som bara läser, plus en enda `INSERT`
av den tolkade SBOM:en i tabellen `ingest_jobs`, och svarar. Svaret innehåller `job_id` i stället för
`submission_id`.

Workern registrerar sedan nya paket och versioner, sparar inskickningen för projektet och raderar jobbet i en
transaktion, så att ett jobb utförs exakt en gång även med flera workers. Jobb som misslyckas försöks igen med
ökande väntetid (5 försök); sidan Admin visar kön. En äldre SBOM som behandlas efter en nyare för samma projekt
sparas, men ersätter inte den nyare som projektets aktuella läge.

`?wait_for_vulnerabilities=true`, eller `SBOMINATOR_INGEST=inline`, ger det gamla beteendet: registrera och slå upp
sårbarheter innan svaret.

### Det som gör det snabbt

- **Inga skrivningar före svaret.** Registreringen flyttades till workern.
- **Fyra frågor per SBOM**, oavsett storlek. Listor skickas som en Postgres-array (`= ANY(:array)`) i stället för
  `IN (…)` med en parameter per värde, vilket kostade mer än själva frågorna för stora SBOM:er.
- **Bara versionerna i SBOM:en läses in**, inte alla versioner som någonsin setts av de paketen.
- **Arbetet körs utanför event-loopen**, och databasanslutningen lämnas tillbaka till poolen innan svaret skickas.
  Tidigare tömde 20 parallella anrop anslutningspoolen.
- **API-nycklar skrivs högst var femte minut** (`last_used_at`), inte vid varje anrop.
- **Tolkade purl:er cachas** i varje process; CI-pipelines skickar samma om och om igen.
- Svaren serialiseras med standardbibliotekets `json`-modul.

### Mätningar

På en virtuell molnmaskin med 4 kärnor, allt (Postgres, server, lastgenerator) på samma maskin, en
uvicorn-process om inget annat anges:

| | Före | Efter |
|---|---|---|
| `POST /sbom`, 2 000 komponenter | 770 ms | 67 ms |
| `POST /check`, 2 000 kända komponenter | 150 ms | 62 ms |
| `POST /sbom`, 200 komponenter | 15 ms | 9 ms |
| 20 parallella `/sbom`-anrop, 200 komponenter, 1 process | fel (anslutningspoolen tömd) | 72 anrop/s |
| 20 parallella `/sbom`-anrop, 200 komponenter, 4 processer | – | 204 anrop/s, p50 38 ms |
| Worker, registrering | ungefär 2 900 beroenden/s | ungefär 5 600 beroenden/s per worker |

### Lasttest före 1.0

`scripts/loadtest.py` skickar SBOM:er från många parallella klienter under en tid och rapporterar genomströmning,
svarstider och fel; kör det mot en testinstallation (det skapar projekt och paket):

```sh
python scripts/loadtest.py --url https://sbominator-test.example.com --key sbom_... \
    --concurrency 20 --duration 60 --components 200 --max-p99-ms 1000
```

Resultat på samma maskin med 4 kärnor, med 3 API-processer, Postgres, workern och lastgeneratorn som delar på
kärnorna (2 000 kända paket, 2 % aldrig sedda förut, vart femtionde paket blockerat):

| Test | Resultat |
|---|---|
| `POST /sbom`, 200 komponenter, 10 klienter, 2 minuter | 137 anrop/s (27 000 komponenter/s), p50 58 ms, p99 220 ms, 0 fel av 16 431 |
| `POST /sbom`, 200 komponenter, 20 klienter, 30 s | 99 anrop/s, p50 188 ms, p99 445 ms, 0 fel (processorn mättad) |
| `POST /check`, 2 000 komponenter, 4 klienter, 20 s | 28 anrop/s (57 000 komponenter/s), p50 126 ms, p99 292 ms, 0 fel |
| API:ets minne under körningen på 2 minuter | oförändrat (428 MB för 3 processer) |
| Worker, registrering | ungefär 5 900 beroenden/s per worker; 3 workers ungefär 16 700/s, inga låskonflikter |

Svaren förblev lika snabba medan 15 000 SBOM:er väntade i kön: API:et väntar aldrig på workern. Under ihållande last
som ovan hinner en worker inte med (den registrerar ungefär 29 SBOM:er med 200 komponenter per sekund). Kön växer då,
men inget går förlorat; lägg till workers med `docker compose up -d --scale worker=3` om sidan Admin visar SBOM:er
som väntar länge.

### Dimensionering

- Databasanslutningar: `api` använder upp till `API_WORKERS × (DB_POOL_SIZE + DB_MAX_OVERFLOW)` = 4 × 20 = 80,
  `web` 2 × 10 = 20, varje worker 4. Håll summan under Postgres `max_connections` (200).
- Ge Postgres ungefär en fjärdedel av värdens RAM som `shared_buffers` och ungefär tre fjärdedelar som
  `effective_cache_size`; standardvärdena förutsätter ungefär 4 GB.
- Om sidan Admin visar SBOM:er som väntar länge, lägg till workers. Om CI-anropen blir långsamma, höj `API_WORKERS`
  (ungefär en per processorkärna).
