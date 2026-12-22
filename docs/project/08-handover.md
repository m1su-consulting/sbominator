# SBOMinator – Överlämning till drift

| | |
| --- | --- |
| Steg | 8 av 9 (drift och förvaltning) |
| Status | Godkänd av beställaren 2026-12-20 |
| Bygger på | [02 – Kravspecifikation](02-requirements.md), [03 – Lösningsarkitektur](03-solution-architecture.md), [07 – Kodgranskning](07-code-review.md), [installationsguiden](../install.md), [administratörshandboken](../admin-guide.md) |
| Nästa | 09 – Acceptans |

*English: [docs/en/project/08-handover.md](../en/project/08-handover.md)*

Dokumentet är driftens underlag: vad som körs och var, vad som görs regelbundet, vad som övervakas och vad man gör
när något går fel. Installationen steg för steg står i [installationsguiden](../install.md); här står det som
behövs efter installationen. Det som byggs till 1.0 är markerat *(1.0)*.

## 1. Driftmiljöer

### Delar

| Del | Uppgift | Tillstånd | Antal |
| --- | --- | --- | --- |
| `api` | Svarar byggena: `/api/v1/sbom`, `/check`, `/lookup` | Inget | 1 eller fler (Kubernetes: 2 eller fler för NFR-5) |
| `web` | Webbgränssnittet och inloggningen | Inget (sessionen ligger i en signerad cookie) | 1 eller fler |
| `worker` | Registrerar SBOM:er från kön, hämtar sårbarhetsdata, synkar grupper, skickar notiser, rensar | Inget | 1 eller fler. Periodiska jobb körs i en worker i taget. |
| `migrate` | Uppdaterar databasen och skapar root-kontot, sedan avslutas den | Inget | Körs vid varje start och uppgradering |
| PostgreSQL | All data: beslut, register, historik, kö, notiser | **Allt** | 1 (version 16 testas) |
| Omvänd proxy | HTTPS | Certifikat | Caddy på en server, ingress i Kubernetes |

Allt som ska säkerhetskopieras finns i PostgreSQL. Inställningar och hemligheter ligger utanför databasen och
säkerhetskopieras separat.

### Enskild Linuxserver

Docker Compose-filerna i repot, enligt [installationsguiden](../install.md). Databasen är antingen den medföljande
(`docker-compose.db.yml`) eller organisationens egen.

### Kubernetes

Helm-chartet i `deploy/helm/sbominator` ([ADR 0012](adr/0012-kubernetes-helm-chart.md)): Deployments för api,
web och worker, migreringen som pre-install- och pre-upgrade-Job, Services och en Ingress. Chartet har ingen
databas; det använder en befintlig PostgreSQL. Hemligheter kommer från befintliga Kubernetes Secrets.
Installation och uppgradering: [installationsguiden, del 14](../install.md#14-kubernetes-med-helm). Exempel på
värden: `deploy/helm/sbominator/values.example.yaml`.

### Storlek

Designmålet i kravspecen är 2 000 projekt, 50 000 paket, 500 000 versioner och 20 000 SBOM:er per dygn.

| Installation | Server / repliker | Databas |
| --- | --- | --- |
| Liten (upp till 200 projekt) | 2 vCPU, 4 GB minne, 1 api- och 1 worker-process | 20 GB disk |
| Designmålet | 4 vCPU, 8 GB minne, `API_WORKERS=4`, 2 workers. Kubernetes: 2 api, 1 web, 2 worker. | 4 vCPU, 8 GB minne, 110 GB disk |

Mätt i lasttestet mot en databas i designmålets storlek: en api-container med fyra processer klarar 75–85 SBOM:er
per sekund med 300 komponenter (p99 under 400 ms), och en worker registrerar cirka 3 400 beroenden per sekund
([installationsguiden, del 11](../install.md#11-kapacitet-och-skalning)).
Designmålet är i snitt under en SBOM per sekund, så marginalen är stor.

Det som växer är historiken: varje SBOM sparar en rad per beroende. Vid designmålet blir det i storleksordningen
1 GB per dygn. Sätt därför `SBOMINATOR_HISTORY_RETENTION_DAYS` (till exempel 90) om historiken inte ska sparas för
alltid. Sammanfattningen av varje SBOM sparas ändå. Uppmätt: cirka 200 byte per beroende och SBOM, alltså 1,2 GB
per dygn med 300 beroenden per SBOM.

### Nätverk

| Från | Till | Port | När |
| --- | --- | --- | --- |
| Byggservrar och webbläsare | Proxy eller ingress | 443 | Alltid |
| api, web, worker | PostgreSQL | 5432 | Alltid |
| web | OIDC-utfärdaren (Keycloak, Entra ID) | 443 | Med single sign-on |
| worker | Keycloak admin-API eller AD (LDAPS) | 443 / 636 | Med gruppsynk |
| worker | `api.osv.dev`, eller den interna spegeln (Nexus, Artifactory) | 443 | Med sårbarhetsdata |
| worker | SMTP, webhook-, Slack- och Teams-adresser | 587 / 443 | Med notiser |
| Maskinen med internet | `osv-vulnerabilities.storage.googleapis.com` och den interna spegeln | 443 | Med spegel för miljöer utan internet |

## 2. Driftrutiner

| Rutin | Hur ofta | Hur |
| --- | --- | --- |
| Titta på sidan **Admin** | Dagligen eller när ett larm går | Kön, sårbarhetsdatan, gruppsynken och notiserna ska inte visa fel. |
| Säkerhetskopiering | Varje natt, sparas 30 dagar | `pg_dump -Fc` (se [installationsguiden, del 10](../install.md#10-säkerhetskopiering-och-återläsning)), eller databasplattformens egna säkerhetskopior. I Kubernetes: chartets CronJob (`backup.enabled`) med `pg_dump` till en volym, se [del 14](../install.md#14-kubernetes-med-helm). Kopiera `.env`, `config/` och hemlighetsfilerna till samma säkra ställe. |
| Provåterläsning | Varje kvartal och efter varje huvudversion | Läs tillbaka gårdagens kopia i en tom installation och kontrollera att beslut och projekt finns. Ska gå på under 4 timmar (RTO). CI-jobbet *Restore* gör samma sak automatiskt vid varje ändring av databasschemat och varje vecka. |
| Uppgradering | När en release kommer | Läs release notes, säkerhetskopiera, byt version, starta. `migrate` uppdaterar databasen. Versioner kan hoppas över. Se [stability.md](../stability.md) för vad som får ändras. |
| Sårbarhetsdata utan internet | Varje natt | `osv-download` på maskinen med internet och `osv-upload` till spegeln; workern på servrarna hämtar det som ändrats själv, var sjätte timme ([vulnerability-data.md](../vulnerability-data.md)). |
| Byta hemligheter | Enligt organisationens regler, och när någon med åtkomst slutar | `SBOMINATOR_SECRET_KEY` (loggar ut alla), databaslösenordet, OIDC-klienthemligheten, LDAP-lösenordet, SMTP-lösenordet. Ändra i hemlighetsfilen eller `.env` och starta om. |
| API-nycklar | När en pipeline eller person slutar, annars varje år | Återkalla och skapa nya under **Admin → API keys**. Sidan visar när varje nyckel senast användes. |
| Jobb som misslyckats | Veckovis | Se avsnitt 4, "Kön växer eller jobb misslyckas". |

## 3. Övervakning

### Vad som finns i dag

- **Hälsokontroll:** `GET /healthz` på api och web svarar `{"ok": true, "version": "..."}`. Använd den i
  lastbalanseraren och som liveness probe. Den kontrollerar inte databasen.
- **Loggar:** alla containrar loggar till stdout. Fel loggas med stackspår; hemligheter loggas aldrig (NFR-11).
- **Sidan Admin:** kön, sårbarhetsdatan, senaste gruppsynk och notisregler med fel.
- **Databasen:** frågorna nedan ger samma siffror som larmen behöver.

```sql
-- Kön: väntande, misslyckade och äldsta jobbet
SELECT count(*) FILTER (WHERE attempts < 5) AS pending,
       count(*) FILTER (WHERE attempts >= 5) AS failed,
       min(received_at) FILTER (WHERE attempts < 5) AS oldest
FROM ingest_jobs;

-- Sårbarhetsdatan: när en version senast kontrollerades
SELECT max(vulns_checked_at) FROM package_versions;
```

### Mätvärden

Prometheus-mätvärden på API:ets `/metrics` (NFR-14); listan finns i
[administratörshandboken](../admin-guide.md#mätvärden). Larmen nedan som PromQL:

```
histogram_quantile(0.99, sum by (le) (rate(sbominator_http_request_duration_seconds_bucket{route="/api/v1/sbom"}[10m]))) > 0.5
sbominator_ingest_queue_oldest_seconds > 900
sbominator_ingest_failed_jobs > 0
sbominator_vulnerability_data_age_seconds > 172800
time() - sbominator_group_sync_last_success_timestamp_seconds > 3 * <synkintervall i sekunder>
sbominator_database_up == 0
```

### Larm

| Larm | Gräns | Allvar | Betyder |
| --- | --- | --- | --- |
| `/healthz` svarar inte | 3 försök i rad | Kritiskt | API:t är nere. Byggen släpps igenom, så inget stoppas, men inget kontrolleras heller. |
| Svarstid för `/sbom` | p99 över 500 ms i 10 minuter | Varning | NFR-1 hålls inte. Se avsnitt 4. |
| Kön växer | Äldsta jobbet äldre än 15 minuter | Varning | Nya beroenden syns inte i gränssnittet. Verdict påverkas inte. |
| Misslyckade jobb | Fler än 0 | Varning | En SBOM har inte registrerats. |
| Sårbarhetsdata | Äldre än 48 timmar | Varning | Nya sårbarheter syns inte. |
| Gruppsynk | Ingen lyckad synk på 3 intervall | Varning | Roller och spärrar följer inte katalogen. |
| Databasdisk | Över 80 % | Varning | Sätt eller sänk historikens lagringstid, eller öka disken. |
| Säkerhetskopia | Ingen ny kopia på 26 timmar | Kritiskt | RPO 24 timmar hålls inte. |

## 4. Felsökning

Börja alltid med loggarna: `docker compose logs -f <del>` eller `kubectl logs deploy/<del>`. Vanliga fel vid
installation står i [installationsguiden, del 12](../install.md#12-felsökning).

### Databasen är nere

- **Märks:** `/sbom` och `/check` svarar 5xx, webbgränssnittet visar fel.
- **Påverkan:** byggen som använder CI-exemplen släpps igenom och loggen säger att kontrollen hoppades över
  (NFR-6).
- **Gör:** starta databasen. api, web och worker återansluter själva. Jobb i kön ligger kvar. Om databasen måste
  läsas tillbaka, följ rutinen i avsnitt 2.

### Svaren är långsamma

- Kontrollera processorn på api och databasen. Fler api-processer (`API_WORKERS`) eller repliker hjälper om api
  är mättad.
- Kontrollera att `migrate` har körts klart (`docker compose ps`): ett saknat index gör frågorna långsamma.
- Väldigt stora SBOM:er (tusentals komponenter) tar längre tid. Gränsen sätts med `SBOMINATOR_MAX_SBOM_BYTES`.

### Kön växer eller jobb misslyckas

- **Märks:** nya beroenden syns inte i gränssnittet, och Admin visar väntande eller misslyckade jobb.
- **Gör:** kontrollera att worker körs (`docker compose logs worker`). Starta fler workers om kön bara är lång.
- Ett jobb försöks fem gånger med växande paus. Felet står i `ingest_jobs.last_error`. När orsaken är åtgärdad,
  kör jobben igen:

  ```sql
  UPDATE ingest_jobs SET attempts = 0, run_after = now() WHERE attempts >= 5;
  ```

### Inloggning med single sign-on fungerar inte

- **Märks:** "The sign-in service could not be reached", eller att alla skickas tillbaka till inloggningen.
- **Gör:** `docker compose logs web` anger orsaken (certifikat, fel adress, fel klienthemlighet). Se
  [sso.md](../sso.md).
- **Komma in under tiden:** root-kontot loggar in med lösenord även när lokal inloggning är avstängd
  (`SBOMINATOR_ROOT_LOGIN`, på som standard). Byggena påverkas inte; de använder API-nycklar.

### Gruppsynken har stannat

- **Märks:** Admin visar en gammal "Last sync", och loggen säger "Group sync stopped".
- **Påverkan:** användarna behåller sina roller. Ingen spärras eller får nya roller förrän synken fungerar igen.
- **Gör:** kontrollera att workern når Keycloak eller AD, och att lösenordet för bindningen inte har gått ut.

### Sårbarhetsdata uppdateras inte

- **Märks:** larmet om sårbarhetsdatans ålder, eller "OSV lookup failed" i workerns logg.
- **Påverkan:** verdict påverkas inte (sårbarheter blockerar bara om det är påslaget). Nya sårbarheter syns inte.
- **Gör:** kontrollera att `api.osv.dev` eller spegeln går att nå. Om internet saknas eller OSV är nere länge, byt
  till spegeln (`SBOMINATOR_OSV_SOURCE=local`, se [vulnerability-data.md](../vulnerability-data.md)).

### Notiser kommer inte fram

- **Märks:** under **Admin → Notifications** visar regeln antal misslyckade försök och det senaste felet.
- **Gör:** kontrollera SMTP-inställningarna eller att webhook-adressen går att nå från workern. En regel som
  misslyckas försöks igen med växande paus, högst en timme. Händelser rensas efter
  `SBOMINATOR_NOTIFICATION_RETENTION_DAYS` (30 dagar).
