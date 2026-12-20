# Stabilitet och uppgraderingar

*English: [docs/en/stability.md](en/stability.md)*

Från version 1.0.0 följer SBOMinator [semantisk versionering](https://semver.org/) strikt. Den här sidan säger vad
det omfattar, så att du vet vad du kan bygga på (CI-pipelines, skript, webhook-mottagare, konfiguration) och vad
som kan ändras.

## Kortversionen

| Versionsändring | Exempel | Vad det betyder för dig |
|-----------------|---------|-------------------------|
| Patch | 1.0.0 → 1.0.1 | Bara rättningar. Uppgradera utan att läsa något. |
| Mindre (minor) | 1.0.x → 1.1.0 | Nya funktioner. Allt som fungerade fortsätter fungera. Läs CHANGELOG för nya alternativ. |
| Större (major) | 1.x → 2.0.0 | Något publikt ändras eller försvinner. CHANGELOG säger vad och hur du flyttar. |

Varje uppgradering är: byt avbildningens tagg, `docker compose pull && docker compose up -d`. Databasmigreringar
körs av sig själva. Du kan hoppa över versioner: att gå från valfri 1.x till valfri senare 1.x i ett steg stöds och
testas.

## Vad som är publikt (stabilt inom en huvudversion)

### API:et under `/api/v1`

Endpoints, deras parametrar och fälten i deras svar:

| Endpoint | |
|----------|---|
| `POST /api/v1/sbom?project=<sökväg>` | Svar för en SBOM, och registrering för projektet. |
| `POST /api/v1/check` | Svar för en SBOM, inget sparas. Valfritt `project=<sökväg>` för projektets licensregler. |
| `GET /api/v1/lookup?purl=<purl>` | Svar för en paketversion. |
| `GET /api/v1/packages` | Paket och deras beslut. |
| `GET /api/v1/submissions`, `GET /api/v1/submissions/<id>` | Ett projekts SBOM-historik, och en SBOM som den var. |
| `GET /api/v1/licenses`, `GET /api/v1/licenses/<licens>/projects` | Licenser som används och regler, och vilka projekt som använder en licens. |
| `GET /api/v1/policy`, `POST /api/v1/policy` | Export och import av beslut, även licensregler. |

Inom 1.x:

* Fält tas aldrig bort eller byter namn, och byter aldrig typ eller betydelse. `verdict` förblir `allowed` eller
  `blocked`, ett beroendes `status` förblir `allowed`, `blocked` eller `unverified` (släpps igenom, men ingen har
  beslutat om det än), och HTTP-statuskoderna förblir desamma.
* **Nya fält kan läggas till** i svar, och nya valfria parametrar i anrop. Skriv klienter som ignorerar fält de inte
  känner till.
* Nya värden kan dyka upp i fält som beskriver något öppet (`origin`, `reason`, sårbarheters `severity` från OSV),
  men inte i `verdict` eller `status`.
* `X-API-Key` förblir sättet att autentisera.

En bakåtinkompatibel ändring får ett nytt prefix (`/api/v2`), och `/api/v1` fortsätter fungera i minst en
huvudversion till.

Den maskinläsbara beskrivningen finns på `/openapi.json` och i [API-specifikationen](project/openapi.json). De
interaktiva sidorna (`/docs`) är en bekvämlighet, inte en del av löftet.

### Inställningar

* Varje dokumenterad inställning behåller sitt namn, sin betydelse och sitt standardvärde: miljövariablerna
  `SBOMINATOR_*`, samma namn i `config.toml` (även tabellnamnen), och hemlighetsfiler i `/run/secrets`.
* Ordningen de gäller i (miljö, `.env`, hemlighetsfiler, `config.toml`, standard) förblir densamma.
* En ny inställning har alltid det gamla beteendet som standard.
* En inställning som ska bort **markeras som föråldrad** först: den fortsätter fungera resten av huvudversionen, och
  en varning loggas vid start.

### Kommandorad

Kommandona i `python -m sbominator.cli` (`init`, `create-user`, `set-password`, `create-api-key`, `group-sync`,
`scan-vulns`, `osv-import`, `osv-sync`, `osv-mirror`, `osv-download`, `osv-upload`), deras flaggor och deras
slutkoder (0 är lyckat). Utdata för människor kan ändras; tolka den inte maskinellt.

### Roller

Rollnamnen `admin`, `security`, `license` och `read` i gruppkopplingar och på kommandoraden. Namnen från före 1.0,
`owner` (security) och `reporter` (read), accepteras fram till 2.0.

### Webhooks

JSON-bodyn i webhook-notiser (`source`, `title`, `url`, `events` med `id`, `kind`, `project`, `severity`,
`created_at`, `text` och händelsens egna fält), headrarna `X-SBOMinator-Event` och `X-SBOMinator-Signature`
(HMAC-SHA256 av bodyn), och händelsetyperna `new_dependencies`, `sbom_blocked`, `vulnerability`, `decision`,
`license_not_approved`, `license_decision` och `admin`. Nya typer och nya fält kan läggas till. Meddelanden i Slack, Teams och e-post är till för människor och kan
ändra formulering och utseende.

### Containeravbildning och Compose-filer

* Avbildningen `ghcr.io/m1su-consulting/sbominator` med taggarna `X.Y.Z` (flyttas aldrig efter release), `latest`
  (den senaste releasen) och `edge` (huvudgrenen, inte för produktion).
* Den körs som en användare utan root-rättigheter (uid 10001), lyssnar på port 8000, och läser
  `/etc/sbominator/config.toml` och `/run/secrets`.
* Tjänstnamnen i `docker-compose.yml` (`proxy`, `api`, `web`, `worker`, `migrate`) och `docker-compose.db.yml`
  (`db`), och volymerna, så att dina override-filer fortsätter fungera.

### Dina data

* Databasen uppgraderas av migreringar som körs vid start, utan manuella steg, och förlorar aldrig beslut,
  historik, användare eller API-nycklar.
* Nedgradering stöds inte. Ta en säkerhetskopia före en större uppgradering (se installationsguiden, del 10).

## Vad som inte är publikt

Detta kan ändras i vilken release som helst:

* Webbgränssnittet: sidornas layout, sidornas URL:er (utom `/login`), formuleringar.
* Databasschemat. Använd API:et eller `GET /api/v1/policy` i stället för att läsa tabeller; allt som läser
  tabellerna direkt kan gå sönder vid vilken uppgradering som helst.
* Python-moduler och -funktioner i avbildningen. SBOMinator är en applikation, inte ett bibliotek.
* Loggmeddelanden och kommandoradens textutdata.
* Filerna i `demo/` och `examples/`.

## Versioner som stöds

Den senaste mindre versionen av den aktuella huvudversionen får rättningar. Säkerhetsrättningar går också till den
senaste mindre versionen av föregående huvudversion i 6 månader efter att en ny huvudversion släppts. Se
[SECURITY.md](../SECURITY.md) för att rapportera en sårbarhet.
