# Administratörshandbok

*English: [docs/en/admin-guide.md](en/admin-guide.md)*

För dem med **admin**-rollen, som driver SBOMinator: användare och grupper, API-nycklar, notiser, sårbarhetsdata
och systemets hälsa. Admin-rollen fattar inga beslut om beroenden eller licenser; det är security- och
license-rollernas arbete, som beskrivs i [användarhandboken](user-guide.md).

Installation, konfiguration, uppgradering och säkerhetskopiering finns i [install.md](install.md). Den här
handboken tar upp det du gör när systemet väl är igång, mest på sidan **Admin**.

> **Från 0.9.** Före 1.0 hette rollerna `owner` och `reporter`, och administratör var en separat flagga.
> Uppgraderingen gör owners till security, reporters till read och administratörerna till admin, så alla behåller
> samma rättigheter. De gamla namnen fungerar i gruppkopplingar och på kommandoraden fram till 2.0.

## 1. Komma in första gången

`root`-kontot skapas vid första start. Det har alla roller, behöver ingen grupp och kan alltid logga in med sitt
lösenord, även när lösenordsinloggning är avstängd (om inte `SBOMINATOR_ROOT_LOGIN=false`). Ge det ett lösenord om
inget sattes:

```sh
docker compose exec api python -m sbominator.cli set-password root     # enskild server
kubectl exec deploy/sbominator-api -- python -m sbominator.cli set-password root   # Kubernetes
```

Använd `root` för att sätta upp single sign-on och gruppkopplingar, och logga sedan in som dig själv. Går
inloggningen direkt till SSO (`SBOMINATOR_SSO_AUTO_REDIRECT`), loggar root in på `/login/local`. Förvara
lösenordet i ert lösenordsvalv.

## 2. Användare och roller

![Admin, fliken Users: lägga till användare med roller och ändra deras roller. Övriga flikar: single sign-on och gruppkopplingar, API-nycklar, Verdict, notiser, sårbarhetsdata, bearbetning, export och import](images/admin.png)

### Med single sign-on

Användarnas roller kommer från deras grupper i Keycloak, Active Directory eller en annan OpenID Connect-leverantör.
Under **Admin → Single sign-on and group links** kopplar du en grupp till en roll, till exempel:

| Grupp | Roll |
| --- | --- |
| `sec-appsec` | security |
| `arch-licensing` | license |
| `dev-all` | read |
| `ops-sbominator` | admin |

En person i flera kopplade grupper får alla deras roller. En person som inte finns i någon kopplad grupp kan inte
logga in.

Med gruppsynk påslagen (Keycloak eller LDAP/AD, se [sso.md](sso.md)) uppdateras rollerna i bakgrunden, och den som
lämnar alla kopplade grupper, eller inaktiveras i katalogen, spärras och loggas ut. **Sync now** kör synken
direkt. Utan synk uppdateras rollerna vid varje inloggning.

### Lokala användare

Utan single sign-on lägger du till användare under **Admin → Users** och kryssar i deras roller. Rollerna ändras
i listan **Users**; för SSO-användare följer de grupperna. Du kan inte ta bort din egen admin-roll, och `root` har
alltid alla roller. **Deactivate** hindrar en person från att
logga in. Användare byter sitt eget lösenord under **Account**; återställ ett glömt lösenord med
`python -m sbominator.cli set-password <användare>`.

## 3. API-nycklar för byggen

Byggen skickar SBOM:er med en API-nyckel.

1. Under **Admin → API keys**, ge nyckeln ett namn som säger vilket bygge eller team som använder den.
2. Nyckeln visas **en gång**. Lägg den i CI-systemets hemlighetslager, till exempel som `SBOMINATOR_API_KEY`.
3. Listan visar när varje nyckel senast användes. **Revoke** en nyckel som har läckt eller inte längre används;
   byggen som använder den får `401` direkt.

En nyckel med *admin*-behörighet kan också importera beslut via API:et. Dela ut sådana sparsamt.

`/api/v1/check` kräver ingen nyckel som standard, så att utvecklare kan kontrollera från sina egna datorer. Den är
begränsad till 60 anrop per minut och adress (`SBOMINATOR_ANONYMOUS_CHECK_PER_MINUTE`). Slå på
`SBOMINATOR_CHECK_REQUIRES_KEY=true` om systemet kan nås från internet.

## 4. Notiser

Under **Admin → Notifications** lägger du till en regel per kanal: Slack, Microsoft Teams, e-post eller en signerad
webhook. En regel väljer vilka händelser den skickar och kan begränsas till en projektsökväg, som `acme/payments/`.
Händelser kan skickas direkt eller samlas i en sammanställning. **Test** skickar ett testmeddelande, **Pause**
stoppar en regel en tid.

Notiser går bara till de roller de gäller: säkerhetshändelser till security, licenshändelser till license.
Var och en kan också slå på e-post till sig själv under **Account**. E-post kräver SMTP-inställningar, se
[notifications.md](notifications.md).

## 5. Sårbarhetsdata

**Admin → Vulnerability data** visar var datan kommer ifrån och om blockering är påslagen.

- **OSV.dev** (standard) kräver internetåtkomst från servern.
- **Lokal** (`SBOMINATOR_OSV_SOURCE=local`) fungerar utan internet. En separat dator med internet hämtar OSV-data
  och laddar upp den till Nexus eller Artifactory; workern hämtar den därifrån var sjätte timme och importerar
  bara det som ändrats. Sidan visar antalet poster per ekosystem, när de importerades, när workern senast frågade och
  vad svaret blev, och varnar när inget har importerats. **Sync now** gör att en worker frågar inom en minut. Se
  [vulnerability-data.md](vulnerability-data.md).

Blockering på sårbarheter är avstängd som standard. Slå på den med reglaget under **Admin → Verdict**, och välj
från vilken allvarlighetsgrad eller CVSS-poäng, bara om organisationen vill att SBOMinator, snarare än byggsystemet,
ska stoppa byggen på grund av sårbarheter. Ändringen gäller på alla instanser inom några sekunder, utan omstart, och
hamnar i granskningsloggen. Sätts `SBOMINATOR_BLOCK_ON_SEVERITY` eller `SBOMINATOR_BLOCK_ON_CVSS` i miljön eller i
`config.toml` gäller det värdet, och fältet på sidan är låst.

## 6. Licenspolicyn

![Admin, fliken Verdict: reglage för licenspolicyn och för blockering på sårbarheter](images/admin-verdict.png)

Licenser läses och visas alltid. Policyn som stoppar byggen med licenser som inte är godkända är avstängd som
standard, och slås på med reglaget under **Admin → Verdict** (eller låses med `SBOMINATOR_LICENCE_POLICY`). Att slå på den blockerar alla byggen vars licenser ingen har godkänt, så
kom överens med license-rollen först, och låt dem godkänna licenserna som används på sidan **Licences** innan du
slår på den. Sidan visar vilka projekt som skulle blockeras, och med policyn på vilka som blockeras.

Licensreglerna följer med i export och import av policyn (`GET`/`POST /api/v1/policy`, eller **Admin → Export and import**),
så de kan flyttas mellan installationer. Utvecklare som kontrollerar en SBOM lokalt med `/check` kan ge
`?project=<sökväg>` för att få projektets licensregler; utan den gäller bara regler för alla projekt.

## 7. Övervaka systemet

| Vad | Var |
| --- | --- |
| Är det uppe? | `GET /healthz` på API:et och webbgränssnittet svarar `{"ok": true, "version": "…"}` |
| Kön med mottagna SBOM:er | **Admin → Processing**: mottagna, väntande och misslyckade jobb. Ett misslyckat jobb har gett upp efter 5 försök; worker-loggen säger varför |
| Gruppsynk, sårbarhetsdata, notiser | Deras avsnitt på **Admin** visar senaste körningen och eventuella fel |
| Mätvärden | `/metrics` på API:et, i Prometheus-format (se nedan) |
| Loggar | `docker compose logs -f api web worker`, eller `kubectl logs` |

Byggen släpps igenom när SBOMinator inte går att nå (CI-exemplen behandlar det som en överhoppad kontroll), så ett
avbrott stoppar inte utvecklingen, men byggen kontrolleras inte medan det pågår. Larma på `/healthz`.

### Mätvärden

API:et har `/metrics` i Prometheus-format. Den nås inte genom Caddy utifrån, bara direkt på `api:8000` inifrån
nätverket, så låt Prometheus skrapa containern eller podden. Sätt `SBOMINATOR_METRICS_TOKEN` för att kräva en
bearer-token, eller `SBOMINATOR_METRICS_ENABLED=false` för att stänga av den.

| Mätvärde | Vad |
| --- | --- |
| `sbominator_http_requests_total{method,route,status}` | API-anrop |
| `sbominator_http_request_duration_seconds{route}` | Svarstider (histogram), t.ex. p99 för `/api/v1/sbom` |
| `sbominator_verdicts_total{endpoint,verdict}` | Svar från `/check` och `/sbom`, `allowed` eller `blocked` |
| `sbominator_ingest_queue_jobs`, `sbominator_ingest_queue_oldest_seconds` | SBOM:er som väntar på en worker, och hur länge den äldsta har väntat |
| `sbominator_ingest_failed_jobs` | SBOM:er som gett upp efter 5 försök |
| `sbominator_vulnerability_data_age_seconds` | Sårbarhetsdatans ålder |
| `sbominator_group_sync_last_success_timestamp_seconds` | När gruppsynken senast uppdaterade en användare |
| `sbominator_notification_rules_failing` | Notisregler vars senaste leverans misslyckades |
| `sbominator_database_up` | 0 om databasen inte svarade när Prometheus skrapade |

Larmgränser finns i [driftöverlämningen](project/08-handover.md#larm).

## 8. Flytta och spara beslut

**Admin → Export and import** laddar ner alla beslut som en JSON-fil, och importerar en. Använd det för
att flytta beslut mellan installationer, hålla dem i git, eller som en extra säkerhetskopia. En import skapar eller
uppdaterar det den listar och lämnar allt annat orört.

Säkerhetskopiering av hela databasen, återläsning och uppgraderingar finns i [install.md](install.md), del 9 och 10.

## 9. När något är fel

Börja med loggarna och sidan **Admin**, sedan felsökningstabellen i [install.md, del 12](install.md). Rapportera
buggar med formuläret *Bug report* på GitHub, och säkerhetsproblem privat enligt [SECURITY.md](../SECURITY.md).
