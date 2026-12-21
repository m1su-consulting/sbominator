# SBOMinators demomiljö

*English version: [docs/en/demo.md](../docs/en/demo.md).*

En komplett installation på en maskin, för demonstrationer och för att prova:

| Tjänst | Adress | Vad det är |
|--------|--------|------------|
| SBOMinator | <http://localhost:8000> | Webbgränssnitt och API, med demoprojekt |
| Keycloak | <http://keycloak.localhost:8080> | Single sign-on, med demoanvändare och grupper |
| Nexus | <http://localhost:8081> | Ett raw-repository med en kopia av OSV:s sårbarhetsdatabas |

Demon visar hela flödet: man loggar in med SSO och får sin roll från sin grupp i Keycloak, SBOM:er bedöms och
registreras, och sårbarhetsdata hämtas från Nexus i stället för från internet.

**Inte för drift.** Lösenorden är fasta och allt går över okrypterad HTTP. För en riktig installation, se
[docs/install.md](../docs/install.md).

## Krav

* Linux (eller en Mac) med Docker Engine 20.10+ och Docker Compose v2.
* Cirka 4 GB ledigt minne och 3 GB disk.
* Portarna 8000, 8080 och 8081 lediga.
* Internetåtkomst vid första starten, för att hämta containrarna och OSV-datan (cirka 260 MB).

## Starta

```sh
git clone https://github.com/m1su-consulting/sbominator.git
cd sbominator/demo
DEMO_ACCEPT_NEXUS_EULA=true docker compose up -d
docker compose logs -f setup        # vänta på "Done", 3 till 10 minuter första gången; Ctrl+C slutar följa loggen
```

`DEMO_ACCEPT_NEXUS_EULA=true` godkänner [licensavtalet för Nexus Community
Edition](https://links.sonatype.com/products/nxrm/ce-eula) för demons Nexus. Utelämna den om du inte godkänner
avtalet; då stannar installationen med ett meddelande i stället (allt utom sårbarhetsdatan fungerar ändå). Demon
körs direkt på både Intel- och ARM-maskiner (Apple silicon).

Öppna sedan <http://localhost:8000> och klicka på **Sign in with SSO**.

> Webbläsaren måste nå `keycloak.localhost`. Chrome, Firefox och Edge skickar alla `*.localhost`-namn till din
> egen maskin. Om din inte gör det (sidan hittas inte efter klick på Sign in with SSO), lägg till den här raden i
> `/etc/hosts`: `127.0.0.1 keycloak.localhost`

## Konton

Alla SSO-användare har lösenordet **`demo`**.

| Användare | Grupp i Keycloak | I SBOMinator |
|-----------|------------------|--------------|
SBOMinator har fyra roller, och demon har en grupp i Keycloak för varje, med samma namn:

| Roll | Grupp i Keycloak | Vad rollen får göra |
|------|------------------|---------------------|
| **admin** | `/sbominator/admin` | Hanterar användare, gruppkopplingar, API-nycklar och inställningar. Fattar inga beslut om beroenden. |
| **security** | `/sbominator/security` | Tillåter och blockerar beroenden och namnrymder, får säkerhetsnotiserna. |
| **license** | `/sbominator/license` | Godkänner licenser på sidan Licences. |
| **read** | `/sbominator/read` | Ser och filtrerar allt, fattar inga beslut. |

Installationen kopplar varje grupp till rollen med samma namn (**Admin → Group links**). Den som är med i flera
grupper får alla rollerna.

| Användare | Grupper | Roller i SBOMinator |
|-----------|---------|---------------------|
| `alice` | `/sbominator/security` | security |
| `bob` | `/sbominator/admin`, `/sbominator/read` | admin och read |
| `erin` | `/sbominator/license`, `/sbominator/read` | license och read |
| `carol` | `/sbominator/read` | read |
| `dave` | ingen | ingen: nekas inloggning |

Andra konton:

| Var | Användare | Lösenord |
|-----|-----------|----------|
| SBOMinator, lokala root-kontot (formuläret med användarnamn och lösenord) | `root` | `demo-root-password` |
| SBOMinator, lokala demokonton | `security` / `reader` | `security-demo-1234` / `reader-demo-1234` |
| Keycloaks administration, <http://keycloak.localhost:8080/admin> | `admin` | `admin` |
| Nexus, <http://localhost:8081> | `admin` | `admin123` |

## Saker att visa

1. **Roller från grupper.** Logga in som `alice`, sedan som `bob`, `erin` och `carol` (använd ett privat fönster,
   eller logga ut). Logga in som `bob` och öppna **Admin** för att se gruppkopplingarna.
2. **Gruppsynk.** Ta bort `alice` från `/sbominator/security` i Keycloak (realm *demo*), eller stäng av henne. I
   SBOMinator, som `bob`: **Admin → Sync now**. Alice är nu spärrad, och om hon var inloggad avslutas hennes
   session direkt.
3. **Nya och blockerade beroenden.** Som `alice`, öppna **Dependencies**: allt är markerat **new**. Blockera ett,
   till exempel `pkg:npm/event-stream`.
4. **Kontrollen i CI.** Installationsloggen skriver ut en API-nyckel (`docker compose logs setup | grep "API key"`).
   Skicka en SBOM och se beslutet:

   ```sh
   curl -s -X POST "http://localhost:8000/api/v1/sbom?project=acme/payments/api" \
     -H "X-API-Key: <nyckeln>" --data-binary @../tests/fixtures/cyclonedx.json
   ```

5. **Sårbarheter utan internet.** Versionerna i demoprojekten kontrolleras mot kopian i Nexus (repository
   `osv`). Öppna ett paket för att se dess sårbarheter, till exempel `log4j-core` 2.14.1 (Log4Shell) i
   Javaprojektet `acme/payments/ledger-service`, eller `spring-webmvc` 5.3.17 (Spring4Shell). Projektet
   `acme/mobile/android-app` är ett Gradle-bygge. Sätt `SBOMINATOR_BLOCK_ON_SEVERITY: CRITICAL` i
   `docker-compose.yml` och kör `docker compose up -d` för att blockera de värsta automatiskt.
6. **Licenser.** Logga in som `erin` och öppna **Licences**: alla licenser som demoprojekten använder, och vilka
   projekt som använder dem. Godkänn `MIT` för alla projekt, och `LicenseRef-Acme-Proprietary` (de interna
   paketen) bara för `acme`. Licenspolicyn är avstängd från början, så inget blockeras än; sätt
   `SBOMINATOR_LICENCE_POLICY: "true"` i `docker-compose.yml` och kör `docker compose up -d` så underkänns
   SBOM:er med en licens som inte är godkänd.

## Fler ekosystem

Installationen kopierar npm, PyPI och Maven. För fler, till exempel Go:

```sh
DEMO_OSV_ECOSYSTEMS="npm PyPI Maven Go" docker compose run --rm setup
```

## Stoppa och ta bort

```sh
docker compose down        # stoppa, behåll datan
docker compose down -v     # ta bort allt, även ändringar i Keycloak och datan i Nexus
```

Keycloak glömmer ändringar som gjorts i dess administrationskonsol när containern skapas om (den körs i
utvecklingsläge); demoanvändarna och grupperna kommer tillbaka som de var.

En demo som startades före 1.0.0 har de gamla grupperna (`/security/owners` och `/developers`). Kör `docker compose pull`, sedan
`docker compose down -v` och starta igen, så används de nya grupperna och kopplingarna.
