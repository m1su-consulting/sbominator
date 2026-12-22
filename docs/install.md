# Installera SBOMinator

*English: [docs/en/install.md](en/install.md)*

Guiden tar dig från en tom server till ett körande SBOMinator som dina CI-pipelines kan skicka SBOM:er till. Gör
del 1 först. Varje avsnitt efter det är valfritt: läs de du behöver.

Vill du bara prova på din egen dator, eller testa en gren? Se [local-testing.md](local-testing.md). Kör ni
Kubernetes? Gå direkt till [del 14](#14-kubernetes-med-helm).

1. [Snabbstart](#1-snabbstart) (ungefär 15 minuter)
2. [Intern eller extern databas](#2-intern-eller-extern-databas)
3. [HTTPS och värdnamnet](#3-https-och-värdnamnet)
4. [Var inställningarna finns](#4-var-inställningarna-finns)
5. [Användare och single sign-on](#5-användare-och-single-sign-on)
6. [Notiser](#6-notiser)
7. [Sårbarhetsdata, även utan internet](#7-sårbarhetsdata-även-utan-internet)
8. [Ansluta CI-pipelines](#8-ansluta-ci-pipelines)
9. [Uppgradera](#9-uppgradera)
10. [Säkerhetskopiering och återläsning](#10-säkerhetskopiering-och-återläsning)
11. [Kapacitet och skalning](#11-kapacitet-och-skalning)
12. [Felsökning](#12-felsökning)
13. [Utan Docker Compose](#13-utan-docker-compose)
14. [Kubernetes med Helm](#14-kubernetes-med-helm)

## Vad du installerar

SBOMinator körs som några containrar som Docker Compose startar tillsammans:

| Container | Vad den gör |
|-----------|-------------|
| `proxy` | Caddy. Tar emot HTTPS på port 443, hämtar certifikatet, och skickar `/api` till `api` och resten till `web`. |
| `api` | API:et som CI-pipelines anropar. Svarar direkt. |
| `web` | Webbgränssnittet för säkerhetspersonal och läsare. |
| `worker` | Registrerar mottagna SBOM:er, slår upp sårbarheter, synkar grupper och skickar notiser. |
| `migrate` | Körs en gång vid varje start för att uppdatera databasen, och stannar sedan. |
| `db` | PostgreSQL, bara om du använder den **interna** databasen (se del 2). |

Se [architecture.md](architecture.md) för en bild.

## Krav

* En Linuxserver med **Docker Engine 20.10 eller nyare** och pluginen **Docker Compose v2**
  (`docker compose version` måste fungera). Se [Installera Docker](#installera-docker) nedan.
* 2 processorer och 4 GB minne räcker till att börja med. Den interna databasen använder ungefär 1 GB av det.
* Ett värdnamn för servern, till exempel `sbominator.example.com`, och portarna 80 och 443 öppna för de personer
  och pipelines som ska använda den.
* Valfritt: en egen PostgreSQL 14 eller nyare, om du inte vill ha databasen i en container.

### Installera Docker

Installera Docker Engine och Compose-pluginen från Dockers eget paketförråd, enligt beskrivningen för din
distribution på <https://docs.docker.com/engine/install/> (Ubuntu, Debian, RHEL, Fedora med flera). Det snabbaste
sättet är Dockers installationsskript:

```sh
curl -fsSL https://get.docker.com -o get-docker.sh
sudo sh get-docker.sh                 # installerar docker-ce och docker-compose-plugin
sudo systemctl enable --now docker
```

Låt sedan din egen användare köra Docker utan `sudo`, och logga ut och in igen:

```sh
sudo usermod -aG docker $USER
```

Kontrollera:

```sh
docker version
docker compose version                # måste visa v2.x
```

> Distributionens egna paket `docker.io` / `docker-compose` är ofta för gamla eller ger det gamla
> `docker-compose` (med bindestreck). Använd Dockers paket.

Om servern har en brandvägg, öppna portarna 80 och 443, t.ex. `sudo ufw allow 80,443/tcp` (Ubuntu) eller
`sudo firewall-cmd --permanent --add-service=http --add-service=https && sudo firewall-cmd --reload` (RHEL).

---

## 1. Snabbstart

Det här sätter upp SBOMinator med den **interna databasen**, som är det enklaste valet. Du kan flytta till en
extern databas senare.

### Steg 1: Hämta filerna

```sh
git clone --depth 1 --branch v1.0.0-rc2 https://github.com/m1su-consulting/sbominator.git
cd sbominator
```

Du behöver bara `docker-compose.yml`, `docker-compose.db.yml`, katalogen `deploy/` och katalogen `config/`.
Själva containrarna hämtas från `ghcr.io/m1su-consulting/sbominator`.

### Steg 2: Skapa inställningsfilen

```sh
cp deploy/compose.env.example .env
```

Det skapar filen `.env` bredvid `docker-compose.yml`. Namnet börjar med en punkt, så ett vanligt `ls` visar den
inte: använd `ls -a`. Öppna den i en editor, till exempel `nano .env` eller `vi .env`, och fyll i fyra saker:

| Inställning | Vad du skriver där |
|-------------|--------------------|
| `SBOMINATOR_SECRET_KEY` | Ett långt slumpvärde. Skapa ett med `openssl rand -base64 48`. |
| `SBOMINATOR_SITE` | Serverns värdnamn, t.ex. `sbominator.example.com`. Behåll `localhost` för att prova på din egen dator. |
| `POSTGRES_PASSWORD` | Ett lösenord till databasen. Skapa ett med `openssl rand -base64 24`. |
| `SBOMINATOR_INITIAL_ROOT_PASSWORD` | Lösenordet till det första kontot, `root`. Minst 12 tecken. |

Sätt också `SBOMINATOR_PUBLIC_URL` till `https://` plus värdnamnet. Det används för länkar i notiser.

> Håll `.env` för dig själv: den innehåller lösenord. `chmod 600 .env` gör den läsbar bara för dig.

### Steg 3: Starta

```sh
docker compose pull
docker compose up -d
```

Första starten tar en minut: databasen skapas och förbereds. Kontrollera att allt körs:

```sh
docker compose ps
```

`proxy`, `api`, `web`, `worker` och `db` ska vara `running` (eller `healthy`). `migrate` ska ha `exited (0)`,
vilket betyder att den blev klar.

### Steg 4: Logga in

Öppna `https://<ditt värdnamn>` (eller `https://localhost`). Med `localhost` eller ett internt värdnamn varnar
webbläsaren för certifikatet första gången. Se [del 3](#3-https-och-värdnamnet) för att lösa det för gott.

Logga in som **`root`** med lösenordet från steg 2. Sedan:

1. Klicka på ditt namn uppe till höger och **byt lösenord**. Du kan sedan ta bort
   `SBOMINATOR_INITIAL_ROOT_PASSWORD` från `.env`; den används bara vid allra första starten.
2. Gå till **Admin** och lägg till användare (eller sätt upp single sign-on, se
   [del 5](#5-användare-och-single-sign-on)).

### Steg 5: Skapa en API-nyckel och skicka en första SBOM

Under **Admin → API keys**, ge nyckeln ett namn (till exempel "CI") och kopiera den. Den visas bara en gång.

Skicka en SBOM (CycloneDX eller SPDX, JSON eller XML):

```sh
curl -sS -X POST "https://<värd>/api/v1/sbom?project=acme/payments/api" \
  -H "X-API-Key: <nyckeln>" --data-binary @bom.json
```

Svaret innehåller `"verdict": "allowed"` eller `"blocked"`, och beroendena syns i webbgränssnittet en stund
senare, markerade som **new**. Se [del 8](#8-ansluta-ci-pipelines) för att göra det i dina pipelines.

Klart. SBOMinator körs.

---

## 2. Intern eller extern databas

| | Intern databas | Extern databas |
|---|---|---|
| Vad det är | PostgreSQL i en container bredvid SBOMinator (`docker-compose.db.yml`) | Din egen PostgreSQL-server, eller en driftad tjänst (Amazon RDS, Azure Database for PostgreSQL, Cloud SQL, ...) |
| Passar för | Att komma igång, små och medelstora team, en server | När du redan driftar PostgreSQL med säkerhetskopiering och övervakning, eller vill ha databasen på en egen server |
| Säkerhetskopiering | Du sätter upp den ([del 10](#10-säkerhetskopiering-och-återläsning)) | Ditt databasteam eller din leverantör |
| Inställning i `.env` | `COMPOSE_FILE=docker-compose.yml:docker-compose.db.yml` och `POSTGRES_PASSWORD` | `COMPOSE_FILE=docker-compose.yml` och `SBOMINATOR_DATABASE_URL` |

### Intern databas

Det här är vad snabbstarten sätter upp. Datan sparas i Docker-volymen `pgdata`, så den överlever omstarter och
uppgraderingar. `docker compose down` behåller den; bara `docker compose down -v` raderar den.

Databasen är inställd för ungefär 4 GB minne till PostgreSQL. På en mindre eller större server, sätt dessa i
`.env` (ungefär en fjärdedel och tre fjärdedelar av minnet du ger PostgreSQL):

```sh
POSTGRES_SHARED_BUFFERS=512MB
POSTGRES_EFFECTIVE_CACHE_SIZE=1536MB
```

> Sätt `POSTGRES_PASSWORD` **före första starten**. PostgreSQL sparar lösenordet när databasen skapas. Att ändra
> det i `.env` efteråt ändrar det inte i databasen (se [Felsökning](#12-felsökning)).

### Extern databas

**Steg 1: Skapa en databas och en användare.** Som PostgreSQL-administratör (PostgreSQL 14 eller nyare):

```sql
CREATE ROLE sbominator LOGIN PASSWORD 'ett-långt-slumpat-lösenord';
CREATE DATABASE sbominator OWNER sbominator;
```

SBOMinator skapar och uppdaterar sina egna tabeller, så användaren måste äga databasen (från PostgreSQL 15 får en
vanlig användare inte skapa tabeller i någon annans `public`-schema). Inga tillägg behövs.

**Steg 2: Peka SBOMinator dit.** I `.env`:

```sh
COMPOSE_FILE=docker-compose.yml
SBOMINATOR_DATABASE_URL=postgresql+psycopg://sbominator:ett-långt-slumpat-lösenord@db.example.com:5432/sbominator?sslmode=require
```

* Behåll början `postgresql+psycopg://`. Den talar om för SBOMinator vilken drivrutin som ska användas.
* Specialtecken i lösenordet (`@ : / ? #`) måste URL-kodas, t.ex. `@` som `%40`.
* `?sslmode=require` krypterar anslutningen. Använd `?sslmode=verify-full&sslrootcert=/etc/sbominator/db-ca.pem`
  för att också kontrollera serverns certifikat (lägg CA-filen i katalogen `config/`, som monteras på
  `/etc/sbominator`).
* Vill du hålla lösenordet utanför `.env`? Utelämna `SBOMINATOR_DATABASE_URL` och lägg hela URL:en i en
  hemlighetsfil i stället ([del 4](#4-var-inställningarna-finns)).

**Steg 3: Tillåt tillräckligt många anslutningar.** Med standardinställningarna använder SBOMinator upp till
ungefär 110 anslutningar (`api` 4 processer × 20, `web` 2 × 10, `worker` 4, `migrate` 1). PostgreSQL tillåter 100
som standard, så höj `max_connections` till minst 150, eller sätt `API_WORKERS=2` i `.env`. En driftad databas med
en anslutningspool som PgBouncer fungerar också: använd session pooling.

**Steg 4: Starta** med `docker compose up -d` som i snabbstarten. `docker compose ps` ska nu inte visa någon
`db`-container.

### Flytta från den interna till en extern databas

```sh
docker compose stop api web worker
docker compose exec db pg_dump -U sbominator -Fc sbominator > sbominator.dump
pg_restore --no-owner --role=sbominator -d "postgresql://sbominator:PASSWORD@db.example.com:5432/sbominator" sbominator.dump
```

Ändra sedan `.env` som i steg 2 ovan och kör `docker compose up -d --remove-orphans`.

---

## 3. HTTPS och värdnamnet

Caddy (containern `proxy`) hanterar HTTPS. Sätt `SBOMINATOR_SITE` till värdnamnet som används och välj det fall
som passar:

### Ett publikt värdnamn

Till exempel `sbominator.example.com` som pekar på servern från internet. Caddy hämtar ett kostnadsfritt
certifikat från Let's Encrypt och förnyar det själv. Portarna 80 och 443 måste då gå att nå från internet. Inget
mer behöver göras.

### Ett internt värdnamn, med organisationens certifikat

Till exempel `sbominator.corp.example`. Lägg certifikatet (med kedjan) och nyckeln i katalogen `config/` som
`tls.crt` och `tls.key`, och lägg till en rad i `deploy/Caddyfile`, direkt under `encode zstd gzip`:

```
	tls /etc/sbominator/tls.crt /etc/sbominator/tls.key
```

Montera sedan katalogen i proxyn också. Skapa `docker-compose.override.yml`:

```yaml
services:
  proxy:
    volumes:
      - ./config:/etc/sbominator:ro
```

och lägg till den i `COMPOSE_FILE` i `.env`, t.ex.
`COMPOSE_FILE=docker-compose.yml:docker-compose.db.yml:docker-compose.override.yml`. Kör `docker compose up -d`.

### Ett internt värdnamn, utan certifikat

Lägg till `tls internal` på samma ställe i `deploy/Caddyfile`. Caddy gör då ett eget certifikat. Webbläsare varnar
för det tills du litar på Caddys rotcertifikat: kopiera ut det med
`docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt caddy-root.crt` och installera det på datorerna
som använder SBOMinator. För CI-pipelines, skicka med det via `curl --cacert caddy-root.crt`.

### Bakom din egen lastbalanserare eller omvända proxy

Låt din proxy hantera HTTPS och skicka vanlig HTTP till SBOMinator. Sätt:

```sh
SBOMINATOR_SITE=:80
SBOMINATOR_PUBLIC_URL=https://sbominator.example.com
```

och, om port 80 är upptagen, `HTTP_PORT=8080`. Din proxy måste skicka vidare `X-Forwarded-Proto: https` och den
ursprungliga `Host`-headern, och tillåta request-bodies upp till 60 MB (stora SBOM:er).

---

## 4. Var inställningarna finns

Alla inställningar kan ges på tre sätt. Använd det som passar, eller blanda:

| Sätt | Passar för | Hur |
|------|------------|-----|
| Filen `.env` | Få inställningar, snabbstarten | Rader `NAMN=värde` bredvid `docker-compose.yml`. De vanligaste inställningarna skickas redan vidare till containrarna. |
| `config/config.toml` | Många inställningar, t.ex. SSO och LDAP. Kan versionshanteras (utan lösenord). | Kopiera `config.example.toml` till `config/config.toml` och ta bort `#` framför det du behöver. Den läses av varje container. |
| Hemlighetsfiler | Lösenord och nycklar | En fil med samma namn som inställningen, t.ex. `SBOMINATOR_OIDC_CLIENT_SECRET`, i `/run/secrets`. Med Compose, se nedan. |

Om samma inställning anges flera gånger vinner en variabel över en hemlighetsfil, och en hemlighetsfil över
`config.toml`. En variabel som är satt men tom räknas som ej satt. En felstavad nyckel i `config.toml` stoppar
SBOMinator vid start med ett meddelande som namnger den, så stavfel går inte obemärkta förbi.

**Inställningar som inte finns i `docker-compose.yml`** (de flesta avancerade) är enklast i `config.toml`. Varje
inställning och dess standardvärde finns i [config.example.toml](../config.example.toml).

**Hemlighetsfiler med Docker Compose.** Lägg varje hemlighet i en fil i en katalog som bara du kan läsa, t.ex.
`secrets/SBOMINATOR_OIDC_CLIENT_SECRET`, och montera katalogen i `docker-compose.override.yml`:

```yaml
x-secrets: &secrets
  volumes:
    - ./config:/etc/sbominator:ro
    - ./secrets:/run/secrets:ro
services:
  api: *secrets
  web: *secrets
  worker: *secrets
  migrate: *secrets
```

Kom ihåg att lägga till override-filen i `COMPOSE_FILE` i `.env`.

**Interna certifikat.** Om Keycloak, domänkontrollanterna, Nexus eller en webhook använder certifikat från
organisationens egen CA, lägg den CA:n (PEM, flera får ligga i en fil) i `config/internal-ca.pem` och sätt

```toml
ca_bundle = "/etc/sbominator/internal-ca.pem"
```

överst i `config.toml` (eller `SBOMINATOR_CA_BUNDLE`). Den betros för varje utgående anslutning, utöver de publika
CA:erna. Värdnamn och giltighetstid kontrolleras fortfarande.

---

## 5. Användare och single sign-on

### Roller

| Roll | Får |
|------|-----|
| `security` | Tillåta och blockera paket, versioner och namespaces, och importera beslut. Får notiser om beroenden och sårbarheter. |
| `license` | Godkänna och förbjuda licenser, globalt eller per projekt. |
| `admin` | Hantera användare, gruppkopplingar, API-nycklar och inställningar. Fattar inga beslut. |
| `read` | Se och filtrera allt: beroenden, projekt och historik. Ändrar inget. |

Rollerna kan kombineras: den som finns i både security- och license-gruppen får göra båda. Alla inloggade kan läsa.
`owner` och `reporter`, namnen före 1.0, fungerar fortfarande som security och read fram till 2.0.

### Lokala användare

Utan single sign-on lägger en administratör till användare under **Admin → Users**. Alla kan byta sitt eget
lösenord genom att klicka på sitt namn uppe till höger.

### Root-kontot

`root` skapas vid första starten. Det har alla roller, behöver ingen grupp, och kan alltid logga in med
sitt lösenord, även när lösenordsinloggning är avstängd för alla andra. Använd det för att komma in och för att
sätta upp saker. Om lösenordet har tappats bort:

```sh
docker compose exec api python -m sbominator.cli set-password root
```

### Single sign-on med Keycloak, Active Directory eller Entra ID

Single sign-on använder OpenID Connect. Roller kommer från grupper: en administratör kopplar en grupp till en roll
under **Admin → Single sign-on and group links**, som i GitLab. Den fullständiga uppsättningen per leverantör
(Keycloak, Keycloak framför AD, AD direkt via LDAP, Entra ID) finns i [sso.md](sso.md). Kortfattat:

1. Registrera SBOMinator hos din identitetsleverantör med omdirigeringsadressen
   `https://<värd>/login/oidc/callback`.
2. Lägg in issuer, client id och client secret (i `config.toml` under `[oidc]`, hemligheten som hemlighetsfil).
3. Sätt `[sso] admin_groups` till administratörernas grupp så att de kommer in, och koppla sedan de andra grupperna
   under **Admin**.
4. Valfritt: gruppsynk från Keycloak eller AD (`[group_sync] source`), som också spärrar dem som lämnar grupperna.
5. När allt fungerar kan du stänga av lösenordsinloggning med `local_login = false`. `root` fungerar fortfarande.

---

## 6. Notiser

Säkerhetspersonalen (security-rollen) kan få notiser om nya beroenden, projekt som blir blockerade, nya sårbarheter och beslut, i Slack,
Microsoft Teams, e-post eller via en webhook. Kanalerna sätts upp i webbgränssnittet under
**Admin → Notifications**. Var och en med security-rollen kan slå på e-post för sig själva under sitt konto. För e-post behöver SBOMinator
en e-postserver. I `config.toml`:

```toml
public_url = "https://sbominator.example.com"

[smtp]
host = "smtp.example.com"
port = 587
username = "sbominator"
from = "SBOMinator <sbominator@example.com>"
security = "starttls"   # eller "ssl" (port 465) eller "none" (en intern relä)
```

och lösenordet i hemlighetsfilen `SBOMINATOR_SMTP_PASSWORD` (eller lämna `username` tomt för en relä som inte
kräver inloggning). Detaljer: [notifications.md](notifications.md).

---

## 7. Sårbarhetsdata, även utan internet

SBOMinator slår upp kända sårbarheter i den öppna databasen [OSV.dev](https://osv.dev).

**Med internetåtkomst** fungerar det direkt: workern frågar `api.osv.dev`. Om servern når internet via en proxy,
ge containrarna `worker` och `api` `HTTPS_PROXY=http://proxy.example.com:3128` (och `NO_PROXY=db,localhost`) i
`docker-compose.override.yml` under `environment:`.

**Utan internetåtkomst**, eller om skanningar inte ska vara beroende av osv.dev, håll en lokal kopia av databasen:

```toml
[osv]
source = "local"
```

Workern hämtar då datan själv. Var sjätte timme frågar den om filerna har ändrats, och den laddar bara ner och
importerar de som har det (`SBOMINATOR_OSV_SYNC_INTERVAL_HOURS`, 0 stänger av). Ingen cron behövs. Se resultatet
under **Admin → Vulnerability data**, där **Sync now** kör en kontroll direkt. Samma sak för hand:

```sh
docker compose exec worker python -m sbominator.cli osv-sync
```

**Via Nexus eller Artifactory**, för servrar som inte når internet alls: en dator med internetåtkomst hämtar
databasen från OSV och laddar upp den till ett *raw (hosted)*-repository i Nexus eller ett *generic*-repository i
Artifactory, och SBOMinator-servern synkar därifrån.

1. På datorn med internetåtkomst (behöver ingen databas), t.ex. varje natt:

   ```sh
   docker run --rm \
     -e SBOMINATOR_OSV_UPLOAD_URL=https://nexus.example.com/repository/osv/ \
     -e SBOMINATOR_OSV_UPLOAD_USERNAME=osv-uploader -e SBOMINATOR_OSV_UPLOAD_PASSWORD \
     ghcr.io/m1su-consulting/sbominator:latest \
     python -m sbominator.cli osv-mirror Maven npm PyPI Go
   ```

   `osv-mirror` är `osv-download` och `osv-upload` i ett svep; kör de två separat för att föra över filerna för
   hand.

2. På SBOMinator-servern, peka på repositoryt. Workern synkar därifrån av sig själv, som ovan:

   ```toml
   [osv]
   source = "local"
   download_url = "https://nexus.example.com/repository/osv/"
   ```

**[vulnerability-data.md](vulnerability-data.md)** går igenom allt: att skapa repositoryt och dess rättigheter i
Nexus eller Artifactory, inloggningar och tokens för uppladdning och hämtning, interna CA:er, och hur man gör helt
utan repository.

Som standard rapporteras sårbarheter bara. För att **blockera** sårbara versioner automatiskt, slå på det under
**Admin → Verdict**, eller sätt `SBOMINATOR_BLOCK_ON_SEVERITY` till `CRITICAL`, `HIGH`, `MODERATE` eller `LOW`, och/eller `SBOMINATOR_BLOCK_ON_CVSS`
till en CVSS-baspoäng som `9.0`.

Licenser läses och visas alltid. **Licenspolicyn**, som blockerar beroenden vars licens inte är godkänd för
projektet, slås på under **Admin → Verdict**, eller med `SBOMINATOR_LICENCE_POLICY=true` (`licence_policy = true` i
`config.toml`), som då låser reglaget. Låt
license-rollen godkänna licenserna som används på sidan **Licences** först: där syns vilka projekt som annars
skulle blockeras. Se [admin-guide.md](admin-guide.md#6-licenspolicyn).

---

## 8. Ansluta CI-pipelines

Varje pipeline behöver en API-nyckel (**Admin → API keys**, behörighet "Submit and read"). Spara den som en
hemlig variabel i CI-systemet, ta fram en SBOM i bygget och skicka den. Projektsökvägen grupperar beroendena i
SBOMinator. Använd något stabilt, som repots sökväg.

Kompletta exempel för **GitHub Actions, GitLab CI och Jenkins**, hur SBOM:en tas fram med Maven, Gradle, npm eller
Syft, och varje API-anrop med dess svar, finns i README under [CI-pipelines](../README.md#ci-pipelines) och
[API](../README.md#api). Samma jobb finns i [examples/](../examples/). Kortfattat: skicka SBOM:en till
`/api/v1/sbom?project=<sökväg>` från huvudgrenen, till `/api/v1/check` (inget sparas) från merge requests, och
fäll jobbet när `verdict` är `blocked`.

---

## 9. Uppgradera

Vad som förblir kompatibelt mellan versioner, och vad som kan ändras, står i [stability.md](stability.md). Du kan
hoppa över versioner: CI uppgraderar varje release sedan 0.1.0 direkt till den senaste.

1. **Läs release notes** på [release-sidan](https://github.com/m1su-consulting/sbominator/releases) efter sådant
   som måste göras för hand. De börjar med en anteckning om uppgradering när det finns något.
2. **Säkerhetskopiera databasen** ([del 10](#10-säkerhetskopiering-och-återläsning)).
3. Hämta den nya versionen och starta om:

   ```sh
   git fetch --tags && git checkout v1.0.0-rc2         # compose-filerna för den nya versionen
   # om du låst SBOMINATOR_IMAGE i .env, ändra versionen där också
   docker compose pull
   docker compose up -d
   ```

Containern `migrate` uppdaterar databasen själv innan de andra startar. Kontrollera med `docker compose ps` att
den har `exited (0)`.

Avbildningstaggar: `X.Y.Z` är en fast release (bäst för produktion), `latest` är den senaste releasen, och `edge`
följer utvecklingsgrenen (bara för test).

---

## 10. Säkerhetskopiering och återläsning

Med en **extern databas**, använd era vanliga säkerhetskopior av PostgreSQL. Allt SBOMinator vet finns i
databasen.

Med den **interna databasen**:

```sh
# Säkerhetskopiering (medan den körs), t.ex. varje natt från cron
docker compose exec -T db pg_dump -U sbominator -Fc sbominator > sbominator-$(date +%F).dump

# Återläsning i en tom installation
docker compose up -d db
docker compose exec -T db pg_restore -U sbominator -d sbominator --clean --if-exists < sbominator-2026-12-19.dump
docker compose up -d
```

Behåll också en kopia av `.env`, `config/` och eventuella hemlighetsfiler, på ett säkert ställe, eftersom de
innehåller lösenord.

Samma `pg_dump` och `pg_restore` provas i CI-jobbet *Restore*: en installation fylls, säkerhetskopieras, läses tillbaka i en
tom databas och kontrolleras (användare och roller, API-nyckel, beslut, projekt och svar).

---

## 11. Kapacitet och skalning

Standardinställningarna klarar hundratals SBOM:er i minuten på en liten server ([mätningar](architecture.md)). Om
du behöver mer:

| Behov | Inställning |
|-------|-------------|
| Fler samtidiga API-anrop | `API_WORKERS=8` i `.env` (processer i containern `api`) |
| Snabbare registrering av SBOM:er | `docker compose up -d --scale worker=3` |
| Ett mer belastat webbgränssnitt | `WEB_WORKERS=4` |

Varje extra process använder fler databasanslutningar (se del 2, extern databas). Flera API-instanser kan köras
sida vid sida bakom en lastbalanserare: gränserna för inloggningsförsök och för `/check` utan nyckel räknas i
databasen och gäller alla instanser tillsammans.

### Dimensionering

Designmålet är 2 000 projekt, 50 000 paket, 500 000 versioner och 20 000 SBOM:er per dygn. Lasttestet (NFR-3)
kördes mot en databas av den storleken, med 7 miljoner rader historik, på en server med 4 vCPU som också körde
lastklienten, worker och PostgreSQL:

| Mätning (varm databas, 10 samtidiga klienter, 300 beroenden per SBOM) | Resultat |
|-------|-------------|
| `POST /check` | 85 SBOM:er/s, p50 98 ms, p99 321 ms |
| `POST /sbom` | 75 SBOM:er/s, p50 110 ms, p99 373 ms |
| `POST /sbom` med 20 klienter och 200 beroenden | 102 SBOM:er/s, p99 590 ms |
| En worker registrerar | cirka 17 SBOM:er/s (3 400 beroenden/s) |
| Historik per beroende och SBOM | cirka 200 byte på disk, index inräknade |

Svarstiderna är längre den första minuten efter en omstart, medan databasens cache fylls. Designmålet är i snitt
under en SBOM per sekund, så även en tiofaldig topp ryms med god marginal.

| Storlek | SBOM:er per dygn | Server | Disk för databasen, 90 dagars historik och 300 beroenden per SBOM |
|-------|-------|-------|-------|
| Liten | upp till 2 000 | 2 vCPU, 4 GB, allt på samma server | 20 GB |
| Designmålet (uppmätt) | 20 000 | 4 vCPU, 8 GB, allt på samma server | 110 GB |
| Stor | 100 000 | Databasen på en egen server, två API-instanser, 2–3 worker | 550 GB |

Raderna för liten och stor är räknade från mätningen, inte uppmätta. Disken styrs nästan helt av historiken: antal
SBOM:er per dygn × beroenden per SBOM × 200 byte × antal dagar. Sätt `SBOMINATOR_HISTORY_RETENTION_DAYS` för att
begränsa den; sammanfattningen av varje SBOM sparas ändå.

Så här upprepar du testet mot en tom testdatabas (aldrig mot en databas i drift):

```bash
SBOMINATOR_DATABASE_URL=postgresql+psycopg://... python scripts/fill_design_size.py --history 20000
python scripts/loadtest.py --url https://sbominator-test.example.com --key sbom_... \
  --endpoint check --concurrency 10 --duration 60 --components 300 --no-seed
```

---

## 12. Felsökning

Titta i loggarna först: `docker compose logs -f` (eller `docker compose logs migrate` för en container).

| Symtom | Orsak och åtgärd |
|--------|------------------|
| `Set SBOMINATOR_SECRET_KEY ...` vid start | `.env` saknas eller `SBOMINATOR_SECRET_KEY` är tom. Den måste vara minst 32 tecken. |
| `migrate` avslutas med `connection refused` till `localhost` | Extern databas, men `SBOMINATOR_DATABASE_URL` är tom, eller så saknar `COMPOSE_FILE` fortfarande `docker-compose.db.yml` när du menade den interna databasen. |
| `password authentication failed` | Databaslösenordet stämmer inte. För den interna databasen gäller `POSTGRES_PASSWORD` bara vid allra första starten. Ändra det i databasen med `docker compose exec db psql -U sbominator -c "ALTER ROLE sbominator PASSWORD '...'"`, och uppdatera sedan `.env`. |
| Inloggningssidan kommer tillbaka utan felmeddelande | Du använder `http://` i stället för `https://`. Inloggningscookies fungerar bara över HTTPS. |
| Webbläsaren varnar för certifikatet | Internt värdnamn. Se [del 3](#3-https-och-värdnamnet). |
| `root` kan inte logga in | Inget lösenord sattes vid första starten. Kör `docker compose exec api python -m sbominator.cli set-password root`. |
| `unknown setting(s)` vid start | En felstavad nyckel i `config/config.toml`. Meddelandet namnger den. |
| "The sign-in service could not be reached" | `docker compose logs web` anger orsaken. `certificate verify failed`: sätt `ca_bundle` (del 4). Annars, kontrollera att containrarna når issuer-URL:en. |
| Gruppsynk: `certificate verify failed` eller `Hostname mismatch` | Sätt `ca_bundle` (del 4), och använd domänkontrollantens fullständiga namn, som på dess certifikat, i `SBOMINATOR_LDAP_URL`. |
| Inställningar i `config.toml` verkar ignoreras | En variabel i `.env` vinner över filen. Ta bort den från `.env` (ett tomt värde går bra). Nycklar måste ligga under rätt tabell; nycklar på toppnivå måste komma före den första `[tabellen]`. |
| Port 80 eller 443 är redan upptagen | Sätt `HTTP_PORT` och `HTTPS_PORT` i `.env`, eller se "Bakom din egen lastbalanserare" i del 3. |
| Nya beroenden syns inte | Kontrollera att `worker` körs: `docker compose logs worker`. |

Sidan **Admin** visar läget för kön, sårbarhetsdatan, gruppsynken och notiserna.

---

## 13. Utan Docker Compose

**En container.** För ett snabbt test eller en mycket liten installation kan en container köra allt (API,
webbgränssnitt och worker) mot en befintlig PostgreSQL:

```sh
docker run -d -p 8000:8000 \
  -e SBOMINATOR_DATABASE_URL=postgresql+psycopg://sbominator:PASSWORD@dbhost:5432/sbominator \
  -e SBOMINATOR_SECRET_KEY=$(openssl rand -base64 48) \
  -e SBOMINATOR_INITIAL_ROOT_PASSWORD=byt-genast \
  ghcr.io/m1su-consulting/sbominator:1.0.0-rc2
```

Sätt en HTTPS-proxy framför den: inloggning kräver HTTPS (eller `SBOMINATOR_DEV_MODE=true`, bara för ett lokalt
test). Containern litar bara på `X-Forwarded-*`-headers från `127.0.0.1`. Ange din proxys adress med
`-e FORWARDED_ALLOW_IPS=10.0.0.5` (en kommaseparerad lista), annars ser den vanlig HTTP och proxyns adress i stället
för klientens, vilket förstör single sign-on och spärren för inloggningsförsök. Använd inte `*` när containerns port
kan nås utan att gå via proxyn: då kan vem som helst påstå vilken adress som helst.

**Kubernetes.** Använd Helm-chartet, se [del 14](#14-kubernetes-med-helm).

**Från källkod** (för utveckling): se [Köra](../README.md#köra) i README.

---

## 14. Kubernetes med Helm

Helm-chartet i [deploy/helm/sbominator](../deploy/helm/sbominator) installerar samma avbildning i Kubernetes:
Deployments för `api` (två poddar, så att en kan stoppas utan att byggen fallerar), `web` och `worker`, ett Job som
uppdaterar databasen före varje installation och uppgradering, Services, en Ingress och valfritt en
nätverkspolicy, en ServiceMonitor och en nattlig säkerhetskopiering. Chartet installerar **ingen databas**: du
använder en befintlig PostgreSQL 14 eller nyare. Chartets version är samma som SBOMinators.

[values.example.yaml](../deploy/helm/sbominator/values.example.yaml) visar en vanlig installation, och
[values.yaml](../deploy/helm/sbominator/values.yaml) beskriver varje värde.

**Krav:** Kubernetes 1.27 eller nyare, Helm 3, en ingress-controller (t.ex. ingress-nginx) och, för HTTPS,
cert-manager eller ett eget TLS-Secret.

**Steg 1: Skapa databasen** på samma sätt som i [Extern databas](#extern-databas), steg 1.

**Steg 2: Skapa ett Secret** med databasens adress, sessionsnyckeln och root-lösenordet. Varje nyckel blir en fil i
`/run/secrets`, så samma namn som miljövariablerna gäller:

```sh
kubectl create namespace sbominator
kubectl -n sbominator create secret generic sbominator \
  --from-literal=SBOMINATOR_DATABASE_URL='postgresql+psycopg://sbominator:LÖSENORD@postgres.example.com:5432/sbominator' \
  --from-literal=SBOMINATOR_SECRET_KEY="$(openssl rand -base64 48)" \
  --from-literal=SBOMINATOR_INITIAL_ROOT_PASSWORD='byt-genast'
```

Lägg till fler lösenord på samma sätt, till exempel `SBOMINATOR_OIDC_CLIENT_SECRET`,
`SBOMINATOR_LDAP_BIND_PASSWORD`, `SBOMINATOR_SMTP_PASSWORD` eller `SBOMINATOR_METRICS_TOKEN`. Använder ni External
Secrets eller Sealed Secrets, skapa Secret:et med dem i stället.

**Steg 3: Skriv dina värden.** Kopiera exemplet och ändra raderna markerade `change`: värdnamnet,
ingress-controllerns klass, `SBOMINATOR_PUBLIC_URL`, era egna paketprefix och single sign-on.

```sh
git clone https://github.com/m1su-consulting/sbominator.git
cp sbominator/deploy/helm/sbominator/values.example.yaml my-values.yaml
```

Inställningar med tabeller (`[oidc]`, `[ldap]`, `[smtp]` …) skrivs under `config:` och monteras som
`/etc/sbominator/config.toml`. Enkla inställningar skrivs under `env:`. Lösenord ligger bara i Secret:et.

**Steg 4: Installera.**

```sh
helm upgrade --install sbominator sbominator/deploy/helm/sbominator -n sbominator -f my-values.yaml --wait
```

Helm kör först migreringsjobbet. Det skapar tabellerna och root-kontot. Sedan startar poddarna. Logga in som
`root` på `https://<ditt värdnamn>/` och fortsätt med [Steg 5](#steg-5-skapa-en-api-nyckel-och-skicka-en-första-sbom)
i snabbstarten. Kommandoraden körs med `kubectl exec`:

```sh
kubectl -n sbominator exec deploy/sbominator-api -- python -m sbominator.cli create-api-key ci
helm test sbominator -n sbominator      # kontrollerar api, web och en /check
```

**Uppgradera:** hämta den nya versionen av repot (eller checka ut taggen, t.ex. `git checkout v1.0.0`) och kör
samma `helm upgrade --install`. Migreringen körs före de nya poddarna, och `api` byts en podd i taget. Läs
[CHANGELOG.md](../CHANGELOG.md) först, som i [del 9](#9-uppgradera).

**Klientens adress:** SBOMinator läser klientens adress ur `X-Forwarded-For` från adresserna i
`forwardedAllowIps`. Sätt den till poddnätet där ingress-controllern kör, och slå på `networkPolicy` så att bara
ingress-controllern (och Prometheus) når poddarna.

**Säkerhetskopiering:** har databasen egna säkerhetskopior, använd dem. Annars slår `backup.enabled: true` på ett
CronJob som varje natt kör `pg_dump -Fc` till en volym och tar bort dumpar äldre än `backup.keepDays` (30).
Volymen finns kvar om releasen tas bort. Ta en säkerhetskopia direkt och läs tillbaka den så här:

```sh
kubectl -n sbominator create job backup-now --from=cronjob/sbominator-backup
# Återläsning i en tom databas: kopiera dumpen ut ur volymen, och kör
pg_restore --no-owner -d 'postgresql://sbominator:LÖSENORD@postgres.example.com:5432/sbominator' sbominator-2026-12-20T0215.dump
```

**Mätvärden:** `/metrics` finns på `api`-tjänsten men inte genom ingressen. Med Prometheus Operator, sätt
`metrics.serviceMonitor.enabled: true`. Se [Mätvärden](admin-guide.md#mätvärden) i administratörshandboken.

CI-jobbet *Helm* installerar chartet i ett kind-kluster vid varje ändring: installation, `helm test`, en SBOM som
workern registrerar, en `api`-podd som stoppas medan bygg-anrop pågår (inget anrop får fallera), en
säkerhetskopia som läses tillbaka och en uppgradering.
