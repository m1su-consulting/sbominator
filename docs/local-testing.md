# Testa SBOMinator lokalt

*English: [docs/en/local-testing.md](en/local-testing.md)*

Hur du provar SBOMinator på din egen dator, provar en gren eller pull request innan den slås ihop, och kör de
automatiska testerna. För installation på en server, se [install.md](install.md).

Välj det som passar:

| Du vill | Läs | Du behöver |
|---------|-----|------------|
| Se hur SBOMinator fungerar, med den släppta versionen | [A](#a-prova-den-släppta-versionen) | Docker |
| Prova en gren eller pull request så som den skulle köras i produktion | [B](#b-prova-en-gren-i-docker) | Docker |
| Köra de automatiska testerna | [C](#c-köra-de-automatiska-testerna) | Docker (eller Python 3.11+) |
| Visa SBOMinator med single sign-on och Nexus | [demo/README.md](../demo/README.md) | Docker |
| Ändra koden och se resultatet direkt | [D](#d-köra-koden-utan-docker) | Python 3.11+ och Docker |

Instruktionerna är för Linux. "Docker" betyder Docker Engine 20.10 eller nyare med pluginen Compose v2
(`docker compose version` måste fungera), se [Installera Docker](install.md#installera-docker).

```sh
git clone https://github.com/m1su-consulting/sbominator.git
cd sbominator
```

---

## A. Prova den släppta versionen

### 1. Inställningar

```sh
cp deploy/compose.env.example .env
```

För ett test på din egen dator behöver du bara fylla i två saker i `.env`:

```sh
SBOMINATOR_SECRET_KEY=<utdata från: openssl rand -base64 48>
SBOMINATOR_INITIAL_ROOT_PASSWORD=<ett lösenord på minst 12 tecken>
```

Behåll `SBOMINATOR_SITE=localhost`. `POSTGRES_PASSWORD` kan vara tom för ett test (den blir då `sbominator`).

### 2. Starta

```sh
docker compose up -d
docker compose ps        # vänta tills api och web är "healthy"
```

Öppna <https://localhost> i en webbläsare på samma dator. Webbläsaren varnar för certifikatet, eftersom Caddy har
gjort ett eget för `localhost`: godkänn varningen. Logga in som `root`.

> Testar du på en server utan skrivbord? Öppna en SSH-tunnel från din egen dator,
> `ssh -L 8443:localhost:443 <användare>@<server>`, och surfa till <https://localhost:8443>. Eller kontrollera från
> servern själv: `curl -k https://localhost/healthz` ska svara `{"ok":true,...}`.

> Om port 80 eller 443 redan är upptagen på din dator, sätt till exempel `HTTP_PORT=8080` och `HTTPS_PORT=8443` i
> `.env` och öppna <https://localhost:8443>.

### 3. Skicka en test-SBOM

I webbgränssnittet: **Admin → Create API key**, döp den till "test" och kopiera nyckeln. Skicka sedan
exempel-SBOM:en som följer med repot:

```sh
KEY=<nyckeln>
curl -sk -X POST "https://localhost/api/v1/sbom?project=demo/payments/api" \
  -H "X-API-Key: $KEY" --data-binary @tests/fixtures/cyclonedx.json
```

`-k` godkänner det egengjorda certifikatet. Svaret innehåller `"verdict": "allowed"`. Ladda om webbgränssnittet:
paketen från SBOM:en finns där, markerade **new**, och `demo/payments/api` finns under **Projects**.

Se sedan en blockering:

1. Öppna **Dependencies**, klicka på `npm lodash` och klicka **Block**.
2. Skicka samma SBOM igen. Svaret är nu `"verdict": "blocked"`, och `lodash` har `"status": "blocked"` i listan med
   beroenden.

Kontrollera en SBOM utan att spara något (vad en pull request-pipeline skulle kunna göra):

```sh
curl -sk -X POST "https://localhost/api/v1/check" -H "X-API-Key: $KEY" --data-binary @tests/fixtures/cyclonedx.json
```

För att testa med ett riktigt projekt, gör en SBOM av valfri katalog med [Syft](https://github.com/anchore/syft):

```sh
docker run --rm -v "$PWD:/src:ro" anchore/syft /src -o cyclonedx-json > bom.json
```

### 4. Demodata (valfritt)

Fyller databasen med två användare (`security` / `security-demo-1234` och `reader` / `reader-demo-1234`), en
API-nyckel och några projekt, så att det finns något att klicka runt i:

```sh
docker compose exec -T web python - < scripts/demo_data.py
```

### 5. Stoppa eller börja om

```sh
docker compose down        # stoppa, behåll datan
docker compose down -v     # stoppa och radera databasen: nästa start blir som den allra första
```

---

## B. Prova en gren i Docker

Det här bygger avbildningen från koden i din katalog i stället för att hämta den, så att du kan prova en pull
request exakt som den skulle köras i produktion. Gör steg 1 i del A först.

Lägg till den här raden i `.env`:

```sh
SBOMINATOR_IMAGE=sbominator:local
```

Byt sedan till grenen och bygg:

```sh
git fetch origin
git switch notifications              # pull requestens gren
docker compose up -d --build
```

Använd den som i del A. Efter byte till en annan gren, kör `docker compose up -d --build` igen. Om en gren ändrar
databasen och du sedan går tillbaka till en äldre gren stoppar `migrate` med "Can't locate revision" och inget
annat startar: börja om med `docker compose down -v`.

Ta bort raden `SBOMINATOR_IMAGE` igen för att gå tillbaka till den släppta avbildningen.

---

## C. Köra de automatiska testerna

### Med Docker (inget annat behövs)

```sh
docker compose -f docker-compose.test.yml run --rm tests
```

Det startar en PostgreSQL som slängs efteråt, installerar SBOMinator i en Python-container, och kör samma
kontroller som GitHub: alla tester, och sedan `alembic check` (att databasmigreringarna stämmer med koden). Första
körningen tar några minuter, senare körningar går snabbare. Den slutar med något i stil med `197 passed` och
`No new upgrade operations detected.`

Kör bara vissa tester:

```sh
docker compose -f docker-compose.test.yml run --rm tests pytest -q tests/test_api.py
docker compose -f docker-compose.test.yml run --rm tests pytest -q -k notify
```

Med täckning, som GitHub gör (fallerar under 90 %):

```sh
docker compose -f docker-compose.test.yml run --rm tests pytest -q --cov --cov-report=term
```

Städa efteråt:

```sh
docker compose -f docker-compose.test.yml down -v
```

### Med Python på din dator

Se steg 1 och 2 i del D för Python och testdatabasen, och sedan:

```sh
pytest -q
```

---

## D. Köra koden utan Docker

Här körs SBOMinator direkt på din dator och startar om av sig själv när du ändrar en fil. Bara PostgreSQL körs i
Docker.

### 1. Python 3.11 eller nyare

```sh
python3 --version
```

Om den visar 3.10 eller lägre, installera en nyare med distributionens paket och använd den versionen nedan, till
exempel `python3.12`:

| Distribution | Kommando |
|--------------|----------|
| Ubuntu 24.04, Debian 13 | `sudo apt install python3 python3-venv` (redan 3.12 eller nyare) |
| Ubuntu 22.04 | `sudo add-apt-repository ppa:deadsnakes/ppa && sudo apt install python3.12 python3.12-venv` |
| RHEL / Rocky / Alma 9 | `sudo dnf install python3.12` |
| Fedora | `sudo dnf install python3` |

```sh
python3.12 -m venv .venv          # eller python3 om den är 3.11 eller nyare
. .venv/bin/activate              # gör detta i varje ny terminal
pip install -e '.[dev]'
```

### 2. En databas

```sh
docker run -d --name sbominator-pg -p 5432:5432 \
  -e POSTGRES_USER=sbominator -e POSTGRES_PASSWORD=sbominator -e POSTGRES_DB=sbominator postgres:16
docker exec sbominator-pg createdb -U sbominator sbominator_test   # används av de automatiska testerna
```

> Om du redan kör PostgreSQL på port 5432, använd `-p 5433:5432` och ändra porten i URL:erna nedan.

### 3. Inställningar

```sh
cp .env.example .env
```

Sätt `SBOMINATOR_SECRET_KEY` i `.env` (vilket värde som helst fungerar här, eftersom `.env.example` slår på
`SBOMINATOR_DEV_MODE`, som tillåter inloggning över vanlig HTTP). Använd inte den här `.env` för del A eller B:
kopiera `deploy/compose.env.example` för dem, i en separat klon om du vill ha båda.

### 4. Förbered och starta

```sh
alembic upgrade head
python -m sbominator.cli init                   # skapar root
python -m sbominator.cli set-password root
python scripts/demo_data.py                     # valfri demodata, som i del A
uvicorn sbominator.main:app --reload
```

Öppna <http://localhost:8000>. API-anrop går till `http://localhost:8000/api/v1/...`, och API-dokumentationen finns
på <http://localhost:8000/docs>. Här gör en process allt, även workerns jobb, så du behöver inte starta något annat.

### 5. Städa

```sh
docker rm -f sbominator-pg
```
