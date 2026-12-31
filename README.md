# SBOMinator

Utvecklat av **M1SU Consulting**. *English: [docs/en/README.md](docs/en/README.md)*

Hantering av tillåtna och blockerade beroenden för säkerhetsteam, utifrån SBOM:er.

- CI-pipelines skickar SBOM:er i CycloneDX (JSON eller XML) eller SPDX (JSON) till ett API och får svar på några
  millisekunder: `allowed` eller `blocked`. Färdiga jobb för [GitHub Actions, GitLab CI och Jenkins](#ci-pipelines).
- **Okända beroenden släpps igenom tills någon blockerar dem.** Tills någon har beslutat är deras status
  `unverified`, och de markeras som *nya*.
- Säkerhetspersonalen tillåter och blockerar i ett webbgränssnitt: per paket, per version, per versionsintervall
  (`<2.17.1`) eller per namespace (maven `org.springframework`, npm `@acme`), på sidan **Rules** eller direkt från
  beroendelistan.
- Kända sårbarheter från [OSV.dev](https://osv.dev) visas med allvarlighetsgrad och CVSS-poäng. De rapporteras bara,
  om du inte slår på blockering. Fungerar även utan internet, via en intern spegel som Nexus.
- Egenutvecklade beroenden och beroenden från tredje part hålls isär, per namespace i trädet **Namespaces**.
- Single sign-on med roller från grupper i Keycloak eller Active Directory, notiser till Slack, Teams, e-post eller
  webhooks, och en fullständig historik över varje beslut.

![Översikten: nya beroenden att granska, projekt med blockerade beroenden och kända sårbarheter](docs/images/dashboard.png)

**Handböcker:** [användarhandbok](docs/user-guide.md) för säkerhetspersonal och läsare,
[administratörshandbok](docs/admin-guide.md), och [installation](docs/install.md) för driften.

## Roller

| Roll | Får |
|------|-----|
| `security` | Tillåta och blockera paket, versioner och namespaces, och importera beslut. Får notiser om beroenden och sårbarheter. |
| `license` | Godkänna och förbjuda licenser, globalt eller per projekt *(licenspolicyn kommer i 1.0)*. |
| `admin` | Hantera användare, gruppkopplingar, API-nycklar och inställningar. Fattar inga beslut. |
| `read` | Se och filtrera allt: beroenden, projekt och historik. Ändrar inget. |

Rollerna kan kombineras: den som finns i både security- och license-gruppen får göra båda. Alla inloggade kan läsa.
`owner` och `reporter`, namnen före 1.0, fungerar fortfarande som security och read fram till 2.0.
`root`-kontot som skapas vid första start har alla roller.

Användare kan logga in med **single sign-on** (OpenID Connect: Keycloak, Entra ID, Okta, ...). Rollerna kommer från
deras grupper, via *gruppkopplingar* som administratörer sätter upp på sidan Admin, som i GitLab. Grupper kan
synkas från **Keycloak** eller **Active Directory** (även nästlade grupper), och den som lämnar grupperna spärras.
Se [docs/sso.md](docs/sso.md).

Säkerhetspersonalen får **notiser** om nya beroenden, projekt som blir blockerade, nya sårbarheter och beslut. De
går till Slack, Microsoft Teams, e-post eller en signerad webhook, och var och en med security-rollen kan också få
dem via e-post. Se
[docs/notifications.md](docs/notifications.md).

## API

Varje anrop utom `/check` kräver en API-nyckel. Skapa en på sidan **Admin** under **Create API key** och skicka den
som `Authorization: Bearer <nyckel>` (eller `X-API-Key: <nyckel>`). Nycklar har en behörighet: `submit` (skicka och
kontrollera SBOM:er, läsa listorna; för CI) eller `admin` (även importera beslut). En inloggad webbläsare får läsa
via API:et, men att skicka en SBOM kräver alltid en nyckel.

| Endpoint | Vad den gör |
|----------|-------------|
| `POST /api/v1/sbom?project=<sökväg>` | Svar för en SBOM, som också registreras som projektets aktuella beroenden och i dess historik. Projektet (t.ex. `acme/payments/api`) skapas första gången. Valfritt: `ref` (gren eller tagg), `commit`, `pipeline_url` (länk till CI-jobbet), `wait_for_vulnerabilities=true`. |
| `POST /api/v1/check` | Svar för en SBOM. **Inget sparas.** Fungerar **utan API-nyckel**, så att utvecklare kan kontrollera från sin egen dator (begränsat till `SBOMINATOR_ANONYMOUS_CHECK_PER_MINUTE` per IP-adress; `SBOMINATOR_CHECK_REQUIRES_KEY=true` stänger av det). Valfritt `project=<sökväg>`: då gäller projektets licensregler. |
| `GET /api/v1/lookup?purl=<purl>` | Svar för en paketversion. Inget sparas. |
| `GET /api/v1/packages` | Paket och deras status. Filter: `status` (`allowed`, `blocked`, `unverified`), `origin`, `new`, `q`, `limit`, `offset`. |
| `GET /api/v1/submissions?project=<sökväg>` | Projektets SBOM-historik, nyast först: tid, svar, antal, gren, commit, CI-länk. Filter: `ref`, `limit`, `offset`. |
| `GET /api/v1/submissions/<id>` | En SBOM som den var: resultatet per beroende vid tillfället, och vad som lagts till, tagits bort eller bytt status sedan föregående SBOM (från samma gren). |
| `GET /api/v1/licenses` | Licenser som används (antal paket och projekt, godkänd för alla projekt), licensreglerna, om licenspolicyn är på, och vilka projekt den blockerar eller skulle blockera. |
| `GET /api/v1/licenses/<licens>/projects` | Projekt som använder en licens i sin senaste SBOM, med beroendena. |
| `GET /api/v1/policy` | Exporterar alla beslut, även licensregler, som JSON. `?include_unreviewed=true` tar med resten. |
| `POST /api/v1/policy` | Importerar beslut i exportformatet. Kräver en **admin**-nyckel och ett skäl, `?reason=...`, som sparas i historiken. `?dry_run=true` rapporterar bara vad som skulle ändras. |

SBOM:en är CycloneDX (JSON eller XML) eller SPDX (JSON), skickad som rå request-body eller som ett multipart-fält
med namnet `file`. Den fullständiga beskrivningen finns på `https://<värd>/docs` och `https://<värd>/openapi.json`,
och i [API-specifikationen](docs/project/openapi.json).

### Exempel

```sh
export SBOMINATOR_URL=https://sbominator.example.com
export SBOMINATOR_API_KEY=sbom_...        # från Admin → API keys

# Skicka en SBOM för ett projekt (det vanliga anropet från CI på huvudgrenen), med var den kom från
curl -sS --fail-with-body -X POST \
  "$SBOMINATOR_URL/api/v1/sbom?project=acme/payments/api&ref=main&commit=4f2a9c1&pipeline_url=https://ci.example.com/jobs/812" \
  -H "Authorization: Bearer $SBOMINATOR_API_KEY" \
  -H "Content-Type: application/json" \
  --data-binary @bom.json

# Samma sak, men vänta tills sårbarheterna slagits upp (långsammare; för en första körning eller ett nattligt jobb)
curl -sS --fail-with-body -X POST \
  "$SBOMINATOR_URL/api/v1/sbom?project=acme/payments/api&wait_for_vulnerabilities=true" \
  -H "Authorization: Bearer $SBOMINATOR_API_KEY" --data-binary @bom.json

# Bara kontrollera, spara inget (t.ex. i merge requests); den här gången som filuppladdning
curl -sS --fail-with-body -X POST "$SBOMINATOR_URL/api/v1/check" \
  -H "Authorization: Bearer $SBOMINATOR_API_KEY" -F file=@bom.xml

# En utvecklare kontrollerar sitt eget projekt, utan nyckel: vilka beroenden är blockerade eller overifierade?
mvn -q org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom
curl -sS -X POST "$SBOMINATOR_URL/api/v1/check" --data-binary @target/bom.json \
  | jq -r '.verdict, (.dependencies[] | select(.status != "allowed") | "\(.status)\t\(.purl)\t\(.reason)")'

# En paketversion
curl -sS -G "$SBOMINATOR_URL/api/v1/lookup" -H "Authorization: Bearer $SBOMINATOR_API_KEY" \
  --data-urlencode "purl=pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"

# Historik: projektets SBOM:er från main, sedan en av dem med varje beroende och vad som ändrats
curl -sS -G "$SBOMINATOR_URL/api/v1/submissions" -H "Authorization: Bearer $SBOMINATOR_API_KEY" \
  -d project=acme/payments/api -d ref=main -d limit=20
curl -sS "$SBOMINATOR_URL/api/v1/submissions/812" -H "Authorization: Bearer $SBOMINATOR_API_KEY"

# Paket som ingen har beslutat om än
curl -sS -G "$SBOMINATOR_URL/api/v1/packages" -H "Authorization: Bearer $SBOMINATOR_API_KEY" \
  -d status=unverified -d limit=100

# Exportera alla beslut; importera dem någon annanstans med en admin-nyckel, först som provkörning
curl -sS "$SBOMINATOR_URL/api/v1/policy" -H "Authorization: Bearer $SBOMINATOR_API_KEY" -o policy.json
curl -sS -X POST "$SBOMINATOR_URL/api/v1/policy?dry_run=true&reason=Kopia+fr%C3%A5n+test" -H "Authorization: Bearer $SBOMINATOR_ADMIN_KEY" \
  -H "Content-Type: application/json" --data-binary @policy.json
```

### Svaret

`/sbom` och `/check` svarar så här (förkortat):

```json
{
  "verdict": "blocked",
  "format": "cyclonedx", "spec_version": "1.6",
  "total": 3, "blocked": 1, "new": 1,
  "project": "acme/web", "submission_id": null, "job_id": 1,
  "dependencies": [
    {"purl": "pkg:npm/event-stream@3.3.6", "package": "pkg:npm/event-stream", "version": "3.3.6",
     "status": "blocked", "new": false, "first_seen": false, "origin": "third_party",
     "reason": "package blocked", "note": "Compromised in 2018", "license": "MIT", "vulnerabilities": []},
    {"purl": "pkg:npm/left-pad@1.3.0", "package": "pkg:npm/left-pad", "version": "1.3.0",
     "status": "unverified", "new": true, "first_seen": false, "origin": "third_party",
     "reason": "not yet reviewed, allowed until blocked", "note": "", "license": "WTFPL",
     "vulnerabilities": []},
    {"purl": "pkg:npm/lodash@4.17.20", "package": "pkg:npm/lodash", "version": "4.17.20",
     "status": "allowed", "new": false, "first_seen": false, "origin": "third_party",
     "reason": "package allowed", "note": "", "license": "MIT",
     "vulnerabilities": [
       {"id": "GHSA-35jh-r3h4-6jhm", "severity": "HIGH",
        "cvss_score": 7.2, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H",
        "summary": "Command Injection in lodash", "aliases": ["CVE-2021-23337"],
        "url": "https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm"}]}
  ]
}
```

- `verdict` är `blocked` om något beroende är blockerat, annars `allowed`. **Det är detta en pipeline agerar på.**
  HTTP-statusen är 200 i båda fallen.
- `status` per beroende:
  - `blocked`: blockerat av ett beslut, en regel, eller (bara om det är påslaget) en sårbarhet eller en licens som
    inte är godkänd för projektet (`reason` börjar då med `licence not approved:`).
  - `allowed`: någon har tillåtit det, paketet, versionen eller en regel som täcker det.
  - `unverified`: ingen har beslutat om det än. Det släpps igenom, men ingen har tittat på det.
- `new`: ingen har beslutat om paketet eller ett namespace ovanför det. `first_seen`: aldrig sett före den här
  SBOM:en.
- `license`: licensen som SPDX-uttryck, eller `unknown` om SBOM:en inte anger någon som går att läsa.
- `reason` säger vilken regel som avgjorde; `note` är säkerhetspersonalens anteckning om den.
- `vulnerabilities`: kända sårbarheter från OSV.dev, den värsta först. De rapporteras bara, om inte blockering är
  påslagen (se [Sårbarheter](#sårbarheter)).
- `job_id`: SBOM:en registreras av en worker direkt efter svaret. Med `wait_for_vulnerabilities=true` registreras
  den först, och `submission_id` sätts i stället. `/check` sätter ingen av dem, och `project` är `null` om inte `project` gavs.
- `/lookup` svarar med en enda post i `dependencies`.
- Fel: `401` saknad eller felaktig nyckel, `429` för många kontroller utan nyckel (vänta en minut eller använd en
  nyckel), `403` nyckel utan rätt behörighet, `413` för stor SBOM (`SBOMINATOR_MAX_SBOM_BYTES`), `422` oläslig SBOM
  eller felaktig parameter. Body är `{"detail": "..."}`.

## CI-pipelines

En pipeline gör tre saker: tar fram en SBOM, skickar den, och fallerar om svaret är `blocked`. Skicka till
`/api/v1/sbom?project=<sökväg>` från huvudgrenen, så att SBOMinator vet vad projektet använder, och till
`/api/v1/check` från merge requests och pull requests, så att de kontrolleras utan att registreras. Använd en
stabil projektsökväg, till exempel repots sökväg. Skicka också med `ref`, `commit` och `pipeline_url`: de syns i
projektets historik, bredvid vad projektet använde vid tillfället.

Spara API-nyckeln som en hemlighet i CI-systemet (behörighet `submit`). Exemplen behöver `curl` och `jq`.

**Att ta fram SBOM:en.** Byggverktyget känner beroendena bäst:

| Bygge | Kommando | SBOM-fil |
|-------|----------|----------|
| Maven | `mvn -B org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom` | `target/bom.json` |
| Gradle | Lägg till pluginen, `plugins { id("org.cyclonedx.bom") version "3.6.1" }`, sedan `./gradlew cyclonedxBom` | `build/reports/cyclonedx/bom.json` |
| npm | `npm sbom --sbom-format cyclonedx > bom.json` (npm 9+) | `bom.json` |
| Allt annat | [Syft](https://github.com/anchore/syft): `syft scan dir:. -o cyclonedx-json=bom.json` | `bom.json` |

**Själva kontrollen** är densamma överallt:

```sh
# Builds go on when SBOMinator can't give a verdict (down, slow, misconfigured); only "blocked" stops them.
STATUS=$(curl -sS --max-time "${SBOMINATOR_TIMEOUT:-30}" --retry 2 --retry-connrefused -o sbominator.json \
  -w '%{http_code}' -X POST "$ENDPOINT" \
  -H "Authorization: Bearer $SBOMINATOR_API_KEY" -H "Content-Type: application/json" \
  --data-binary @target/bom.json) || STATUS=000
if [ "$STATUS" != 200 ] || ! VERDICT=$(jq -er .verdict sbominator.json 2>/dev/null); then
  echo "WARNING: no verdict from SBOMinator (HTTP $STATUS), dependency check skipped: $(head -c 300 sbominator.json 2>/dev/null)"
  exit 0
fi
jq -r '.dependencies[] | select(.status=="blocked") | "BLOCKED     \(.purl)  \(.reason) \(.note)"' sbominator.json
jq -r '.dependencies[] | select(.status=="unverified") | "unverified  \(.purl)"' sbominator.json
if [ "$VERDICT" = blocked ] && [ "$GATE" = warn ]; then
  echo "WARNING: blocked dependencies. This branch is only checked; a merge request with them will fail."
  exit 0
fi
test "$VERDICT" != blocked
```

Var pipelinen körs avgör vad som händer:

| Pipeline | Anrop | Blockerade beroenden |
|----------|-------|----------------------|
| Defaultbranchen (`main`) | `/sbom`: registreras, med historik | Bygget fallerar |
| Merge request / pull request | `/check`: inget sparas | Bygget fallerar |
| Andra brancher | `/check`: inget sparas | Varning, bygget går vidare |

Så registreras bara det som faktiskt finns på defaultbranchen, medan en merge request stoppas innan något
blockerat kommer in. I exemplen bestämmer variabeln `GATE` om ett blockerat svar fäller bygget (`fail`) eller
bara varnar (`warn`).

Bara svaret `blocked` stoppar bygget. Får bygget inget svar, för att SBOMinator ligger nere, svarar för långsamt
(`SBOMINATOR_TIMEOUT`, standard 30 sekunder per försök, två nya försök), svarar med ett fel eller nekar nyckeln,
släpps bygget igenom och loggen skriver `WARNING: no verdict from SBOMinator` med HTTP-status och felet. Larma på
den raden, eller på `/healthz`, så att en felaktig nyckel inte går obemärkt förbi.

### GitHub Actions

`.github/workflows/sbominator.yml` (finns också i [examples/](examples/github-actions-sbom-gate.yml)). Lägg till
hemligheten `SBOMINATOR_API_KEY` och variabeln `SBOMINATOR_URL` under **Settings → Secrets and variables → Actions**.

```yaml
name: SBOMinator
# Pull requests and the default branch fail on blocked dependencies; the default branch also registers the SBOM
# (dependencies, history). Other branches are only checked and warn.
on:
  push:
  pull_request:

jobs:
  sbominator:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-java@v4
        with: {distribution: temurin, java-version: "21", cache: maven}

      - name: Build SBOM
        run: mvn -B -q org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom

      - name: Check dependencies
        env:
          SBOMINATOR_URL: ${{ vars.SBOMINATOR_URL }}
          SBOMINATOR_API_KEY: ${{ secrets.SBOMINATOR_API_KEY }}
          PROJECT: ${{ github.repository }}
          EVENT: ${{ github.event_name }}
          DEFAULT_BRANCH: ${{ github.event.repository.default_branch }}
        run: |
          if [ "$EVENT" = pull_request ]; then
            ENDPOINT="$SBOMINATOR_URL/api/v1/check?project=$PROJECT" GATE=fail
          elif [ "$GITHUB_REF_NAME" = "$DEFAULT_BRANCH" ]; then
            ENDPOINT="$SBOMINATOR_URL/api/v1/sbom?project=$PROJECT&ref=$GITHUB_REF_NAME&commit=$GITHUB_SHA"
            ENDPOINT="$ENDPOINT&pipeline_url=$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
            GATE=fail
          else
            ENDPOINT="$SBOMINATOR_URL/api/v1/check?project=$PROJECT" GATE=warn
          fi
          # Builds go on when SBOMinator can't give a verdict (down, slow, misconfigured); only "blocked" stops them.
          STATUS=$(curl -sS --max-time "${SBOMINATOR_TIMEOUT:-30}" --retry 2 --retry-connrefused -o sbominator.json \
            -w '%{http_code}' -X POST "$ENDPOINT" \
            -H "Authorization: Bearer $SBOMINATOR_API_KEY" -H "Content-Type: application/json" \
            --data-binary @target/bom.json) || STATUS=000
          if [ "$STATUS" != 200 ] || ! VERDICT=$(jq -er .verdict sbominator.json 2>/dev/null); then
            echo "WARNING: no verdict from SBOMinator (HTTP $STATUS), dependency check skipped: $(head -c 300 sbominator.json 2>/dev/null)"
            exit 0
          fi
          jq -r '.dependencies[] | select(.status=="blocked") | "BLOCKED     \(.purl)  \(.reason) \(.note)"' sbominator.json
          jq -r '.dependencies[] | select(.status=="unverified") | "unverified  \(.purl)"' sbominator.json
          if [ "$VERDICT" = blocked ] && [ "$GATE" = warn ]; then
            echo "WARNING: blocked dependencies. This branch is only checked; a merge request with them will fail."
            exit 0
          fi
          test "$VERDICT" != blocked
```

För ett projekt utan Maven, byt ut de två Java-stegen mot `- uses: anchore/sbom-action@v0`
(`with: {format: cyclonedx-json, output-file: target/bom.json, upload-artifact: false}`).

### GitLab CI

I `.gitlab-ci.yml` (finns också i [examples/](examples/gitlab-ci.yml)). Lägg till `SBOMINATOR_URL` och
`SBOMINATOR_API_KEY` under **Settings → CI/CD → Variables**, nyckeln maskerad och skyddad. En skyddad nyckel
finns bara på skyddade brancher. Merge requests och andra brancher anropar därför `/check` utan nyckel, vilket är
tillåtet om inte `SBOMINATOR_CHECK_REQUIRES_KEY` är satt (högst 60 anrop i minuten per IP-adress). En pipeline för
en branch med en öppen merge request körs inte, eftersom merge request-pipelinen redan kontrollerar samma kod.

```yaml
stages: [build, verify]

sbom:
  stage: build
  image: maven:3.9-eclipse-temurin-21
  script:
    - mvn -B -q org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom
  artifacts:
    paths: [target/bom.json]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH && $CI_OPEN_MERGE_REQUESTS
      when: never
    - if: $CI_COMMIT_BRANCH

sbominator:
  stage: verify
  image: alpine:3.20
  needs: [sbom]
  before_script:
    - apk add --no-cache curl jq
  script:
    - |
      if [ "$CI_PIPELINE_SOURCE" = merge_request_event ]; then
        ENDPOINT="$SBOMINATOR_URL/api/v1/check?project=$CI_PROJECT_PATH" GATE=fail
      elif [ "$CI_COMMIT_BRANCH" = "$CI_DEFAULT_BRANCH" ]; then
        ENDPOINT="$SBOMINATOR_URL/api/v1/sbom?project=$CI_PROJECT_PATH&ref=$CI_COMMIT_REF_NAME"
        ENDPOINT="$ENDPOINT&commit=$CI_COMMIT_SHA&pipeline_url=$CI_PIPELINE_URL"
        GATE=fail
      else
        ENDPOINT="$SBOMINATOR_URL/api/v1/check?project=$CI_PROJECT_PATH" GATE=warn
      fi
      # Builds go on when SBOMinator can't give a verdict (down, slow, misconfigured); only "blocked" stops them.
      STATUS=$(curl -sS --max-time "${SBOMINATOR_TIMEOUT:-30}" --retry 2 --retry-connrefused -o sbominator.json \
        -w '%{http_code}' -X POST "$ENDPOINT" \
        -H "Authorization: Bearer $SBOMINATOR_API_KEY" -H "Content-Type: application/json" \
        --data-binary @target/bom.json) || STATUS=000
      if [ "$STATUS" != 200 ] || ! VERDICT=$(jq -er .verdict sbominator.json 2>/dev/null); then
        echo "WARNING: no verdict from SBOMinator (HTTP $STATUS), dependency check skipped: $(head -c 300 sbominator.json 2>/dev/null)"
        exit 0
      fi
      jq -r '.dependencies[] | select(.status=="blocked") | "BLOCKED     \(.purl)  \(.reason) \(.note)"' sbominator.json
      jq -r '.dependencies[] | select(.status=="unverified") | "unverified  \(.purl)"' sbominator.json
      if [ "$VERDICT" = blocked ] && [ "$GATE" = warn ]; then
        echo "WARNING: blocked dependencies. This branch is only checked; a merge request with them will fail."
        exit 0
      fi
      test "$VERDICT" != blocked
  artifacts:
    when: always
    paths: [sbominator.json]
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH && $CI_OPEN_MERGE_REQUESTS
      when: never
    - if: $CI_COMMIT_BRANCH
```

### Jenkins

En `Jenkinsfile` för en multibranch-pipeline (finns också i [examples/](examples/Jenkinsfile)). Lägg till nyckeln
som en **Secret text**-credential med ID:t `sbominator-api-key`. Agenten behöver Maven, `curl` och `jq`.

```groovy
pipeline {
  agent any
  environment {
    SBOMINATOR_URL = 'https://sbominator.example.com'
    SBOMINATOR_PROJECT = 'acme/payments/ledger-service'
    DEFAULT_BRANCH = 'main'
  }
  stages {
    stage('Build SBOM') {
      steps {
        sh 'mvn -B -q org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom'
      }
    }
    stage('SBOMinator') {
      steps {
        withCredentials([string(credentialsId: 'sbominator-api-key', variable: 'SBOMINATOR_API_KEY')]) {
          // Single quotes: the shell expands the variables, so Groovy never sees the key.
          sh '''
            if [ -n "$CHANGE_ID" ]; then
              ENDPOINT="$SBOMINATOR_URL/api/v1/check?project=$SBOMINATOR_PROJECT" GATE=fail
            elif [ "$BRANCH_NAME" = "$DEFAULT_BRANCH" ]; then
              ENDPOINT="$SBOMINATOR_URL/api/v1/sbom?project=$SBOMINATOR_PROJECT&ref=$BRANCH_NAME"
              ENDPOINT="$ENDPOINT&commit=$GIT_COMMIT&pipeline_url=$BUILD_URL"
              GATE=fail
            else
              ENDPOINT="$SBOMINATOR_URL/api/v1/check?project=$SBOMINATOR_PROJECT" GATE=warn
            fi
            # Builds go on when SBOMinator can't give a verdict (down, slow, misconfigured); only "blocked" stops them.
            STATUS=$(curl -sS --max-time "${SBOMINATOR_TIMEOUT:-30}" --retry 2 --retry-connrefused -o sbominator.json \\
              -w '%{http_code}' -X POST "$ENDPOINT" \\
              -H "Authorization: Bearer $SBOMINATOR_API_KEY" -H "Content-Type: application/json" \\
              --data-binary @target/bom.json) || STATUS=000
            if [ "$STATUS" != 200 ] || ! VERDICT=$(jq -er .verdict sbominator.json 2>/dev/null); then
              echo "WARNING: no verdict from SBOMinator (HTTP $STATUS), dependency check skipped: $(head -c 300 sbominator.json 2>/dev/null)"
              exit 0
            fi
            jq -r '.dependencies[] | select(.status=="blocked") | "BLOCKED     \\(.purl)  \\(.reason) \\(.note)"' sbominator.json
            jq -r '.dependencies[] | select(.status=="unverified") | "unverified  \\(.purl)"' sbominator.json
            if [ "$VERDICT" = blocked ] && [ "$GATE" = warn ]; then
              echo "WARNING: blocked dependencies. This branch is only checked; a merge request with them will fail."
              exit 0
            fi
            test "$VERDICT" != blocked
          '''
        }
      }
    }
  }
  post {
    always { archiveArtifacts artifacts: 'sbominator.json', allowEmptyArchive: true }
  }
}
```

`CHANGE_ID` är satt för pull requests i en multibranch-pipeline, och `DEFAULT_BRANCH` namnger branchen som
registreras. I ett vanligt pipeline-jobb för bara defaultbranchen, ta bort `if`-satsen och skicka alltid till `/sbom`. Inom `'''` gör Groovy om `\\(` till `\(`,
vilket är vad `jq` behöver.

## Sårbarheter

Varje paketversion slås upp på [OSV.dev](https://osv.dev) (GitHub advisories, PyPA, Go, RustSec med flera), i
bakgrunden efter varje SBOM, och uppdateras när uppgifterna är äldre än 24 timmar. Kända sårbarheter, med
allvarlighetsgrad och CVSS-baspoäng (`cvss_score`, `cvss_vector`: den nyaste CVSS-versionen i posten, 4.0 före 3.x
före 2.0), syns i API-svaren (`vulnerabilities` per beroende), på översikten ("Known vulnerabilities in use"), på
projektsidorna (filtret "Only vulnerable") och per version på paketsidan.

- Som standard **rapporteras** sårbarheter bara, de blockerar aldrig. För att slå på blockering, använd reglaget
  under **Admin → Verdict**, eller sätt `SBOMINATOR_BLOCK_ON_SEVERITY` till `LOW`, `MODERATE`, `HIGH` eller `CRITICAL`, och/eller
  `SBOMINATOR_BLOCK_ON_CVSS` till en CVSS-baspoäng som `9.0`, för att **blockera** versioner med en sårbarhet på
  eller över den nivån (vilken som helst av dem blockerar). Säkerhetspersonalen kan ändå acceptera risken för en
  exakt version med en versionsregel.
- `POST /api/v1/sbom?project=…&wait_for_vulnerabilities=true` slår upp dem innan svaret, så att en CI-grind ser dem
  redan vid första körningen.
- `python -m sbominator.cli scan-vulns` uppdaterar allt (t.ex. varje natt från cron); `--all` kontrollerar om
  varje version.
- Som standard behöver servern utgående HTTPS till `api.osv.dev` (anropen avbryts efter
  `SBOMINATOR_OSV_TIMEOUT_SECONDS`). Stäng av uppslagningar med `SBOMINATOR_OSV_ENABLED=false`.

### Utan internet, via Nexus eller Artifactory

Med `SBOMINATOR_OSV_SOURCE=local` importerar SBOMinator OSV:s databas (en zip-fil per ekosystem) och matchar
versioner lokalt, utan nätverksåtkomst och utan beroende av api.osv.dev. Kommandoradsverktyget flyttar
zip-filerna:

```sh
# På en dator med internetåtkomst (behöver ingen databas): hämta från OSV och ladda upp till ert repository
export SBOMINATOR_OSV_UPLOAD_URL=https://nexus.example.com/repository/osv/   # Nexus raw / Artifactory generic
export SBOMINATOR_OSV_UPLOAD_USERNAME=osv-uploader SBOMINATOR_OSV_UPLOAD_PASSWORD=...
python -m sbominator.cli osv-mirror Maven npm PyPI Go
#   eller i två steg, med filerna överförda däremellan:
#   osv-download Maven npm PyPI Go --dir ./osv   och senare   osv-upload ./osv/*.zip

# På SBOMinator-servern: workern hämtar från ert repository var 6:e timme och importerar det som ändrats
export SBOMINATOR_OSV_SOURCE=local
export SBOMINATOR_OSV_DOWNLOAD_URL=https://nexus.example.com/repository/osv/
python -m sbominator.cli osv-sync          # eller direkt, för hand
```

Helt utan repository: `osv-download ... --dir ./osv` på utsidan, för in filerna, `osv-import osv/*.zip`.
**[docs/vulnerability-data.md](docs/vulnerability-data.md)** har hela guiden: att sätta upp repositoryt i Nexus
eller Artifactory och dess rättigheter, varje kommando och inställning, körning med Docker, och interna CA:er.

## Så fungerar beslut

- Ett **paket** är en purl utan version (`pkg:npm/lodash`). Att godkänna eller blockera gäller alla versioner.
- En **namespace-regel** tillåter eller blockerar allt under en del av en purl-sökväg, t.ex. maven
  `org.springframework` (som också täcker `org.springframework.boot`, men inte `org.springframeworkx`). Maven-
  groupId:n delas på punkter, andra ekosystem på snedstreck (npm-scopes som `@angular`, Go-sökvägar som
  `github.com/acme`). Bläddra och sätt dem under **Namespaces**, ett träd per ekosystem med antal nya och
  blockerade paket på varje nivå. Den mest specifika namespace-regeln vinner, den gäller även paket som aldrig setts,
  och paket som täcks av en regel visas inte som nya.
- Ett **versionsintervall** tillåter eller blockerar varje version i det, t.ex. `<2.17.1` eller `>=2.0.0, <2.17.1`.
  Versioner jämförs så som varje ekosystem ordnar dem (npm semver, PEP 440 för PyPI, Maven och så vidare, via
  [univers](https://github.com/aboutcode-org/univers)), och intervallen sparas i purl-notationen
  [vers](https://github.com/package-url/purl-spec/blob/main/VERSION-RANGE-SPEC.rst).
- En **version** kan gå före sitt paket (`Block this version` / `Allow this version`) på paketsidan.
- Företräde: regel för exakt version, sedan en känd sårbarhet på eller över `SBOMINATOR_BLOCK_ON_SEVERITY` eller
  `SBOMINATOR_BLOCK_ON_CVSS`, sedan intervallregler (ett blockerande intervall vinner över ett tillåtande), sedan
  paketets eget beslut, sedan den mest specifika namespace-regeln, sedan standardvärdet (tillåtet).
- Varje beslut loggas med vem, när och anteckningen, under **History**.
- Beslut kan exporteras och importeras som JSON (formatet `sbominator-policy`) under **Admin** eller via API:et, för
  säkerhetskopior, flytt från ett annat verktyg eller för att hålla listan i git:

  ```json
  {"format": "sbominator-policy", "version": 1,
   "namespaces": [{"type": "maven", "prefix": "org.springframework", "status": "allowed", "note": "Approved vendor"}],
   "internal_namespaces": [{"type": "maven", "prefix": "se.acme"}],
   "packages": [
    {"package": "pkg:npm/event-stream", "status": "blocked", "note": "Compromised in 2018"},
    {"package": "pkg:maven/org.apache.logging.log4j/log4j-core", "status": "allowed",
     "ranges": [{"range": ">=2.0.0|<2.17.1", "status": "blocked", "note": "Log4Shell"}]}
  ]}
  ```

  En import skapar eller uppdaterar de listade paketen och lämnar alla andra orörda.
- Purl:er normaliseras enligt purl-specifikationen (t.ex. npm- och PyPI-namn med gemener, PyPI `_`/`.` → `-`).
  Komponenter utan purl blir `pkg:generic/<namn>@<version>`.

## Köra

**Se [docs/install.md](docs/install.md) för installation steg för steg**: snabbstart med Docker Compose, intern
eller extern PostgreSQL, HTTPS, single sign-on, notiser, sårbarhetsdata utan internet, CI-pipelines,
uppgraderingar och säkerhetskopior. För att prova på din egen dator eller testa en gren, se
[docs/local-testing.md](docs/local-testing.md). För en fullständig demo med single sign-on (Keycloak) och en
Nexus-spegel för sårbarheter på en dator, se [demo/](demo/README.md).

Kortversionen, med databasen i en container:

```sh
git clone --depth 1 --branch v1.0.0-rc2 https://github.com/m1su-consulting/sbominator.git && cd sbominator
cp deploy/compose.env.example .env     # fyll i SBOMINATOR_SECRET_KEY, SBOMINATOR_SITE, POSTGRES_PASSWORD, ...
docker compose up -d
```

Avbildningar publiceras som `ghcr.io/m1su-consulting/sbominator:<version>` (`latest` är den senaste releasen,
`edge` följer `main`). Första starten skapar ett **root**-konto (alla roller) som alltid kan logga in.
Se guiden.

Lokalt (Python 3.11+, PostgreSQL 14+):

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
cp .env.example .env            # justera databasens URL; sätt SBOMINATOR_DEV_MODE=true för lokal användning
alembic upgrade head
python -m sbominator.cli init     # skapar root
python -m sbominator.cli set-password root
python -m sbominator.cli create-api-key "local testing"          # lägg till --scope admin för att tillåta import
uvicorn sbominator.main:app --reload
```

`python scripts/demo_data.py` fyller en tom utvecklingsdatabas med demoanvändare (`security`/`security-demo-1234`,
`reader`/`reader-demo-1234`), en API-nyckel och några projekt.

### Konfiguration

Inställningar sätts som miljövariabler, i en konfigurationsfil, eller båda. För varje inställning vinner den
första av dessa:

1. miljövariabeln `SBOMINATOR_<NAMN>` (en tom variabel räknas som ej satt)
2. `.env` i arbetskatalogen
3. en hemlighetsfil med namnet `SBOMINATOR_<NAMN>` i `/run/secrets` (Docker/Kubernetes secrets; byt katalog med
   `SBOMINATOR_SECRETS_DIR`). Använd detta för lösenord och nycklar, så att de inte hamnar i miljön.
4. konfigurationsfilen `/etc/sbominator/config.toml` (eller `SBOMINATOR_CONFIG_FILE`). Utgå från
   [config.example.toml](config.example.toml). Tabeller grupperar inställningar: `[oidc] issuer` är
   `SBOMINATOR_OIDC_ISSUER`. Okända nycklar stoppar starten, så att stavfel upptäcks. Med Docker Compose, lägg den
   i `config/config.toml`.
5. standardvärdet

Användare, gruppkopplingar och beslut finns i databasen och hanteras i gränssnittet, inte i konfigurationen.

| Variabel | Standard | |
|----------|----------|---|
| `SBOMINATOR_DATABASE_URL` | `postgresql+psycopg://sbominator:sbominator@localhost:5432/sbominator` | |
| `SBOMINATOR_SECRET_KEY` | ingen | **Obligatorisk.** Signerar inloggningssessioner; minst 32 slumpmässiga tecken. Appen startar inte utan den. |
| `SBOMINATOR_DEV_MODE` | `false` | Bara för lokal utveckling: tillåter en svag hemlighet och sessionscookies över vanlig HTTP. |
| `SBOMINATOR_SESSION_MAX_AGE_SECONDS` | 28800 | Hur länge en inloggning varar. |
| `SBOMINATOR_LOGIN_MAX_FAILURES` / `SBOMINATOR_LOGIN_WINDOW_SECONDS` | 5 / 900 | Misslyckade inloggningar per användarnamn och per IP innan inloggning pausas under perioden. |
| `SBOMINATOR_INTERNAL_PURL_PREFIXES` | tom | Kommaseparerade purl-prefix som räknas som egna, t.ex. `pkg:npm/%40acme/,pkg:maven/se.acme`. |
| `SBOMINATOR_MAX_SBOM_BYTES` | 52428800 | |
| `SBOMINATOR_INGEST` | `queue` | `queue`: svara på `/sbom` direkt och registrera i en worker. `inline`: registrera innan svaret. |
| `SBOMINATOR_EMBEDDED_WORKER` | `true` | Kör en worker-tråd i webbprocessen. Docker Compose stänger av den och kör worker-containrar. |
| `SBOMINATOR_DB_POOL_SIZE` / `_MAX_OVERFLOW` | 10 / 10 | Databasanslutningar per process. |
| `SBOMINATOR_OSV_ENABLED` | `true` | Slå upp sårbarheter på OSV.dev. |
| `SBOMINATOR_OSV_SOURCE` | `api` | `api`: fråga api.osv.dev. `local`: använd den importerade OSV-databasen, utan nätverk (se Utan internet). |
| `SBOMINATOR_OSV_TIMEOUT_SECONDS` | 10 | Tidsgräns för anrop till OSV-API:et. |
| `SBOMINATOR_OSV_DOWNLOAD_URL` | OSV:s bucket | Var `osv-sync` hämtar zip-filerna per ekosystem, t.ex. en raw-proxy i Nexus. |
| `SBOMINATOR_OSV_SYNC_INTERVAL_HOURS` | 6 | Med `OSV_SOURCE=local`: hur ofta workern frågar efter nya OSV-filer och importerar de som ändrats. 0 = aldrig. |
| `SBOMINATOR_OSV_DOWNLOAD_USERNAME` / `_PASSWORD` | tom | Basic auth mot spegeln (Nexus-användare eller användartoken). |
| `SBOMINATOR_OSV_DOWNLOAD_TOKEN` | tom | Bearer-token mot spegeln, i stället för användarnamn och lösenord. |
| `SBOMINATOR_OSV_DOWNLOAD_CA_BUNDLE` | tom | PEM-fil med CA:n som signerat spegelns certifikat. |
| `SBOMINATOR_OSV_UPLOAD_URL` | tom | Var `osv-upload` och `osv-mirror` laddar upp OSV-zip-filerna: ett raw-repository i Nexus eller ett generic-repository i Artifactory. `--to` går före. Se [docs/vulnerability-data.md](docs/vulnerability-data.md). |
| `SBOMINATOR_OSV_UPLOAD_USERNAME` / `_PASSWORD` / `_TOKEN` | tom | Inloggningsuppgifter för uppladdningen. |
| `SBOMINATOR_OSV_MAX_AGE_HOURS` | 24 | Kontrollera en version igen när dess uppgifter är äldre än så. |
| `SBOMINATOR_OIDC_ISSUER`, `SBOMINATOR_GROUP_SYNC`, `SBOMINATOR_LDAP_*`, ... | tom | Single sign-on och gruppsynk, se [docs/sso.md](docs/sso.md). |
| `SBOMINATOR_PUBLIC_URL`, `SBOMINATOR_SMTP_*` | tom | Länkar och e-post för notiser, se [docs/notifications.md](docs/notifications.md). |
| `SBOMINATOR_CA_BUNDLE` | tom | PEM-fil med interna CA:er att lita på, utöver de publika, för varje utgående anslutning: SSO, Keycloak, LDAP, OSV-spegeln, webhooks och e-post. |
| `SBOMINATOR_HISTORY_RETENTION_DAYS` | tom | Glöm historiken per beroende för SBOM:er äldre än så många dagar; sammanfattningen (tid, svar, antal, gren, commit) finns kvar. Tom behåller allt. |
| `SBOMINATOR_CHECK_REQUIRES_KEY` | `false` | `true`: `/check` kräver en API-nyckel som alla andra endpoints. Som standard kan alla som når SBOMinator kontrollera en SBOM (inget sparas). |
| `SBOMINATOR_ANONYMOUS_CHECK_PER_MINUTE` | 60 | Kontroller utan nyckel per minut och IP-adress, för alla API-instanser tillsammans. 0 = ingen gräns. |
| `SBOMINATOR_METRICS_ENABLED` | `true` | Prometheus-mätvärden på API:ets `/metrics`. Se [administratörshandboken](docs/admin-guide.md#mätvärden). |
| `SBOMINATOR_METRICS_TOKEN` | tom | Kräv den här bearer-token för `/metrics`. |
| `SBOMINATOR_BLOCK_ON_SEVERITY` | tom | `LOW`/`MODERATE`/`HIGH`/`CRITICAL`: blockera versioner med en sårbarhet så allvarlig eller värre. Tom rapporterar bara. Låser fältet under **Admin → Verdict**. |
| `SBOMINATOR_LICENCE_POLICY` | `false` | `true`: blockera beroenden vars licens inte är godkänd för projektet. Se först på sidan **Licences** vilka projekt det skulle blockera. Utan den slås policyn på och av under **Admin → Verdict**. |
| `SBOMINATOR_BLOCK_ON_CVSS` | tom | En CVSS-baspoäng (0.1–10.0), t.ex. `9.0`: blockera versioner med en sårbarhet med den poängen eller högre. Tom rapporterar bara. |

Kör bakom HTTPS i produktion: sessionscookies är märkta `Secure`, så inloggning fungerar bara över HTTPS om inte
`SBOMINATOR_DEV_MODE=true`. Spärren för inloggningsförsök hålls i minnet per process; om du kör flera processer,
lägg till begränsning i den omvända proxyn också. Se [SECURITY.md](SECURITY.md) för att rapportera sårbarheter.

## Tester

Testerna behöver en PostgreSQL-databas (standard `sbominator_test`, ändra med `SBOMINATOR_DATABASE_URL`):

```sh
pytest
```

Eller, med bara Docker installerat: `docker compose -f docker-compose.test.yml run --rm tests`. Se
[docs/local-testing.md](docs/local-testing.md) för att prova SBOMinator och dess grenar på din egen dator.

## Releaser

Releaser följer [semantisk versionering](https://semver.org/) och listas i [CHANGELOG.md](CHANGELOG.md).
[docs/stability.md](docs/stability.md) säger vad som är publikt (API, inställningar, kommandorad, webhooks,
avbildning) och förblir kompatibelt inom en huvudversion, och hur uppgraderingar fungerar. CI uppgraderar varje
release sedan 0.1.0 till den aktuella koden och kontrollerar att användare, nycklar, beslut och svar finns kvar.
För att släppa en release:

1. Sätt den nya versionen i `sbominator/__init__.py` och i Helm-chartets `Chart.yaml` (`version` och
   `appVersion`), och lägg till ett avsnitt för den i `CHANGELOG.md`, i en pull request. Ett test kontrollerar att
   versionerna är lika.
2. När den är sammanslagen: pusha antingen en tagg (`git tag v0.0.2 && git push origin v0.0.2`) eller, på
   github.com, gå till **Releases → Draft a new release**, skriv taggen `v0.0.2` (mål `main`) och klicka
   **Publish release**.

Taggen bygger och testar avbildningen, publicerar `ghcr.io/m1su-consulting/sbominator:<version>` och skapar eller
uppdaterar GitHub-releasen med avsnittet ur CHANGELOG. Arbetsflödet fallerar om taggen och `__version__` skiljer
sig.

## Projektdokument

[docs/project](docs/project/README.md) innehåller projektet dokumenterat som ett beställt projekt, ett dokument per
roll: beställningen, kraven, arkitekturen, testplanen, handböckerna, kodgranskningen och överlämningen.

## Licens

Copyright 2026 M1SU Consulting. Licensierad under Apache License 2.0, se [LICENSE](LICENSE) och [NOTICE](NOTICE).
Du får använda, ändra och sprida den, även kommersiellt, så länge licensen och notisen behålls.

## Bidra

Felrapporter, önskemål och pull requests är välkomna. Rapportera fel och önska funktioner via
[formulären för ärenden](https://github.com/m1su-consulting/sbominator/issues/new/choose), och rapportera
säkerhetsproblem så som [SECURITY.md](SECURITY.md) beskriver. [CONTRIBUTING.md](CONTRIBUTING.md) förklarar hur man
sätter upp en utvecklingsmiljö och vad en pull request behöver. Alla ändringar i `main` går via pull requests och
granskas och slås ihop av M1SU Consulting.
