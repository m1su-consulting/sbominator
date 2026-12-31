# SBOMinator

Developed by **M1SU Consulting**. *Svenska: [README.md](../../README.md)*

Allow/block-list management of dependencies for security teams, fed by SBOMs.

- CI pipelines send CycloneDX (JSON or XML) or SPDX (JSON) SBOMs to an API and get a verdict back in
  milliseconds: `allowed` or `blocked`. Ready-made jobs for [GitHub Actions, GitLab CI and Jenkins](#ci-pipelines).
- **Unknown dependencies pass until someone blocks them.** Until the security role has decided, their status is
  `unverified` and they are highlighted as *new*.
- Owners allow and block in a web UI: per package, per version, per version range (`<2.17.1`) or per namespace
  (maven `org.springframework`, npm `@acme`), on the **Rules** page or straight from the dependency list.
- Known vulnerabilities from [OSV.dev](https://osv.dev) are shown with severity and CVSS score. They are only
  reported unless you turn blocking on. Works without internet too, through an internal mirror such as Nexus.
- In-house and third-party dependencies are told apart, per namespace in the **Namespaces** tree.
- Single sign-on with roles from Keycloak or Active Directory groups, notifications to Slack, Teams, email or
  webhooks, and a full history of every decision.

![The Overview: new dependencies to review, projects using blocked dependencies and known vulnerabilities](../images/dashboard.png)

**Guides:** [user guide](user-guide.md) for security staff and readers,
[administrator guide](admin-guide.md), and [installation](install.md) for operators.

## Roles

| Role | Can |
|------|-----|
| `security` | Allow and block packages, versions and namespaces, and import decisions. Gets dependency and vulnerability notifications. |
| `license` | Approve and forbid licences, for all projects or per project *(the licence policy comes in 1.0)*. |
| `admin` | Manage users, group links, API keys and settings. Makes no decisions. |
| `read` | See and filter everything: dependencies, projects and history. Changes nothing. |

Roles combine: someone in both the security and the license group can do both. Everyone signed in can read.
`owner` and `reporter`, the names from before 1.0, still work as security and read until 2.0.
The `root` account created on first start has every role.

People can sign in with **single sign-on** (OpenID Connect: Keycloak, Entra ID, Okta, ...). Their roles come
from their groups through *group links* that administrators set up on the Admin page, as in GitLab. Groups
can be synced from **Keycloak** or **Active Directory** (nested groups included), and people who leave the
groups are blocked. See [docs/sso.md](sso.md).

Security staff get **notifications** about new dependencies, projects that become blocked, new vulnerabilities
and decisions. They go to Slack, Microsoft Teams, email or a signed webhook, and everyone with the security role
can also get them by email. See [docs/notifications.md](notifications.md).

## API

Every call except `/check` needs an API key. Create one on the **Admin** page under **Create API key** and send it as `Authorization: Bearer <key>`
(or `X-API-Key: <key>`). Keys have a scope: `submit` (send and check SBOMs, read the lists; for CI) or `admin`
(also import decisions). A signed-in browser may read through the API, but sending an SBOM always needs a key.

| Endpoint | What it does |
|----------|--------------|
| `POST /api/v1/sbom?project=<path>` | Verdict for an SBOM, and registers it as the project's current dependencies and in its history. The project (e.g. `acme/payments/api`) is created on first use. Optional: `ref` (branch or tag), `commit`, `pipeline_url` (link to the CI job), `wait_for_vulnerabilities=true`. |
| `POST /api/v1/check` | Verdict for an SBOM. **Nothing is stored.** Works **without an API key**, so developers can check from their own machine (limited to `SBOMINATOR_ANONYMOUS_CHECK_PER_MINUTE` per IP address; `SBOMINATOR_CHECK_REQUIRES_KEY=true` turns this off). Optional `project=<path>`: the project's licence rules apply. |
| `GET /api/v1/lookup?purl=<purl>` | Verdict for one package version. Nothing is stored. |
| `GET /api/v1/packages` | Packages and their status. Filters: `status` (`allowed`, `blocked`, `unverified`), `origin`, `new`, `q`, `limit`, `offset`. |
| `GET /api/v1/submissions?project=<path>` | The project's SBOM history, newest first: time, verdict, counts, branch, commit, CI link. Filters: `ref`, `limit`, `offset`. |
| `GET /api/v1/submissions/<id>` | One SBOM as it was: the result per dependency at the time, and what was added, removed or changed status since the SBOM before (of the same branch). |
| `GET /api/v1/licenses` | Licences in use (number of packages and projects, approved for all projects), the licence rules, whether the licence policy is on, and which projects it blocks or would block. |
| `GET /api/v1/licenses/<licence>/projects` | Projects using a licence in their latest SBOM, with the dependencies. |
| `GET /api/v1/policy` | Exports all decisions, licence rules included, as JSON. `?include_unreviewed=true` adds the rest. |
| `POST /api/v1/policy` | Imports decisions in the export format. Needs an **admin** key and a reason, `?reason=...`, which is kept in the History. `?dry_run=true` only reports what would change. |

The SBOM is CycloneDX (JSON or XML) or SPDX (JSON), sent as the raw request body or as a multipart field named
`file`. The full description is at `https://<host>/docs` and `https://<host>/openapi.json`.

### Examples

```sh
export SBOMINATOR_URL=https://sbominator.example.com
export SBOMINATOR_API_KEY=sbom_...        # from Admin → API keys

# Send an SBOM for a project (the usual call from CI on the main branch), saying where it came from
curl -sS --fail-with-body -X POST \
  "$SBOMINATOR_URL/api/v1/sbom?project=acme/payments/api&ref=main&commit=4f2a9c1&pipeline_url=https://ci.example.com/jobs/812" \
  -H "Authorization: Bearer $SBOMINATOR_API_KEY" \
  -H "Content-Type: application/json" \
  --data-binary @bom.json

# The same, waiting until vulnerabilities have been looked up (slower; for a first run or a nightly job)
curl -sS --fail-with-body -X POST \
  "$SBOMINATOR_URL/api/v1/sbom?project=acme/payments/api&wait_for_vulnerabilities=true" \
  -H "Authorization: Bearer $SBOMINATOR_API_KEY" --data-binary @bom.json

# Only check, store nothing (e.g. in merge requests); as a file upload this time
curl -sS --fail-with-body -X POST "$SBOMINATOR_URL/api/v1/check" \
  -H "Authorization: Bearer $SBOMINATOR_API_KEY" -F file=@bom.xml

# A developer checking their own project, no key needed: which dependencies are blocked or unverified?
mvn -q org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom
curl -sS -X POST "$SBOMINATOR_URL/api/v1/check" --data-binary @target/bom.json \
  | jq -r '.verdict, (.dependencies[] | select(.status != "allowed") | "\(.status)\t\(.purl)\t\(.reason)")'

# One package version
curl -sS -G "$SBOMINATOR_URL/api/v1/lookup" -H "Authorization: Bearer $SBOMINATOR_API_KEY" \
  --data-urlencode "purl=pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"

# History: the project's SBOMs from main, then one of them with every dependency and what changed
curl -sS -G "$SBOMINATOR_URL/api/v1/submissions" -H "Authorization: Bearer $SBOMINATOR_API_KEY" \
  -d project=acme/payments/api -d ref=main -d limit=20
curl -sS "$SBOMINATOR_URL/api/v1/submissions/812" -H "Authorization: Bearer $SBOMINATOR_API_KEY"

# Packages nobody has decided on yet
curl -sS -G "$SBOMINATOR_URL/api/v1/packages" -H "Authorization: Bearer $SBOMINATOR_API_KEY" \
  -d status=unverified -d limit=100

# Export all decisions; import them elsewhere with an admin-scoped key, first as a dry run
curl -sS "$SBOMINATOR_URL/api/v1/policy" -H "Authorization: Bearer $SBOMINATOR_API_KEY" -o policy.json
curl -sS -X POST "$SBOMINATOR_URL/api/v1/policy?dry_run=true&reason=Copy+from+test" -H "Authorization: Bearer $SBOMINATOR_ADMIN_KEY" \
  -H "Content-Type: application/json" --data-binary @policy.json
```

### The answer

`/sbom` and `/check` answer like this (shortened):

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

- `verdict` is `blocked` if any dependency is blocked, otherwise `allowed`. **This is what a pipeline acts on.**
  The HTTP status is 200 either way.
- `status` per dependency:
  - `blocked`: blocked by a decision, a rule, or (only if turned on) a vulnerability or a licence not approved for
    the project (`reason` then starts with `licence not approved:`).
  - `allowed`: someone allowed it, the package, the version or a rule covering it.
  - `unverified`: nobody has decided on it yet. It passes, but nobody has looked at it.
- `new`: nobody has decided on the package or a namespace above it. `first_seen`: never seen before this SBOM.
- `license`: the licence as an SPDX expression, or `unknown` if the SBOM states none that can be read.
- `reason` says which rule decided; `note` is the note left with the decision.
- `vulnerabilities`: known vulnerabilities from OSV.dev, worst first. They are only reported unless blocking is
  turned on (see [Vulnerabilities](#vulnerabilities)).
- `job_id`: the SBOM is registered by a worker right after the answer. With `wait_for_vulnerabilities=true` it is
  registered first, and `submission_id` is set instead. `/check` sets neither, and `project` is `null` unless `project` was given.
- `/lookup` answers with a single entry of `dependencies`.
- Errors: `401` missing or wrong key, `429` too many checks without a key (wait a minute or use a key), `403` key without the needed scope, `413` SBOM too large
  (`SBOMINATOR_MAX_SBOM_BYTES`), `422` unreadable SBOM or bad parameter. The body is `{"detail": "..."}`.

## CI pipelines

A pipeline does three things: build an SBOM, send it, and fail if the verdict is `blocked`. Send it to
`/api/v1/sbom?project=<path>` from the main branch, so SBOMinator knows what the project uses, and to
`/api/v1/check` from merge requests and pull requests, so they are checked without being registered. Use a stable
project path, such as the repository path. Pass `ref`, `commit` and `pipeline_url` too: they show up in the
project's history, next to what the project used at that moment.

Store the API key as a secret in the CI system (scope `submit`). The examples need `curl` and `jq`.

**Building the SBOM.** The build tool knows the dependencies best:

| Build | Command | SBOM file |
|-------|---------|-----------|
| Maven | `mvn -B org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom` | `target/bom.json` |
| Gradle | Apply the plugin, `plugins { id("org.cyclonedx.bom") version "3.6.1" }`, then `./gradlew cyclonedxBom` | `build/reports/cyclonedx/bom.json` |
| npm | `npm sbom --sbom-format cyclonedx > bom.json` (npm 9+) | `bom.json` |
| Anything else | [Syft](https://github.com/anchore/syft): `syft scan dir:. -o cyclonedx-json=bom.json` | `bom.json` |

**The check itself** is the same everywhere:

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

Where the pipeline runs decides what happens:

| Pipeline | Call | Blocked dependencies |
|----------|------|----------------------|
| The default branch (`main`) | `/sbom`: registered, with history | The build fails |
| Merge request / pull request | `/check`: nothing is saved | The build fails |
| Other branches | `/check`: nothing is saved | A warning, the build goes on |

So only what is actually on the default branch is registered, while a merge request is stopped before anything
blocked gets in. In the examples the variable `GATE` decides whether a blocked answer fails the build (`fail`) or
only warns (`warn`).

Only the answer `blocked` stops the build. When the build gets no verdict, because SBOMinator is down, answers too
slowly (`SBOMINATOR_TIMEOUT`, default 30 seconds per attempt, two retries), answers with an error or refuses the
key, the build goes on and the log says `WARNING: no verdict from SBOMinator` with the HTTP status and the error.
Alert on that line, or on `/healthz`, so that a wrong key doesn't go unnoticed.

### GitHub Actions

`.github/workflows/sbominator.yml` (also in [examples/](../../examples/github-actions-sbom-gate.yml)). Add the secret
`SBOMINATOR_API_KEY` and the variable `SBOMINATOR_URL` under **Settings → Secrets and variables → Actions**.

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

For a project without Maven, replace the two Java steps with
`- uses: anchore/sbom-action@v0` (`with: {format: cyclonedx-json, output-file: target/bom.json, upload-artifact: false}`).

### GitLab CI

In `.gitlab-ci.yml` (also in [examples/](../../examples/gitlab-ci.yml)). Add `SBOMINATOR_URL` and `SBOMINATOR_API_KEY`
under **Settings → CI/CD → Variables**, the key masked and protected. A protected key only exists on protected
branches, so merge requests and other branches call `/check` without one, which is allowed unless
`SBOMINATOR_CHECK_REQUIRES_KEY` is set (at most 60 calls a minute per IP address). A pipeline for a branch with an
open merge request doesn't run, because the merge request pipeline already checks the same code.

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

A `Jenkinsfile` for a multibranch pipeline (also in [examples/](../../examples/Jenkinsfile)). Add the key as a
**Secret text** credential with the ID `sbominator-api-key`. The agent needs Maven, `curl` and `jq`.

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

`CHANGE_ID` is set for pull requests in a multibranch pipeline, and `DEFAULT_BRANCH` names the branch that is
registered. In a plain pipeline job for the default branch only, leave out the `if` and always send to `/sbom`. Inside `'''` Groovy turns `\\(` into `\(`, which is what `jq`
needs.

## Vulnerabilities

Every package version is looked up on [OSV.dev](https://osv.dev) (GitHub advisories, PyPA, Go, RustSec and more),
in the background after each SBOM, and refreshed when older than 24 hours. Known vulnerabilities, with severity
and CVSS base score (`cvss_score`, `cvss_vector`: the newest CVSS version in the record, 4.0 before 3.x before
2.0), show up in API responses (`vulnerabilities` per dependency), on the overview ("Known vulnerabilities in use"), on
project pages (filter "Only vulnerable") and per version on the package page.

- By default vulnerabilities are **only reported**, never blocked on. To turn blocking on, use the switch under
  **Admin → Verdict**, or set `SBOMINATOR_BLOCK_ON_SEVERITY` to `LOW`, `MODERATE`, `HIGH` or `CRITICAL`, and/or `SBOMINATOR_BLOCK_ON_CVSS` to a
  CVSS base score such as `9.0`, to **block** versions with a vulnerability at or above it (either one blocks). The security role can still accept the risk for one exact version with a version rule.
- `POST /api/v1/sbom?project=…&wait_for_vulnerabilities=true` looks them up before answering, so a CI gate sees
  them on the very first run.
- `python -m sbominator.cli scan-vulns` refreshes everything (e.g. nightly from cron); `--all` re-checks every version.
- By default the server needs outbound HTTPS to `api.osv.dev` (requests time out after
  `SBOMINATOR_OSV_TIMEOUT_SECONDS`). Turn lookups off with `SBOMINATOR_OSV_ENABLED=false`.

### Offline / airgapped, through Nexus or Artifactory

With `SBOMINATOR_OSV_SOURCE=local` SBOMinator imports OSV's database (one zip per ecosystem) and matches
versions locally, with no network access and no dependency on api.osv.dev. The command line tool moves the
zips:

```sh
# On a machine with internet access (needs no database): download from OSV and upload to your repository
export SBOMINATOR_OSV_UPLOAD_URL=https://nexus.example.com/repository/osv/   # Nexus raw / Artifactory generic
export SBOMINATOR_OSV_UPLOAD_USERNAME=osv-uploader SBOMINATOR_OSV_UPLOAD_PASSWORD=...
python -m sbominator.cli osv-mirror Maven npm PyPI Go
#   or in two steps, carrying the files in between:
#   osv-download Maven npm PyPI Go --dir ./osv   and later   osv-upload ./osv/*.zip

# On the SBOMinator server: the worker fetches from your repository every 6 h and imports what changed
export SBOMINATOR_OSV_SOURCE=local
export SBOMINATOR_OSV_DOWNLOAD_URL=https://nexus.example.com/repository/osv/
python -m sbominator.cli osv-sync          # or at once, by hand
```

Without a repository at all: `osv-download ... --dir ./osv` outside, carry the files in, `osv-import osv/*.zip`.
**[docs/vulnerability-data.md](vulnerability-data.md)** has the full guide: setting up the Nexus or
Artifactory repository and its rights, every command and setting, running it with Docker, and internal CAs.

## How decisions work

- A **package** is a purl without version (`pkg:npm/lodash`). Approving or blocking applies to all versions.
- A **namespace rule** allows or blocks everything under part of a purl path, e.g. maven `org.springframework`
  (which also covers `org.springframework.boot`, but not `org.springframeworkx`). maven groupIds are split on dots,
  other ecosystems on slashes (npm scopes such as `@angular`, Go paths such as `github.com/acme`). Browse and set
  them under **Namespaces**, a tree per ecosystem with counts of new and blocked packages at each level. The most
  specific namespace rule wins, it also applies to packages never seen before, and packages covered by one are
  not shown as new.
- A **version range** allows or blocks every version in it, e.g. `<2.17.1` or `>=2.0.0, <2.17.1`. Versions are
  compared the way each ecosystem orders them (npm semver, PEP 440 for PyPI, Maven, and so on, via
  [univers](https://github.com/aboutcode-org/univers)), and ranges are stored in purl
  [vers](https://github.com/package-url/purl-spec/blob/main/VERSION-RANGE-SPEC.rst) notation.
- A **version** can override its package (`Block this version` / `Allow this version`) on the package page.
- Precedence: exact version rule, then a known vulnerability at or above `SBOMINATOR_BLOCK_ON_SEVERITY` or `SBOMINATOR_BLOCK_ON_CVSS`, then range rules (a blocking range wins over an allowing one), then the
  package's own decision, then the most specific namespace rule, then the default (allowed).
- Every decision is logged with who, when and the note, under **History**.
- Decisions can be exported and imported as JSON (`sbominator-policy` format) under **Admin** or through the API,
  for backups, migrating from another tool or keeping the list in git:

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

  Importing creates or updates the listed packages and leaves all others unchanged.
- purls are normalised per the purl spec (e.g. lower-cased npm/PyPI names, PyPI `_`/`.` → `-`).
  Components without a purl become `pkg:generic/<name>@<version>`.

## Running

**See [docs/install.md](install.md) for step-by-step installation**: a quick start with Docker Compose,
an internal or external PostgreSQL, HTTPS, single sign-on, notifications, vulnerability data without
internet, CI pipelines, upgrades and backups. To try it on your own computer or test a branch, see
[docs/local-testing.md](local-testing.md). For a full demo with single sign-on (Keycloak) and a Nexus
vulnerability mirror on one machine, see [the demo](demo.md).

The short version, with the database in a container:

```sh
git clone --depth 1 --branch v1.0.0-rc3 https://github.com/m1su-consulting/sbominator.git && cd sbominator
cp deploy/compose.env.example .env     # fill in SBOMINATOR_SECRET_KEY, SBOMINATOR_SITE, POSTGRES_PASSWORD, ...
docker compose up -d
```

Images are published as `ghcr.io/m1su-consulting/sbominator:<version>` (`latest` is the newest release,
`edge` follows `main`). The first start creates a **root** account (every role) that can always
sign in. See the guide.

Locally (Python 3.11+, PostgreSQL 14+):

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
cp .env.example .env            # adjust database URL; for local use set SBOMINATOR_DEV_MODE=true
alembic upgrade head
python -m sbominator.cli init     # creates root
python -m sbominator.cli set-password root
python -m sbominator.cli create-api-key "local testing"          # add --scope admin to allow imports
uvicorn sbominator.main:app --reload
```

`python scripts/demo_data.py` fills an empty dev database with demo users (`security`/`security-demo-1234`,
`reader`/`reader-demo-1234`), an API key and a few projects.

### Configuration

Set things as environment variables, in a config file, or both. For each setting the first of these wins:

1. the environment variable `SBOMINATOR_<NAME>` (an empty variable counts as not set)
2. `.env` in the working directory
3. a secret file named `SBOMINATOR_<NAME>` in `/run/secrets` (Docker/Kubernetes secrets; change the folder
   with `SBOMINATOR_SECRETS_DIR`). Use this for passwords and keys so they stay out of the environment.
4. the config file `/etc/sbominator/config.toml` (or `SBOMINATOR_CONFIG_FILE`). Start from
   [config.example.toml](../../config.example.toml). Tables group settings: `[oidc] issuer` is
   `SBOMINATOR_OIDC_ISSUER`. Unknown keys stop the start, so typos are caught. With Docker Compose, put it in
   `config/config.toml`.
5. the default

Users, group links and decisions are kept in the database and managed in the UI, not in configuration.

| Variable | Default | |
|----------|---------|---|
| `SBOMINATOR_DATABASE_URL` | `postgresql+psycopg://sbominator:sbominator@localhost:5432/sbominator` | |
| `SBOMINATOR_SECRET_KEY` | none | **Required.** Signs login sessions; at least 32 random characters. The app refuses to start without it. |
| `SBOMINATOR_DEV_MODE` | `false` | Local development only: allows a weak secret and session cookies over plain HTTP. |
| `SBOMINATOR_SESSION_MAX_AGE_SECONDS` | 28800 | How long a sign-in lasts. |
| `SBOMINATOR_LOGIN_MAX_FAILURES` / `SBOMINATOR_LOGIN_WINDOW_SECONDS` | 5 / 900 | Failed sign-ins per username and per IP before sign-in is paused for the window. |
| `SBOMINATOR_INTERNAL_PURL_PREFIXES` | empty | Comma-separated purl prefixes treated as in-house, e.g. `pkg:npm/%40acme/,pkg:maven/se.acme`. |
| `SBOMINATOR_MAX_SBOM_BYTES` | 52428800 | |
| `SBOMINATOR_INGEST` | `queue` | `queue`: answer `/sbom` straight away and register it in a worker. `inline`: register before answering. |
| `SBOMINATOR_EMBEDDED_WORKER` | `true` | Run a worker thread in the web process. Docker Compose turns it off and runs worker containers. |
| `SBOMINATOR_DB_POOL_SIZE` / `_MAX_OVERFLOW` | 10 / 10 | Database connections per process. |
| `SBOMINATOR_OSV_ENABLED` | `true` | Look up vulnerabilities on OSV.dev. |
| `SBOMINATOR_OSV_SOURCE` | `api` | `api`: ask api.osv.dev. `local`: use the imported OSV database, no network (see Offline). |
| `SBOMINATOR_OSV_TIMEOUT_SECONDS` | 10 | Timeout for calls to the OSV API. |
| `SBOMINATOR_OSV_DOWNLOAD_URL` | OSV bucket | Where `osv-sync` downloads ecosystem zips from, e.g. a Nexus raw proxy. |
| `SBOMINATOR_OSV_SYNC_INTERVAL_HOURS` | 6 | With `OSV_SOURCE=local`: how often the worker asks for new OSV files and imports the ones that changed. 0 = never. |
| `SBOMINATOR_OSV_DOWNLOAD_USERNAME` / `_PASSWORD` | empty | Basic auth for the mirror (Nexus user or user token). |
| `SBOMINATOR_OSV_DOWNLOAD_TOKEN` | empty | Bearer token for the mirror, instead of username and password. |
| `SBOMINATOR_OSV_DOWNLOAD_CA_BUNDLE` | empty | PEM file with the CA that signed the mirror's certificate. |
| `SBOMINATOR_OSV_UPLOAD_URL` | empty | Where `osv-upload` and `osv-mirror` upload the OSV zips: a Nexus raw or Artifactory generic repository. `--to` overrides it. See [docs/vulnerability-data.md](vulnerability-data.md). |
| `SBOMINATOR_OSV_UPLOAD_USERNAME` / `_PASSWORD` / `_TOKEN` | empty | Credentials for that upload. |
| `SBOMINATOR_OSV_MAX_AGE_HOURS` | 24 | Re-check a version when its data is older than this. |
| `SBOMINATOR_OIDC_ISSUER`, `SBOMINATOR_GROUP_SYNC`, `SBOMINATOR_LDAP_*`, ... | empty | Single sign-on and group sync, see [docs/sso.md](sso.md). |
| `SBOMINATOR_PUBLIC_URL`, `SBOMINATOR_SMTP_*` | empty | Links and email for notifications, see [docs/notifications.md](notifications.md). |
| `SBOMINATOR_CA_BUNDLE` | empty | PEM file with internal CAs to trust, on top of the public ones, for every outgoing connection: SSO, Keycloak, LDAP, the OSV mirror, webhooks and email. |
| `SBOMINATOR_HISTORY_RETENTION_DAYS` | empty | Forget the per-dependency history of SBOMs older than this many days; the summary (time, verdict, counts, branch, commit) stays. Empty keeps everything. |
| `SBOMINATOR_CHECK_REQUIRES_KEY` | `false` | `true`: `/check` needs an API key like every other endpoint. By default anyone who can reach SBOMinator can check an SBOM (nothing is stored). |
| `SBOMINATOR_ANONYMOUS_CHECK_PER_MINUTE` | 60 | Checks without a key per minute and IP address, for all API instances together. 0 = no limit. |
| `SBOMINATOR_METRICS_ENABLED` | `true` | Prometheus metrics on the API's `/metrics`. See the [administrator's guide](admin-guide.md#metrics). |
| `SBOMINATOR_METRICS_TOKEN` | empty | Require this bearer token for `/metrics`. |
| `SBOMINATOR_BLOCK_ON_SEVERITY` | empty | `LOW`/`MODERATE`/`HIGH`/`CRITICAL`: block versions with a vulnerability this bad or worse. Empty only reports. Locks the field under **Admin → Verdict**. |
| `SBOMINATOR_LICENCE_POLICY` | `false` | `true`: block dependencies whose licence isn't approved for the project. Check on the **Licences** page first which projects it would block. Without it the policy is switched on and off under **Admin → Verdict**. |
| `SBOMINATOR_BLOCK_ON_CVSS` | empty | A CVSS base score (0.1-10.0), e.g. `9.0`: block versions with a vulnerability scoring this or higher. Empty only reports. |

Run it behind HTTPS in production: session cookies are marked `Secure`, so sign-in only works over HTTPS
unless `SBOMINATOR_DEV_MODE=true`. Login throttling is kept in memory per process; if you run several
processes, add rate limiting in the reverse proxy too. See [SECURITY.md](../../SECURITY.md) for reporting
vulnerabilities.

## Tests

Tests need a PostgreSQL database (default `sbominator_test`, override with `SBOMINATOR_DATABASE_URL`):

```sh
pytest
```

Or, with only Docker installed: `docker compose -f docker-compose.test.yml run --rm tests`. See
[docs/local-testing.md](local-testing.md) for trying SBOMinator and its branches on your own computer.

## Releases

Releases follow [Semantic Versioning](https://semver.org/) and are listed in [CHANGELOG.md](../../CHANGELOG.md).
[docs/stability.md](stability.md) says what is public (API, settings, command line, webhooks, image) and
stays compatible within a major version, and how upgrades work. CI upgrades every release since 0.1.0 to the
current code and checks that users, keys, decisions and verdicts survive.
To release:

1. Set the new version in `sbominator/__init__.py` and in the Helm chart's `Chart.yaml` (`version` and
   `appVersion`), and add a section for it to `CHANGELOG.md`, in a pull request. A test checks they are equal.
2. After it is merged, either push a tag (`git tag v0.0.2 && git push origin v0.0.2`) or, on github.com, go to
   **Releases → Draft a new release**, type the tag `v0.0.2` (target `main`) and click **Publish release**.

The tag builds and tests the image, publishes `ghcr.io/m1su-consulting/sbominator:<version>` and creates or updates the
GitHub release with the changelog section. The workflow fails if the tag and `__version__` differ.

## Project documents

[docs/project](project/README.md) holds the project documented as a commissioned project, one document per
role: the order, requirements, architecture, test plan, guides, code review and handover.

## License

Copyright 2026 M1SU Consulting. Licensed under the Apache License 2.0, see [LICENSE](../../LICENSE) and [NOTICE](../../NOTICE).
You may use, modify and distribute it, also commercially, as long as the license and notice are kept.

## Contributing

Bug reports, feature requests and pull requests are welcome. Report bugs and ask for features with the
[issue forms](https://github.com/m1su-consulting/sbominator/issues/new/choose), and report security problems as
[SECURITY.md](../../SECURITY.md) says. [CONTRIBUTING.md](../../CONTRIBUTING.md) explains how to set up a development
environment and what a pull request needs. All changes to `main` go through pull requests and are reviewed and
merged by M1SU Consulting.
