# SBOMinator demo environment

*Swedish original: [demo/README.md](../../demo/README.md).*

A complete setup on one machine, for demos and for trying things out:

| Service | Address | What it is |
|---------|---------|------------|
| SBOMinator | <http://localhost:8000> | Web interface and API, with demo projects |
| Keycloak | <http://keycloak.localhost:8080> | Single sign-on, with demo users and groups |
| Nexus | <http://localhost:8081> | A raw repository holding a copy of the OSV vulnerability database |

It shows the whole flow: people sign in with SSO and get their role from their Keycloak group, SBOMs are
judged and registered, and vulnerability data comes from Nexus instead of the internet.

**Not for production.** The passwords are fixed and everything is plain HTTP. For a real installation, see
[docs/en/install.md](../install.md).

## Requirements

* Linux (or a Mac) with Docker Engine 20.10+ and Docker Compose v2.
* About 4 GB of free memory and 3 GB of disk.
* Ports 8000, 8080 and 8081 free.
* Internet access on the first start, to download the containers and the OSV data (about 260 MB).

## Start

```sh
git clone https://github.com/m1su-consulting/sbominator.git
cd sbominator/demo
DEMO_ACCEPT_NEXUS_EULA=true docker compose up -d
docker compose logs -f setup        # wait for "Done", 3 to 10 minutes the first time; Ctrl+C to stop following
```

`DEMO_ACCEPT_NEXUS_EULA=true` accepts the [Nexus Community Edition
EULA](https://links.sonatype.com/products/nxrm/ce-eula) for the demo's Nexus; leave it out if you don't agree,
and the setup stops with a message instead (everything except the vulnerability data still works). It runs
natively on Intel and ARM (Apple silicon) machines.

Then open <http://localhost:8000> and click **Sign in with SSO**.

> The browser must reach `keycloak.localhost`. Chrome, Firefox and Edge send any `*.localhost` name to your
> own machine. If yours doesn't (the page can't be found after clicking Sign in with SSO), add this line to
> `/etc/hosts`: `127.0.0.1 keycloak.localhost`

## Accounts

All SSO users have the password **`demo`**.

| User | Keycloak group | In SBOMinator |
|------|----------------|---------------|
SBOMinator has four roles, and the demo has a Keycloak group for each, with the same name:

| Role | Keycloak group | What the role may do |
|------|----------------|----------------------|
| **admin** | `/sbominator/admin` | Manages users, group links, API keys and settings. Makes no decisions on dependencies. |
| **security** | `/sbominator/security` | Allows and blocks dependencies and namespaces, gets the security notices. |
| **license** | `/sbominator/license` | Approves licences on the Licences page. |
| **read** | `/sbominator/read` | Views and filters everything, makes no decisions. |

The setup links each group to the role with the same name (**Admin → Group links**). A user in several groups
gets all their roles.

| User | Groups | Roles in SBOMinator |
|------|--------|---------------------|
| `alice` | `/sbominator/security` | security |
| `bob` | `/sbominator/admin`, `/sbominator/read` | admin and read |
| `erin` | `/sbominator/license`, `/sbominator/read` | license and read |
| `carol` | `/sbominator/read` | read |
| `dave` | none | none: sign-in refused |

Other accounts:

| Where | User | Password |
|-------|------|----------|
| SBOMinator, local root account (the username and password form) | `root` | `demo-root-password` |
| SBOMinator, local demo accounts | `security` / `reader` | `security-demo-1234` / `reader-demo-1234` |
| Keycloak administration, <http://keycloak.localhost:8080/admin> | `admin` | `admin` |
| Nexus, <http://localhost:8081> | `admin` | `admin123` |

## Things to show

1. **Roles from groups.** Sign in as `alice`, then as `bob`, `erin` and `carol` (use a private window, or sign out).
   Sign in as `bob` and open **Admin** to see the group links.
2. **Group sync.** In Keycloak (realm *demo*), remove `alice` from `/sbominator/security` or disable her. In
   SBOMinator, as `bob`: **Admin → Sync now**. Alice is now blocked, and if she was signed in, her session
   ends at once.
3. **New and blocked dependencies.** As `alice`, open **Dependencies**: everything is marked **new**. Block one,
   e.g. `pkg:npm/event-stream`.
4. **The CI check.** The setup log prints an API key (`docker compose logs setup | grep "API key"`). Send an
   SBOM and see the verdict:

   ```sh
   curl -s -X POST "http://localhost:8000/api/v1/sbom?project=acme/payments/api" \
     -H "X-API-Key: <the key>" --data-binary @../tests/fixtures/cyclonedx.json
   ```

5. **Vulnerabilities without internet.** The versions in the demo projects are checked against the copy in
   Nexus (repository `osv`). Open a package to see its vulnerabilities, e.g. `log4j-core` 2.14.1 (Log4Shell)
   in the Java project `acme/payments/ledger-service`, or `spring-webmvc` 5.3.17 (Spring4Shell). The project
   `acme/mobile/android-app` is a Gradle build. Set
   `SBOMINATOR_BLOCK_ON_SEVERITY: CRITICAL` in `docker-compose.yml` and run `docker compose up -d` to block
   the worst ones automatically.
6. **Licences.** Sign in as `erin` and open **Licences**: every licence the demo projects use, and which
   projects use it. Approve `MIT` for all projects, and `LicenseRef-Acme-Proprietary` (the in-house packages)
   for `acme` only. The policy is off by default, so nothing is blocked yet; set
   `SBOMINATOR_LICENCE_POLICY: "true"` in `docker-compose.yml` and run `docker compose up -d` to make SBOMs with
   a licence that isn't approved fail.

## More ecosystems

The setup copies npm, PyPI and Maven. For more, e.g. Go:

```sh
DEMO_OSV_ECOSYSTEMS="npm PyPI Maven Go" docker compose run --rm setup
```

## Stop and remove

```sh
docker compose down        # stop, keep the data
docker compose down -v     # remove everything, including Keycloak changes and the Nexus data
```

Keycloak forgets changes made in its admin console when its container is recreated (it runs in development
mode); the demo users and groups come back as they were.

A demo started before 1.0.0 has the old groups (`/security/owners` and `/developers`). Run `docker compose pull`, then
`docker compose down -v` and start again, so the new groups and links are used.
