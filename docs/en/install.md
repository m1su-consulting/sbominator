# Installing SBOMinator

*Svenska: [install.md](../install.md)*

This guide takes you from an empty server to a running SBOMinator that your CI pipelines can send SBOMs
to. Do part 1 first. Every section after it is optional: read the ones you need.

Just want to try it on your own computer, or test a branch? See [local-testing.md](local-testing.md). Running
Kubernetes? Go straight to [part 14](#14-kubernetes-with-helm).

1. [Quick start](#1-quick-start) (about 15 minutes)
2. [Internal or external database](#2-internal-or-external-database)
3. [HTTPS and the host name](#3-https-and-the-host-name)
4. [Where settings go](#4-where-settings-go)
5. [Users and single sign-on](#5-users-and-single-sign-on)
6. [Notifications](#6-notifications)
7. [Vulnerability data, also without internet](#7-vulnerability-data-also-without-internet)
8. [Connecting CI pipelines](#8-connecting-ci-pipelines)
9. [Upgrading](#9-upgrading)
10. [Backup and restore](#10-backup-and-restore)
11. [Capacity and scaling](#11-capacity-and-scaling)
12. [Troubleshooting](#12-troubleshooting)
13. [Without Docker Compose](#13-without-docker-compose)
14. [Kubernetes with Helm](#14-kubernetes-with-helm)

## What you install

SBOMinator runs as a few containers that Docker Compose starts together:

| Container | What it does |
|-----------|--------------|
| `proxy` | Caddy. Takes HTTPS on port 443, gets the certificate, and sends `/api` to `api` and the rest to `web`. |
| `api` | The API that CI pipelines call. Answers with a verdict at once. |
| `web` | The web interface for security staff and readers. |
| `worker` | Registers received SBOMs, looks up vulnerabilities, syncs groups and sends notifications. |
| `migrate` | Runs once at every start to update the database, then stops. |
| `db` | PostgreSQL, only if you use the **internal** database (see part 2). |

See [architecture.md](architecture.md) for a picture.

## Requirements

* A Linux server with **Docker Engine 20.10 or newer** and the **Docker Compose v2** plugin
  (`docker compose version` must work). See [Installing Docker](#installing-docker) below.
* 2 CPUs and 4 GB of memory is enough to start with. The internal database uses about 1 GB of it.
* A host name for the server, for example `sbominator.example.com`, and ports 80 and 443 open to the people
  and pipelines that will use it.
* Optional: your own PostgreSQL 14 or newer, if you don't want the database in a container.

### Installing Docker

Install Docker Engine and the Compose plugin from Docker's own package repository, as described for your
distribution at <https://docs.docker.com/engine/install/> (Ubuntu, Debian, RHEL, Fedora and others). The
quickest way is Docker's install script:

```sh
curl -fsSL https://get.docker.com -o get-docker.sh
sudo sh get-docker.sh                 # installs docker-ce and docker-compose-plugin
sudo systemctl enable --now docker
```

Then let your own user run Docker without `sudo`, and log out and in again:

```sh
sudo usermod -aG docker $USER
```

Check:

```sh
docker version
docker compose version                # must print v2.x
```

> The distribution's own `docker.io` / `docker-compose` packages are often too old or give the old
> `docker-compose` (with a dash). Use Docker's packages.

If the server has a firewall, open ports 80 and 443, e.g. `sudo ufw allow 80,443/tcp` (Ubuntu) or
`sudo firewall-cmd --permanent --add-service=http --add-service=https && sudo firewall-cmd --reload` (RHEL).

---

## 1. Quick start

This sets SBOMinator up with the **internal database**, which is the simplest choice. You can move to an
external database later.

### Step 1: Get the files

```sh
git clone --depth 1 --branch v1.0.0-rc2 https://github.com/m1su-consulting/sbominator.git
cd sbominator
```

You only need `docker-compose.yml`, `docker-compose.db.yml`, the `deploy/` folder and the `config/`
folder. The containers themselves are downloaded from `ghcr.io/m1su-consulting/sbominator`.

### Step 2: Create the settings file

```sh
cp deploy/compose.env.example .env
```

This creates the file `.env` next to `docker-compose.yml`. Its name starts with a dot, so plain `ls` doesn't
show it: use `ls -a`. Open it in an editor, for example `nano .env` or `vi .env`.

Open `.env` in an editor and fill in four things:

| Setting | What to put there |
|---------|-------------------|
| `SBOMINATOR_SECRET_KEY` | A long random value. Create one with `openssl rand -base64 48`. |
| `SBOMINATOR_SITE` | The server's host name, e.g. `sbominator.example.com`. Keep `localhost` to try it on your own machine. |
| `POSTGRES_PASSWORD` | A password for the database. Create one with `openssl rand -base64 24`. |
| `SBOMINATOR_INITIAL_ROOT_PASSWORD` | The password for the first account, `root`. At least 12 characters. |

Also set `SBOMINATOR_PUBLIC_URL` to `https://` plus the host name. It is used for links in notifications.

> Keep `.env` to yourself: it contains passwords. `chmod 600 .env` makes it readable only by you.

### Step 3: Start

```sh
docker compose pull
docker compose up -d
```

The first start takes a minute: the database is created and prepared. Check that everything runs:

```sh
docker compose ps
```

`proxy`, `api`, `web`, `worker` and `db` should be `running` (or `healthy`). `migrate` should have
`exited (0)`, which means it finished.

### Step 4: Sign in

Open `https://<your host name>` (or `https://localhost`). With `localhost` or an internal host name the browser
warns about the certificate the first time. See [part 3](#3-https-and-the-host-name) to fix that for good.

Sign in as **`root`** with the password from step 2. Then:

1. Click your name at the top right and **change the password**. You can then remove
   `SBOMINATOR_INITIAL_ROOT_PASSWORD` from `.env`; it is only used on the very first start.
2. Go to **Admin** and add users (or set up single sign-on, see [part 5](#5-users-and-single-sign-on)).

### Step 5: Create an API key and send a first SBOM

Under **Admin → API keys**, give the key a name (for example "CI") and copy it. It is only shown once.

Send an SBOM (CycloneDX or SPDX, JSON or XML):

```sh
curl -sS -X POST "https://<host>/api/v1/sbom?project=acme/payments/api" \
  -H "X-API-Key: <the key>" --data-binary @bom.json
```

The answer has `"verdict": "allowed"` or `"blocked"`, and the dependencies show up in the web interface a
moment later, marked as **new**. See [part 8](#8-connecting-ci-pipelines) to do this in your pipelines.

That's it. SBOMinator is running.

---

## 2. Internal or external database

| | Internal database | External database |
|---|---|---|
| What it is | PostgreSQL in a container next to SBOMinator (`docker-compose.db.yml`) | Your own PostgreSQL server, or a managed one (Amazon RDS, Azure Database for PostgreSQL, Cloud SQL, ...) |
| Good for | Getting started, small and medium teams, one server | When you already run PostgreSQL with backups and monitoring, or want the database on its own server |
| Backups | You set them up ([part 10](#10-backup-and-restore)) | Your database team or provider |
| Setting in `.env` | `COMPOSE_FILE=docker-compose.yml:docker-compose.db.yml` and `POSTGRES_PASSWORD` | `COMPOSE_FILE=docker-compose.yml` and `SBOMINATOR_DATABASE_URL` |

### Internal database

This is what the quick start sets up. The data is kept in the Docker volume `pgdata`, so it survives
restarts and upgrades. `docker compose down` keeps it; only `docker compose down -v` deletes it.

The database is tuned for about 4 GB of memory for PostgreSQL. On a smaller or larger server, set these in
`.env` (roughly a quarter and three quarters of the memory you give PostgreSQL):

```sh
POSTGRES_SHARED_BUFFERS=512MB
POSTGRES_EFFECTIVE_CACHE_SIZE=1536MB
```

> Set `POSTGRES_PASSWORD` **before the first start**. PostgreSQL stores the password when it creates the
> database. Changing it in `.env` afterwards does not change it in the database (see
> [Troubleshooting](#12-troubleshooting)).

### External database

**Step 1: Create a database and a user.** As a PostgreSQL administrator (PostgreSQL 14 or newer):

```sql
CREATE ROLE sbominator LOGIN PASSWORD 'a-long-random-password';
CREATE DATABASE sbominator OWNER sbominator;
```

SBOMinator creates and updates its own tables, so the user must own the database (from PostgreSQL 15 an
ordinary user may not create tables in someone else's `public` schema). No extensions are needed.

**Step 2: Point SBOMinator at it.** In `.env`:

```sh
COMPOSE_FILE=docker-compose.yml
SBOMINATOR_DATABASE_URL=postgresql+psycopg://sbominator:a-long-random-password@db.example.com:5432/sbominator?sslmode=require
```

* Keep the `postgresql+psycopg://` start. It tells SBOMinator which driver to use.
* Special characters in the password (`@ : / ? #`) must be URL-encoded, e.g. `@` as `%40`.
* `?sslmode=require` encrypts the connection. Use `?sslmode=verify-full&sslrootcert=/etc/sbominator/db-ca.pem`
  to also check the server's certificate (put the CA file in the `config/` folder, which is mounted at
  `/etc/sbominator`).
* Rather keep the password out of `.env`? Leave `SBOMINATOR_DATABASE_URL` out and put the whole URL in a
  secret file instead ([part 4](#4-where-settings-go)).

**Step 3: Allow enough connections.** With the default settings SBOMinator uses up to about 110 connections
(`api` 4 processes × 20, `web` 2 × 10, `worker` 4, `migrate` 1). PostgreSQL allows 100 by default, so raise
`max_connections` to at least 150, or set `API_WORKERS=2` in `.env`. A managed database with a connection pooler such as PgBouncer works too:
use session pooling.

**Step 4: Start** with `docker compose up -d` as in the quick start. `docker compose ps` should now show no
`db` container.

### Moving from the internal to an external database

```sh
docker compose stop api web worker
docker compose exec db pg_dump -U sbominator -Fc sbominator > sbominator.dump
pg_restore --no-owner --role=sbominator -d "postgresql://sbominator:PASSWORD@db.example.com:5432/sbominator" sbominator.dump
```

Then change `.env` as in step 2 above and run `docker compose up -d --remove-orphans`.

---

## 3. HTTPS and the host name

Caddy (the `proxy` container) handles HTTPS. Set `SBOMINATOR_SITE` to the host name people use and pick the
case that fits:

### A public host name

For example `sbominator.example.com` that resolves to the server from the internet. Caddy gets a free Let's
Encrypt certificate and renews it by itself. Ports 80 and 443 must be reachable from the internet for that.
Nothing else to do.

### An internal host name, with your organisation's certificate

For example `sbominator.corp.example`. Put the certificate (including the chain) and key in the `config/`
folder as `tls.crt` and `tls.key`, and add a line to `deploy/Caddyfile`, right below `encode zstd gzip`:

```
	tls /etc/sbominator/tls.crt /etc/sbominator/tls.key
```

Then mount the folder in the proxy too. Create `docker-compose.override.yml`:

```yaml
services:
  proxy:
    volumes:
      - ./config:/etc/sbominator:ro
```

and add it to `COMPOSE_FILE` in `.env`, e.g. `COMPOSE_FILE=docker-compose.yml:docker-compose.db.yml:docker-compose.override.yml`.
Run `docker compose up -d`.

### An internal host name, without a certificate

Add `tls internal` in the same place in `deploy/Caddyfile`. Caddy then makes its own certificate. Browsers
warn about it until you trust Caddy's root certificate: copy it out with
`docker compose cp proxy:/data/caddy/pki/authorities/local/root.crt caddy-root.crt` and install it on the
machines that use SBOMinator. For CI pipelines, pass it with `curl --cacert caddy-root.crt`.

### Behind your own load balancer or reverse proxy

Let your proxy handle HTTPS and send plain HTTP to SBOMinator. Set:

```sh
SBOMINATOR_SITE=:80
SBOMINATOR_PUBLIC_URL=https://sbominator.example.com
```

and, if port 80 is taken, `HTTP_PORT=8080`. Your proxy must pass `X-Forwarded-Proto: https` and the original
`Host` header, and allow request bodies up to 60 MB (large SBOMs).

---

## 4. Where settings go

All settings can be given in three ways. Use whichever suits you, or mix them:

| Way | Good for | How |
|-----|----------|-----|
| `.env` file | Few settings, the quick start | `NAME=value` lines next to `docker-compose.yml`. The most common settings are already passed on to the containers. |
| `config/config.toml` | Many settings, e.g. SSO and LDAP. Can be kept in version control (without passwords). | Copy `config.example.toml` to `config/config.toml` and remove the `#` in front of what you need. It is read by every container. |
| Secret files | Passwords and keys | A file named like the setting, e.g. `SBOMINATOR_OIDC_CLIENT_SECRET`, in `/run/secrets`. With Compose, see below. |

If the same setting is given more than once, a variable wins over a secret file, and a secret file wins over
`config.toml`. A variable that is set but empty counts as not set. A misspelled key in `config.toml` stops
SBOMinator at start with a message naming it, so typos don't go unnoticed.

**Settings not listed in `docker-compose.yml`** (most of the advanced ones) are easiest in `config.toml`.
Every setting and its default is in [config.example.toml](../../config.example.toml).

**Secret files with Docker Compose.** Put each secret in a file in a folder only you can read, e.g.
`secrets/SBOMINATOR_OIDC_CLIENT_SECRET`, and mount the folder in `docker-compose.override.yml`:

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

Remember to add the override file to `COMPOSE_FILE` in `.env`.

**Internal certificates.** If Keycloak, the domain controllers, Nexus or a webhook use certificates from your
organisation's own CA, put that CA (PEM, several may go in one file) in `config/internal-ca.pem` and set

```toml
ca_bundle = "/etc/sbominator/internal-ca.pem"
```

at the top of `config.toml` (or `SBOMINATOR_CA_BUNDLE`). It is trusted for every outgoing connection, in
addition to the public CAs. Host names and expiry are still checked.

---

## 5. Users and single sign-on

### Roles

| Role | Can |
|------|-----|
| `security` | Allow and block packages, versions and namespaces, and import decisions. Gets dependency and vulnerability notifications. |
| `license` | Approve and forbid licences, for all projects or per project. |
| `admin` | Manage users, group links, API keys and settings. Makes no decisions. |
| `read` | See and filter everything: dependencies, projects and history. Changes nothing. |

Roles combine: someone in both the security and the license group can do both. Everyone signed in can read.
`owner` and `reporter`, the names from before 1.0, still work as security and read until 2.0.

### Local users

Without single sign-on, an administrator adds users under **Admin → Users**. Everyone can change their own
password by clicking their name at the top right.

### The root account

`root` is created on the first start. It has every role, needs no group, and can always sign
in with its password, also when password sign-in is turned off for everyone else. Use it to get in and to set
things up. If the password is lost:

```sh
docker compose exec api python -m sbominator.cli set-password root
```

### Single sign-on with Keycloak, Active Directory or Entra ID

Single sign-on uses OpenID Connect. Roles come from groups: an administrator links a group to a role under
**Admin → Single sign-on and group links**, the way GitLab does it. The full setup per provider (Keycloak,
Keycloak in front of AD, AD directly over LDAP, Entra ID) is in [sso.md](sso.md). In short:

1. Register SBOMinator at your identity provider with the redirect address
   `https://<host>/login/oidc/callback`.
2. Add the issuer, client id and client secret (in `config.toml` under `[oidc]`, the secret as a secret file).
3. Set `[sso] admin_groups` to your administrators' group so they can get in, then link the other groups
   under **Admin**.
4. Optional: group sync from Keycloak or AD (`[group_sync] source`), which also blocks people who leave the
   groups.
5. When everything works, you can turn password sign-in off with `local_login = false`. `root` still works.

---

## 6. Notifications

Security staff (the security role) can be notified about new dependencies, projects that become blocked, new vulnerabilities and
decisions, in Slack, Microsoft Teams, email or a webhook. Channels are set up in the web interface under
**Admin → Notifications**. Everyone with the security role can turn email on for themselves under their account. For email,
SBOMinator needs a mail server. In `config.toml`:

```toml
public_url = "https://sbominator.example.com"

[smtp]
host = "smtp.example.com"
port = 587
username = "sbominator"
from = "SBOMinator <sbominator@example.com>"
security = "starttls"   # or "ssl" (port 465) or "none" (an internal relay)
```

and the password in the secret file `SBOMINATOR_SMTP_PASSWORD` (or leave `username` empty for a relay that
needs no sign-in). Details: [notifications.md](notifications.md).

---

## 7. Vulnerability data, also without internet

SBOMinator looks up known vulnerabilities in the open [OSV.dev](https://osv.dev) database.

**With internet access** this works out of the box: the worker asks `api.osv.dev`. If the server reaches the
internet through a proxy, give the `worker` and `api` containers `HTTPS_PROXY=http://proxy.example.com:3128`
(and `NO_PROXY=db,localhost`) in `docker-compose.override.yml` under `environment:`.

**Without internet access**, or if scans shouldn't depend on osv.dev, keep a local copy of the database:

```toml
[osv]
source = "local"
```

The worker then fetches the data itself. Every six hours it asks whether the files changed, and only downloads
and imports the ones that did (`SBOMINATOR_OSV_SYNC_INTERVAL_HOURS`, 0 turns it off). No cron is needed. See
the result under **Admin → Vulnerability data**, where **Sync now** runs a check at once. The same by hand:

```sh
docker compose exec worker python -m sbominator.cli osv-sync
```

**Through Nexus or Artifactory**, for servers that can't reach the internet at all: a machine with internet
access downloads the database from OSV and uploads it to a Nexus *raw (hosted)* or Artifactory *generic*
repository, and the SBOMinator server syncs from there.

1. On the machine with internet access (needs no database), e.g. nightly:

   ```sh
   docker run --rm \
     -e SBOMINATOR_OSV_UPLOAD_URL=https://nexus.example.com/repository/osv/ \
     -e SBOMINATOR_OSV_UPLOAD_USERNAME=osv-uploader -e SBOMINATOR_OSV_UPLOAD_PASSWORD \
     ghcr.io/m1su-consulting/sbominator:latest \
     python -m sbominator.cli osv-mirror Maven npm PyPI Go
   ```

   `osv-mirror` is `osv-download` and `osv-upload` in one go; run those two separately to carry the files
   across by hand.

2. On the SBOMinator server, point at the repository. The worker syncs from it by itself, as above:

   ```toml
   [osv]
   source = "local"
   download_url = "https://nexus.example.com/repository/osv/"
   ```

**[vulnerability-data.md](vulnerability-data.md)** walks through it all: creating the repository and its
rights in Nexus or Artifactory, logins and tokens for upload and download, internal CAs, and doing it without
any repository.

By default vulnerabilities are only reported. To **block** vulnerable versions automatically, turn it on under
**Admin → Verdict**, or set `SBOMINATOR_BLOCK_ON_SEVERITY` to `CRITICAL`, `HIGH`, `MODERATE` or `LOW`, and/or `SBOMINATOR_BLOCK_ON_CVSS` to a
CVSS base score such as `9.0`.

Licences are always read and shown. The **licence policy**, which blocks dependencies whose licence isn't
approved for the project, is turned on under **Admin → Verdict**, or with `SBOMINATOR_LICENCE_POLICY=true`
(`licence_policy = true` in `config.toml`), which then locks the switch. Let the license role approve the licences in use on the **Licences** page first: it shows which
projects would otherwise be blocked. See [admin-guide.md](admin-guide.md#6-the-licence-policy).

---

## 8. Connecting CI pipelines

Each pipeline needs an API key (**Admin → API keys**, scope "Submit and read"). Store it as a secret
variable in the CI system, generate an SBOM in the build, and send it. The project path groups the
dependencies in SBOMinator. Use something stable such as the repository path.

Complete examples for **GitHub Actions, GitLab CI and Jenkins**, how to build the SBOM with Maven, Gradle, npm
or Syft, and every API call with its answer, are in the README under [CI pipelines](README.md#ci-pipelines)
and [API](README.md#api). The same jobs are in [examples/](../../examples). In short: send the SBOM to
`/api/v1/sbom?project=<path>` from the main branch, to `/api/v1/check` (nothing stored) from merge requests,
and fail the job when `verdict` is `blocked`.

---

## 9. Upgrading

What stays compatible between versions, and what may change, is in [stability.md](stability.md).
You can skip versions: CI upgrades every release since 0.1.0 straight to the newest.

1. **Read the release notes** on the [releases page](https://github.com/m1su-consulting/sbominator/releases)
   for anything to do by hand. They start with an "Upgrading" note when there is something.
2. **Back up the database** ([part 10](#10-backup-and-restore)).
3. Get the new version and restart:

   ```sh
   git fetch --tags && git checkout v1.0.0-rc2         # the compose files of the new version
   # if you pinned SBOMINATOR_IMAGE in .env, change the version there too
   docker compose pull
   docker compose up -d
   ```

The `migrate` container updates the database by itself before the others start. Check with
`docker compose ps` that it `exited (0)`.

Image tags: `X.Y.Z` is a fixed release (best for production), `latest` is the newest release, and `edge`
follows the development branch (for testing only).

---

## 10. Backup and restore

With an **external database**, use your normal PostgreSQL backups. Everything SBOMinator knows is in the
database.

With the **internal database**:

```sh
# Backup (while running), e.g. nightly from cron
docker compose exec -T db pg_dump -U sbominator -Fc sbominator > sbominator-$(date +%F).dump

# Restore into an empty installation
docker compose up -d db
docker compose exec -T db pg_restore -U sbominator -d sbominator --clean --if-exists < sbominator-2026-12-19.dump
docker compose up -d
```

Also keep a copy of `.env`, `config/` and any secret files, safely, since they contain passwords.

The same `pg_dump` and `pg_restore` are tried in the CI job *Restore*: an installation is filled, backed up,
restored into an empty database and checked (users and roles, API key, decisions, projects and verdicts).

---

## 11. Capacity and scaling

The defaults handle hundreds of SBOMs a minute on a small server ([measurements](architecture.md)). If you
need more:

| Need | Setting |
|------|---------|
| More API calls at once | `API_WORKERS=8` in `.env` (processes in the `api` container) |
| SBOMs registered faster | `docker compose up -d --scale worker=3` |
| A busier web interface | `WEB_WORKERS=4` |

Each extra process uses more database connections (see part 2, external database). Several API instances can
run side by side behind a load balancer: the limits on sign-in attempts and on `/check` without a key are counted
in the database and hold for all instances together.

### Sizing

The design target is 2,000 projects, 50,000 packages, 500,000 versions and 20,000 SBOMs a day. The load test
(NFR-3) ran against a database of that size, with 7 million rows of history, on a server with 4 vCPU that also ran
the load client, the worker and PostgreSQL:

| Measurement (warm database, 10 clients at once, 300 dependencies per SBOM) | Result |
|-------|-------------|
| `POST /check` | 85 SBOMs/s, p50 98 ms, p99 321 ms |
| `POST /sbom` | 75 SBOMs/s, p50 110 ms, p99 373 ms |
| `POST /sbom` with 20 clients and 200 dependencies | 102 SBOMs/s, p99 590 ms |
| One worker registers | about 17 SBOMs/s (3,400 dependencies/s) |
| History per dependency and SBOM | about 200 bytes on disk, indexes included |

Response times are longer for the first minute after a restart, while the database cache fills. The design target
is on average less than one SBOM a second, so even a tenfold peak fits with a wide margin.

| Size | SBOMs a day | Server | Database disk, 90 days of history and 300 dependencies per SBOM |
|-------|-------|-------|-------|
| Small | up to 2,000 | 2 vCPU, 4 GB, everything on one server | 20 GB |
| Design target (measured) | 20,000 | 4 vCPU, 8 GB, everything on one server | 110 GB |
| Large | 100,000 | Database on its own server, two API instances, 2–3 workers | 550 GB |

The small and large rows are worked out from the measurement, not measured. Disk is driven almost entirely by the
history: SBOMs a day × dependencies per SBOM × 200 bytes × days. Set `SBOMINATOR_HISTORY_RETENTION_DAYS` to limit
it; the summary of each SBOM is kept anyway.

To repeat the test against an empty test database (never against a database in use):

```bash
SBOMINATOR_DATABASE_URL=postgresql+psycopg://... python scripts/fill_design_size.py --history 20000
python scripts/loadtest.py --url https://sbominator-test.example.com --key sbom_... \
  --endpoint check --concurrency 10 --duration 60 --components 300 --no-seed
```

---

## 12. Troubleshooting

Look at the logs first: `docker compose logs -f` (or `docker compose logs migrate` for one container).

| Symptom | Cause and fix |
|---------|---------------|
| `Set SBOMINATOR_SECRET_KEY ...` when starting | `.env` is missing or `SBOMINATOR_SECRET_KEY` is empty. It must be at least 32 characters. |
| `migrate` exits with `connection refused` to `localhost` | External database, but `SBOMINATOR_DATABASE_URL` is empty, or `COMPOSE_FILE` still lacks `docker-compose.db.yml` while you meant the internal database. |
| `password authentication failed` | The database password doesn't match. For the internal database, `POSTGRES_PASSWORD` only counts on the very first start. Change it in the database with `docker compose exec db psql -U sbominator -c "ALTER ROLE sbominator PASSWORD '...'"`, then update `.env`. |
| Sign-in page comes back without an error | You are using `http://` instead of `https://`. Sign-in cookies only work over HTTPS. |
| The browser warns about the certificate | Internal host name. See [part 3](#3-https-and-the-host-name). |
| `root` can't sign in | No password was set on the first start. Run `docker compose exec api python -m sbominator.cli set-password root`. |
| `unknown setting(s)` at start | A misspelled key in `config/config.toml`. The message names it. |
| "The sign-in service could not be reached" | `docker compose logs web` names the reason. `certificate verify failed`: set `ca_bundle` (part 4). Otherwise check that the containers can reach the issuer URL. |
| Group sync: `certificate verify failed` or `Hostname mismatch` | Set `ca_bundle` (part 4), and use the domain controller's full name as on its certificate in `SBOMINATOR_LDAP_URL`. |
| Settings in `config.toml` seem to be ignored | A variable in `.env` wins over the file. Remove it from `.env` (an empty value is fine). Keys must sit under the right table; top-level keys must come before the first `[table]`. |
| Port 80 or 443 already in use | Set `HTTP_PORT` and `HTTPS_PORT` in `.env`, or see "Behind your own load balancer" in part 3. |
| New dependencies don't show up | Check that `worker` is running: `docker compose logs worker`. |

The **Admin** page shows the state of the queue, vulnerability data, group sync and notifications.

---

## 13. Without Docker Compose

**One container.** For a quick test or a very small installation, one container can run everything (API, web
interface and worker) against an existing PostgreSQL:

```sh
docker run -d -p 8000:8000 \
  -e SBOMINATOR_DATABASE_URL=postgresql+psycopg://sbominator:PASSWORD@dbhost:5432/sbominator \
  -e SBOMINATOR_SECRET_KEY=$(openssl rand -base64 48) \
  -e SBOMINATOR_INITIAL_ROOT_PASSWORD=change-me-right-away \
  ghcr.io/m1su-consulting/sbominator:1.0.0-rc2
```

Put an HTTPS proxy in front of it: sign-in needs HTTPS (or `SBOMINATOR_DEV_MODE=true` for a local test only).
The container only trusts `X-Forwarded-*` headers from `127.0.0.1`. Tell it your proxy's address with
`-e FORWARDED_ALLOW_IPS=10.0.0.5` (a comma-separated list), otherwise it sees plain HTTP and the proxy's
address instead of the client's, which breaks single sign-on and sign-in throttling. Don't use `*` when the
container's port can be reached without going through the proxy: anyone could then claim any address.

**Kubernetes.** Use the Helm chart, see [part 14](#14-kubernetes-with-helm).

**From source** (for development): see [Running](README.md#running) in the README.

---

## 14. Kubernetes with Helm

The Helm chart in [deploy/helm/sbominator](../../deploy/helm/sbominator) installs the same image in Kubernetes:
Deployments for `api` (two pods, so one can stop without failing builds), `web` and `worker`, a Job that updates
the database before every install and upgrade, Services, an Ingress and, optionally, a network policy, a
ServiceMonitor and a nightly backup. The chart installs **no database**: you use an existing PostgreSQL 14 or
newer. The chart's version is SBOMinator's version.

[values.example.yaml](../../deploy/helm/sbominator/values.example.yaml) shows a typical installation, and
[values.yaml](../../deploy/helm/sbominator/values.yaml) describes every value.

**Requirements:** Kubernetes 1.27 or newer, Helm 3, an ingress controller (e.g. ingress-nginx) and, for HTTPS,
cert-manager or your own TLS Secret.

**Step 1: Create the database** the same way as in [External database](#external-database), step 1.

**Step 2: Create a Secret** with the database URL, the session key and the root password. Each key becomes a file
in `/run/secrets`, so the names are the same as the environment variables:

```sh
kubectl create namespace sbominator
kubectl -n sbominator create secret generic sbominator \
  --from-literal=SBOMINATOR_DATABASE_URL='postgresql+psycopg://sbominator:PASSWORD@postgres.example.com:5432/sbominator' \
  --from-literal=SBOMINATOR_SECRET_KEY="$(openssl rand -base64 48)" \
  --from-literal=SBOMINATOR_INITIAL_ROOT_PASSWORD='change-now'
```

Add more passwords the same way, for example `SBOMINATOR_OIDC_CLIENT_SECRET`, `SBOMINATOR_LDAP_BIND_PASSWORD`,
`SBOMINATOR_SMTP_PASSWORD` or `SBOMINATOR_METRICS_TOKEN`. If you use External Secrets or Sealed Secrets, create
the Secret with them instead.

**Step 3: Write your values.** Copy the example and change the lines marked `change`: the host name, the ingress
controller's class, `SBOMINATOR_PUBLIC_URL`, your own package prefixes and single sign-on.

```sh
git clone https://github.com/m1su-consulting/sbominator.git
cp sbominator/deploy/helm/sbominator/values.example.yaml my-values.yaml
```

Settings with tables (`[oidc]`, `[ldap]`, `[smtp]` …) go under `config:` and are mounted as
`/etc/sbominator/config.toml`. Plain settings go under `env:`. Passwords stay in the Secret.

**Step 4: Install.**

```sh
helm upgrade --install sbominator sbominator/deploy/helm/sbominator -n sbominator -f my-values.yaml --wait
```

Helm runs the migration job first. It creates the tables and the root account. Then the pods start. Sign in as
`root` at `https://<your host name>/` and go on with [Step 5](#step-5-create-an-api-key-and-send-a-first-sbom) of
the quick start. Run the command line with `kubectl exec`:

```sh
kubectl -n sbominator exec deploy/sbominator-api -- python -m sbominator.cli create-api-key ci
helm test sbominator -n sbominator      # checks api, web and a /check
```

**Upgrading:** get the new version of the repository (or check out the tag, e.g. `git checkout v1.0.0`) and run
the same `helm upgrade --install`. The migration runs before the new pods, and `api` is replaced one pod at a
time. Read [CHANGELOG.md](../../CHANGELOG.md) first, as in [part 9](#9-upgrading).

**The client's address:** SBOMinator reads the client's address from `X-Forwarded-For` sent by the addresses in
`forwardedAllowIps`. Set it to the pod network the ingress controller runs in, and turn on `networkPolicy` so
only the ingress controller (and Prometheus) can reach the pods.

**Backup:** if the database has its own backups, use them. Otherwise `backup.enabled: true` turns on a CronJob
that runs `pg_dump -Fc` to a volume every night and removes dumps older than `backup.keepDays` (30). The volume is
kept if the release is removed. Take a backup now, and restore it, like this:

```sh
kubectl -n sbominator create job backup-now --from=cronjob/sbominator-backup
# Restore into an empty database: copy the dump out of the volume, then run
pg_restore --no-owner -d 'postgresql://sbominator:PASSWORD@postgres.example.com:5432/sbominator' sbominator-2026-12-20T0215.dump
```

**Metrics:** `/metrics` is on the `api` service but not through the ingress. With the Prometheus Operator, set
`metrics.serviceMonitor.enabled: true`. See [Metrics](admin-guide.md#metrics) in the administrator's guide.

The *Helm* CI job installs the chart in a kind cluster on every change: install, `helm test`, an SBOM the worker
registers, an `api` pod stopped while builds are calling (no call may fail), a backup that is restored, and an
upgrade.
