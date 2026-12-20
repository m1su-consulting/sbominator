# Testing SBOMinator locally

*Svenska: [local-testing.md](../local-testing.md)*

How to try SBOMinator on your own computer, try out a branch or pull request before it is merged, and run the
automated tests. For installing it on a server, see [install.md](install.md).

Pick what fits:

| You want to | Read | You need |
|-------------|------|----------|
| See how SBOMinator works, with the released version | [A](#a-try-the-released-version) | Docker |
| Try a branch or pull request the way it would run in production | [B](#b-try-a-branch-in-docker) | Docker |
| Run the automated tests | [C](#c-run-the-automated-tests) | Docker (or Python 3.11+) |
| Show SBOMinator with single sign-on and Nexus | [demo/README.md](../../demo/README.md) | Docker |
| Change the code and see the result straight away | [D](#d-run-the-code-without-docker) | Python 3.11+ and Docker |

The instructions are for Linux. "Docker" means Docker Engine 20.10 or newer with the Compose v2 plugin
(`docker compose version` must work), see [Installing Docker](install.md#installing-docker).

```sh
git clone https://github.com/m1su-consulting/sbominator.git
cd sbominator
```

---

## A. Try the released version

### 1. Settings

```sh
cp deploy/compose.env.example .env
```

For a test on your own machine you only need to fill in two things in `.env`:

```sh
SBOMINATOR_SECRET_KEY=<the output of: openssl rand -base64 48>
SBOMINATOR_INITIAL_ROOT_PASSWORD=<a password of at least 12 characters>
```

Keep `SBOMINATOR_SITE=localhost`. `POSTGRES_PASSWORD` can stay empty for a test (it is then `sbominator`).

### 2. Start

```sh
docker compose up -d
docker compose ps        # wait until api and web are "healthy"
```

Open <https://localhost> in a browser on the same machine. The browser warns about the certificate, because
Caddy made its own for `localhost`: accept the warning. Sign in as `root`.

> Testing on a server without a desktop? Open an SSH tunnel from your own computer,
> `ssh -L 8443:localhost:443 <user>@<server>`, and browse to <https://localhost:8443>. Or check from the
> server itself: `curl -k https://localhost/healthz` should answer `{"ok":true,...}`.

> If ports 80 or 443 are already taken on your machine, set for example `HTTP_PORT=8080` and
> `HTTPS_PORT=8443` in `.env` and open <https://localhost:8443>.

### 3. Send a test SBOM

In the web interface: **Admin → Create API key**, name it "test" and copy the key. Then send the sample SBOM
that comes with the repository:

```sh
KEY=<the key>
curl -sk -X POST "https://localhost/api/v1/sbom?project=demo/payments/api" \
  -H "X-API-Key: $KEY" --data-binary @tests/fixtures/cyclonedx.json
```

`-k` accepts the self-made certificate. The answer has `"verdict": "allowed"`. Reload the web interface: the
packages from the SBOM are there, marked **new**, and `demo/payments/api` is under **Projects**.

Now see a block:

1. Open **Dependencies**, click `npm lodash` and click **Block**.
2. Send the same SBOM again. The answer is now `"verdict": "blocked"`, and `lodash` has `"status": "blocked"`
   in the list of dependencies.

Check an SBOM without saving anything (what a pull-request pipeline could do):

```sh
curl -sk -X POST "https://localhost/api/v1/check" -H "X-API-Key: $KEY" --data-binary @tests/fixtures/cyclonedx.json
```

To test with a real project, make an SBOM of any folder with [Syft](https://github.com/anchore/syft):

```sh
docker run --rm -v "$PWD:/src:ro" anchore/syft /src -o cyclonedx-json > bom.json
```

### 4. Demo data (optional)

Fills the database with two users (`security` / `security-demo-1234` and `reader` / `reader-demo-1234`), an API
key and a few projects, so there is something to click around in:

```sh
docker compose exec -T web python - < scripts/demo_data.py
```

### 5. Stop or start over

```sh
docker compose down        # stop, keep the data
docker compose down -v     # stop and delete the database: the next start is like the very first
```

---

## B. Try a branch in Docker

This builds the image from the code in your folder instead of downloading it, so you can try a pull request
exactly as it would run in production. Do part A's step 1 first.

Add this line to `.env`:

```sh
SBOMINATOR_IMAGE=sbominator:local
```

Then switch to the branch and build:

```sh
git fetch origin
git switch notifications              # the branch of the pull request
docker compose up -d --build
```

Use it as in part A. After switching to another branch, run `docker compose up -d --build` again. If a branch
changes the database and you then go back to an older branch, `migrate` stops with "Can't locate revision" and
nothing else starts: start over with `docker compose down -v`.

Remove the `SBOMINATOR_IMAGE` line again to go back to the released image.

---

## C. Run the automated tests

### With Docker (nothing else needed)

```sh
docker compose -f docker-compose.test.yml run --rm tests
```

This starts a throw-away PostgreSQL, installs SBOMinator in a Python container, and runs the same checks as
GitHub does: all tests, then `alembic check` (that the database migrations match the code). The first run takes a
few minutes, later runs are faster. It ends with something like `197 passed` and
`No new upgrade operations detected.`

Run only some tests:

```sh
docker compose -f docker-compose.test.yml run --rm tests pytest -q tests/test_api.py
docker compose -f docker-compose.test.yml run --rm tests pytest -q -k notify
```

With coverage, as GitHub does (it fails below 90 %):

```sh
docker compose -f docker-compose.test.yml run --rm tests pytest -q --cov --cov-report=term
```

Clean up afterwards:

```sh
docker compose -f docker-compose.test.yml down -v
```

### With Python on your machine

See part D's steps 1 and 2 for Python and the test database, then:

```sh
pytest -q
```

---

## D. Run the code without Docker

Here SBOMinator runs directly on your machine and restarts by itself when you change a file. Only PostgreSQL
runs in Docker.

### 1. Python 3.11 or newer

```sh
python3 --version
```

If it says 3.10 or lower, install a newer one with the distribution's packages and use that version below,
for example `python3.12`:

| Distribution | Command |
|--------------|---------|
| Ubuntu 24.04, Debian 13 | `sudo apt install python3 python3-venv` (3.12 or newer already) |
| Ubuntu 22.04 | `sudo add-apt-repository ppa:deadsnakes/ppa && sudo apt install python3.12 python3.12-venv` |
| RHEL / Rocky / Alma 9 | `sudo dnf install python3.12` |
| Fedora | `sudo dnf install python3` |

```sh
python3.12 -m venv .venv          # or python3 if that is 3.11 or newer
. .venv/bin/activate              # do this in every new terminal
pip install -e '.[dev]'
```

### 2. A database

```sh
docker run -d --name sbominator-pg -p 5432:5432 \
  -e POSTGRES_USER=sbominator -e POSTGRES_PASSWORD=sbominator -e POSTGRES_DB=sbominator postgres:16
docker exec sbominator-pg createdb -U sbominator sbominator_test   # used by the automated tests
```

> If you already run PostgreSQL on port 5432, use `-p 5433:5432` and change the port in the URLs below.

### 3. Settings

```sh
cp .env.example .env
```

Set `SBOMINATOR_SECRET_KEY` in `.env` (any value works here, because `.env.example` turns on
`SBOMINATOR_DEV_MODE`, which allows sign-in over plain HTTP). Don't use this `.env` for part A or B: copy
`deploy/compose.env.example` for those, in a separate clone if you want both.

### 4. Prepare and start

```sh
alembic upgrade head
python -m sbominator.cli init                   # creates root
python -m sbominator.cli set-password root
python scripts/demo_data.py                     # optional demo data, as in part A
uvicorn sbominator.main:app --reload
```

Open <http://localhost:8000>. API calls go to `http://localhost:8000/api/v1/...`, and the API documentation is
at <http://localhost:8000/docs>. Here one process does everything, including the worker's job, so you don't
need to start anything else.

### 5. Clean up

```sh
docker rm -f sbominator-pg
```
