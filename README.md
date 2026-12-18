# SBOMinator

Developed by **M1SU Consulting**.

Allow/block-list management of dependencies for security teams, fed by SBOMs.

- CI pipelines send CycloneDX (JSON or XML) or SPDX (JSON) SBOMs to an API.
- Every dependency gets a verdict. **Unknown dependencies are allowed until someone blocks them**, and are
  registered and highlighted as *new* until an owner has reviewed them.
- Security staff review, approve and block dependencies in a web UI, per package or per version.
- Both in-house and third-party dependencies are tracked; in-house is recognised by purl prefix.

## Roles

| Role       | Can |
|------------|-----|
| `owner`    | Everything a reporter can, plus approve/block packages and versions, manage users and API keys. |
| `reporter` | View and filter dependencies, projects and history. |

## API

Authenticate with an API key (created under **Admin**) in `Authorization: Bearer <key>` or `X-API-Key: <key>`.
The SBOM is the raw request body, or a multipart field named `file`.

| Endpoint | What it does |
|----------|--------------|
| `POST /api/v1/sbom?project=<path>` | Evaluates the SBOM, registers unseen packages/versions as allowed-but-new, and records them as the project's current dependencies. The project (e.g. `acme/payments/api`) is created on first use. |
| `POST /api/v1/check` | Evaluates the SBOM only. **Nothing is stored.** |

Response (both endpoints):

```json
{
  "verdict": "blocked",
  "format": "cyclonedx", "spec_version": "1.6",
  "total": 42, "blocked": 1, "new": 3,
  "project": "acme/payments/api", "submission_id": 17,
  "dependencies": [
    {"purl": "pkg:npm/event-stream@3.3.6", "package": "pkg:npm/event-stream", "version": "3.3.6",
     "status": "blocked", "new": false, "first_seen": false, "origin": "third_party",
     "reason": "package blocked", "note": "Compromised in 2018"}
  ]
}
```

- `verdict` is `blocked` if any dependency is blocked, otherwise `allowed`.
- `new` means no owner has reviewed the package yet. `first_seen` means it had never been seen before this SBOM.
- Errors: `401` bad/missing key, `413` too large, `422` unreadable SBOM.

Interactive docs are at `/docs`. See [`examples/github-actions-sbom-gate.yml`](examples/github-actions-sbom-gate.yml)
for a ready CI gate.

## How decisions work

- A **package** is a purl without version (`pkg:npm/lodash`). Approving or blocking applies to all versions.
- A **version** can override its package (`Block this version` / `Allow this version`) on the package page.
- Every decision is logged with who, when and the note, under **History**.
- purls are normalised per the purl spec (e.g. lower-cased npm/PyPI names, PyPI `_`/`.` → `-`).
  Components without a purl become `pkg:generic/<name>@<version>`.

## Running

With the published image (built from `main`, tagged `latest`, `sha-<commit>` and the version for `v*` tags):

```sh
docker run -d -p 8000:8000 \
  -e SBOMINATOR_DATABASE_URL=postgresql+psycopg://user:pass@dbhost:5432/sbominator \
  -e SBOMINATOR_SECRET_KEY=<at least 32 random characters> \
  ghcr.io/m1su-consulting/sbominator:latest
```

Migrations run automatically when the container starts.

With Docker Compose, building from source:

```sh
docker compose up -d --build
docker compose exec app python -m sbominator.cli create-user admin --role owner
```

Then open http://localhost:8000.

Locally (Python 3.11+, PostgreSQL 14+):

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e '.[dev]'
cp .env.example .env            # adjust database URL and secret
alembic upgrade head
python -m sbominator.cli create-user admin --role owner
python -m sbominator.cli create-api-key "local testing"
uvicorn sbominator.main:app --reload
```

`python scripts/demo_data.py` fills an empty dev database with demo users (`owner`/`owner1234`,
`reporter`/`reporter1234`), an API key and a few projects.

### Configuration

| Variable | Default | |
|----------|---------|---|
| `SBOMINATOR_DATABASE_URL` | `postgresql+psycopg://sbominator:sbominator@localhost:5432/sbominator` | |
| `SBOMINATOR_SECRET_KEY` | `change-me` | Signs login sessions. **Set this in production.** |
| `SBOMINATOR_INTERNAL_PURL_PREFIXES` | empty | Comma-separated purl prefixes treated as in-house, e.g. `pkg:npm/%40acme/,pkg:maven/se.acme`. |
| `SBOMINATOR_MAX_SBOM_BYTES` | 52428800 | |

Run it behind HTTPS in production.

## Tests

Tests need a PostgreSQL database (default `sbominator_test`, override with `SBOMINATOR_DATABASE_URL`):

```sh
pytest
```

## License

Copyright 2026 M1SU Consulting. Licensed under the Apache License 2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE).
You may use, modify and distribute it, also commercially, as long as the license and notice are kept.

## Contributing

Pull requests are welcome. All changes to `main` go through pull requests and are reviewed and merged by
M1SU Consulting.
