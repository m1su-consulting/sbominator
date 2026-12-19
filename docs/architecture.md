# Architecture and performance

SBOMinator runs as four kinds of processes from **one image**. The CI verdict path is kept short and
read-only; everything that writes happens afterwards in a worker.

![Containers](architecture.png)

```mermaid
flowchart LR
    ci["CI pipelines<br/>POST /api/v1/sbom, /check"]
    users["Owners and reporters<br/>browser"]
    nexus[("Nexus raw repo<br/>OSV zips (offline)")]
    osv["api.osv.dev<br/>(online)"]

    subgraph compose["docker compose"]
        proxy["proxy<br/>Caddy: HTTPS, gzip,<br/>routes by path"]
        api["api<br/>uvicorn x 4 processes<br/>read-only verdict"]
        web["web<br/>uvicorn x 2<br/>UI"]
        worker["worker x N<br/>registers SBOMs,<br/>scans vulnerabilities"]
        migrate["migrate<br/>alembic, runs once"]
        db[("Postgres 16<br/>tuned<br/>+ ingest_jobs queue")]
    end

    ci -- "/api/*" --> proxy
    users -- "/*" --> proxy
    proxy -- "/api/*, /docs" --> api
    proxy -- "everything else" --> web
    api -- "SELECT (verdict)<br/>INSERT job + NOTIFY" --> db
    web -- "read / write decisions" --> db
    db -- "LISTEN/NOTIFY<br/>SKIP LOCKED" --> worker
    worker -- "packages, versions,<br/>submissions" --> db
    worker -. "osv-sync" .-> nexus
    worker -. "API mode" .-> osv
    migrate --> db
```

| Service | Command | What it does |
|---|---|---|
| `proxy` | Caddy | One address with HTTPS and compression. `/api/*`, `/docs` and `/openapi.json` go to `api`, the rest to `web`. |
| `api` | `uvicorn --factory sbominator.main:create_api_app --workers 4` | The REST API only. Judges SBOMs and queues them. Scale with `API_WORKERS`. |
| `web` | `uvicorn --factory sbominator.main:create_web_app --workers 2` | The UI only. Slow pages for owners never compete with CI calls. |
| `worker` | `python -m sbominator.worker` | Registers queued SBOMs and looks up vulnerabilities. Scale with `docker compose up --scale worker=3`. |
| `migrate` | `alembic upgrade head` | Runs once before the others start, so several containers never migrate at the same time. |
| `db` | Postgres 16 | Tuned for a small OLTP workload (see `docker-compose.db.yml`; or use your own PostgreSQL). Also holds the job queue. |

The image's default command still runs everything in one process (API, UI and a worker thread), which is
fine for trying it out or for small installations.

## The verdict path

![POST /api/v1/sbom](sbom-flow.png)

```mermaid
sequenceDiagram
    autonumber
    participant CI as CI pipeline
    participant P as proxy
    participant A as api
    participant DB as Postgres
    participant W as worker
    CI->>P: POST /api/v1/sbom?project=acme/shop
    P->>A: forwards
    A->>A: parse SBOM (purl cache)
    A->>DB: 4 SELECTs: packages, rules, versions, vulnerabilities
    A->>DB: INSERT ingest_jobs + NOTIFY
    A-->>CI: verdict (allowed / blocked), about 10-70 ms
    DB-->>W: NOTIFY wakes the worker
    W->>DB: take job (FOR UPDATE SKIP LOCKED)
    W->>DB: register new packages and versions, submission, project usage, delete job (one transaction)
    W->>DB: vulnerabilities for the new versions (OSV, local or API)
```

Unknown dependencies are allowed until someone blocks them, so the verdict does not need them in the
database. `POST /api/v1/sbom` therefore does exactly what `/check` does, a handful of read-only queries,
plus a single `INSERT` of the parsed SBOM into the `ingest_jobs` table, and answers. The response carries
`job_id` instead of `submission_id`.

The worker then registers new packages and versions, records the submission for the project and deletes
the job in one transaction, so a job is done exactly once even with several workers. Jobs that fail are
retried with back-off (5 attempts); the Admin page shows the queue. An older SBOM processed after a newer
one for the same project is recorded, but does not replace the newer one as the project's current state.

`?wait_for_vulnerabilities=true`, or `SBOMINATOR_INGEST=inline`, gives the old behaviour: register and look
up vulnerabilities before answering.

### What makes it fast

- **No writes before the verdict.** Registration moved to the worker.
- **Four queries per SBOM**, whatever its size. Lists are sent as one Postgres array (`= ANY(:array)`)
  instead of `IN (…)` with one parameter per value, which cost more than the queries themselves for large
  SBOMs.
- **Only the versions in the SBOM are loaded**, not every version ever seen of those packages.
- **Work runs off the event loop**, and the database connection goes back to the pool before the answer is
  sent. Before, 20 parallel calls exhausted the connection pool.
- **API keys are written at most every 5 minutes** (`last_used_at`), not on every call.
- **Parsed purls are cached** in each process; CI pipelines send the same ones again and again.
- Responses are serialised with the standard library `json` module.

### Measurements

On a 4-core cloud VM, everything (Postgres, server, load generator) on the same machine, one uvicorn
process unless noted:

| | Before | After |
|---|---|---|
| `POST /sbom`, 2,000 components | 770 ms | 67 ms |
| `POST /check`, 2,000 known components | 150 ms | 62 ms |
| `POST /sbom`, 200 components | 15 ms | 9 ms |
| 20 parallel `/sbom` calls, 200 components, 1 process | errors (connection pool exhausted) | 72 req/s |
| 20 parallel `/sbom` calls, 200 components, 4 processes | – | 204 req/s, p50 38 ms |
| Worker, registering | about 2,900 dependencies/s | about 5,600 dependencies/s per worker |

### Sizing

- Database connections: `api` uses up to `API_WORKERS × (DB_POOL_SIZE + DB_MAX_OVERFLOW)` = 4 × 20 = 80,
  `web` 2 × 10 = 20, each worker 4. Keep the total under Postgres' `max_connections` (200).
- Give Postgres about a quarter of the host's RAM as `shared_buffers` and about three quarters as
  `effective_cache_size`; the defaults assume about 4 GB.
- If the Admin page shows SBOMs waiting for long, add workers. If CI calls get slow, raise `API_WORKERS`
  (about one per CPU core).
