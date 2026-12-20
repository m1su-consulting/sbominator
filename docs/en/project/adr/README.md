# Architecture decision records

*Svenska: [README.md](../../../project/adr/README.md)*

Each record explains one architectural choice: the situation, the decision and what follows from it. A record is never edited after it is accepted; a new record replaces it instead.

| ADR | Decision | Status |
| --- | --- | --- |
| [0001](0001-python-and-fastapi.md) | Python and FastAPI for the service | Accepted |
| [0002](0002-postgresql-also-as-queue.md) | PostgreSQL as the database and the job queue | Accepted |
| [0003](0003-read-only-verdict-and-worker.md) | A read-only verdict, with registration in a worker | Accepted |
| [0004](0004-one-image-separate-processes.md) | One image, run as separate API, UI and worker processes | Accepted |
| [0005](0005-server-rendered-ui.md) | A server-rendered UI with little JavaScript | Accepted |
| [0006](0006-decision-precedence.md) | How a dependency's status is decided | Accepted |
| [0007](0007-osv-with-offline-mirror.md) | Vulnerability data from OSV, also offline | Accepted |
| [0008](0008-identity-and-group-links.md) | Sign-in with OIDC, and roles from group links | Accepted (roles replaced by 0013) |
| [0009](0009-api-key-storage.md) | API keys stored as SHA-256 hashes | Accepted |
| [0010](0010-configuration.md) | Configuration through environment, secret files and an optional file | Accepted |
| [0011](0011-licence-policy.md) | Licence information and an optional licence policy | Accepted |
| [0012](0012-kubernetes-helm-chart.md) | A Helm chart for Kubernetes, without a database | Accepted |
| [0013](0013-combinable-roles.md) | Four roles that can be combined: security, license, read, admin | Accepted |
