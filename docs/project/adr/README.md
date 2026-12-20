# Beslutsposter (ADR)

*English: [docs/en/project/adr/README.md](../../en/project/adr/README.md)*

Varje beslutspost förklarar ett arkitekturval: situationen, beslutet och vad som följer av det. En post ändras inte
efter att den har antagits; en ny post ersätter den i stället.

| ADR | Beslut | Status |
| --- | --- | --- |
| [0001](0001-python-and-fastapi.md) | Python och FastAPI för tjänsten | Antagen |
| [0002](0002-postgresql-also-as-queue.md) | PostgreSQL som databas och jobbkö | Antagen |
| [0003](0003-read-only-verdict-and-worker.md) | Ett svar som bara läser, med registrering i en worker | Antagen |
| [0004](0004-one-image-separate-processes.md) | En avbildning, körd som separata processer för API, gränssnitt och worker | Antagen |
| [0005](0005-server-rendered-ui.md) | Ett serverrenderat gränssnitt med lite JavaScript | Antagen |
| [0006](0006-decision-precedence.md) | Hur ett beroendes status bestäms | Antagen |
| [0007](0007-osv-with-offline-mirror.md) | Sårbarhetsdata från OSV, även offline | Antagen |
| [0008](0008-identity-and-group-links.md) | Inloggning med OIDC, och roller från gruppkopplingar | Antagen (rollerna ersatta av 0013) |
| [0009](0009-api-key-storage.md) | API-nycklar sparade som SHA-256-hashar | Antagen |
| [0010](0010-configuration.md) | Konfiguration via miljö, hemlighetsfiler och en valfri fil | Antagen |
| [0011](0011-licence-policy.md) | Licensinformation och en valfri licenspolicy | Antagen |
| [0012](0012-kubernetes-helm-chart.md) | Ett Helm-chart för Kubernetes, utan databas | Antagen |
| [0013](0013-combinable-roles.md) | Fyra roller som kan kombineras: security, license, read, admin | Antagen |
