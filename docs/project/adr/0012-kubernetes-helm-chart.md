# ADR 0012: Ett Helm-chart för Kubernetes, utan databas

**Status:** Antagen (Helm utan medföljande databas, beslutat av beställaren i steg 3, 2026-12-20)

## Sammanhang

Systemet ska köras i Kubernetes (NFR-7), och beställaren har beslutat att paketet inte har någon medföljande
databas (03, avsnitt 6).

## Beslut

Ett Helm-chart publiceras i repot (`deploy/helm/sbominator`) och installerar: Deployments för API, webb och
worker, ett migrerings-Job som körs som pre-install- och pre-upgrade-hook, Services, en Ingress och ett
ServiceAccount. Inställningar kommer från values, och hemligheter från befintliga Kubernetes Secrets. Chartet
testas i CI på ett tillfälligt kluster (kind).

## Konsekvenser

- Chartet versioneras tillsammans med avbildningen.
- Databasen är organisationens: dess URL kommer från ett Secret.
- Säkerhetskopiering är databasplattformens ansvar (NFR-12). Dokumentationen visar ett CronJob med `pg_dump` för
  den som saknar det.
