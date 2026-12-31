# Projektdokument

*English: [docs/en/project/README.md](../en/project/README.md)*

SBOMinator dokumenterat som ett beställt projekt: varje roll levererar ett dokument, och beställaren godkänner det
innan nästa steg börjar.

| Steg | Roll | Dokument | Status |
| --- | --- | --- | --- |
| 1 | Beställare | [Beställning](01-order.md) | Godkänd 2026-12-20 |
| 2 | Kravställare | [Kravspecifikation](02-requirements.md) med acceptanskriterier | Godkänd 2026-12-20 |
| 3 | IT-arkitekt | [Lösningsarkitektur och säkerhetsanalys](03-solution-architecture.md) | Godkänd 2026-12-20 |
| 4 | Mjukvaruarkitekt | [Systemarkitektur](04-system-architecture.md), [beslutsposter](adr/README.md), [API-specifikation](openapi.json) | Godkänd 2026-12-20 |
| 5 | Utveckling och test | [Testplan](05-test-plan.md) spårad mot kraven | Godkänd 2026-12-20 |
| 6 | Dokumentationsspecialist | [Dokumentationsplan](06-documentation.md), [användarhandbok](../user-guide.md), [administratörshandbok](../admin-guide.md) | Godkänd 2026-12-20 |
| 7 | Senior utvecklare | [Kodgranskning](07-code-review.md) mot krav och arkitektur: prestanda, förvaltningsbarhet, fynd och rättningar | Godkänd 2026-12-20 |
| 8 | Drift och förvaltning | [Överlämning till drift](08-handover.md): miljöer, rutiner, övervakning och felsökning | Godkänd 2026-12-20 |
| 9 | Beställare | Acceptans, därefter version 1.0.0. Underlag: [testrapport](test-report-1.0.0.md) | Testrapporten är ett utkast, manuella tester återstår |
