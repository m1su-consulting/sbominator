# Project documents

*Svenska: [README.md](../../project/README.md)*

SBOMinator documented the way a commissioned project would be: each role delivers a document, and the ordering
party approves it before the next step starts.

| Step | Role | Document | Status |
| --- | --- | --- | --- |
| 1 | Ordering party | [Order](01-order.md) | Approved 2026-12-20 |
| 2 | Requirements analyst | [Requirements specification](02-requirements.md) with acceptance criteria | Approved 2026-12-20 |
| 3 | IT architect | [Solution architecture and security analysis](03-solution-architecture.md) | Approved 2026-12-20 |
| 4 | Software architect | [System architecture](04-system-architecture.md), [decision records](adr/README.md), [API specification](../../project/openapi.json) | Approved 2026-12-20 |
| 5 | Development and test | [Test plan](05-test-plan.md) traced to the requirements | Approved 2026-12-20 |
| 6 | Documentation specialist | [Documentation plan](06-documentation.md), [user guide](../user-guide.md), [administrator guide](../admin-guide.md) | Approved 2026-12-20 |
| 7 | Senior developer | [Code review](07-code-review.md) against the requirements and the architecture: performance, maintainability, findings and fixes | Approved 2026-12-20 |
| 8 | Operations and maintenance | [Handover to operations](08-handover.md): environments, routines, monitoring and troubleshooting | Approved 2026-12-20 |
| 9 | Ordering party | Acceptance, then version 1.0.0. Input: [test report](test-report-1.0.0.md) | Test report is a draft, manual tests remain |
