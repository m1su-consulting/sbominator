# ADR 0002: PostgreSQL som databas och jobbkö

**Status:** Antagen

## Sammanhang

Beslut, register, historik och granskningslogg är relationella och kräver transaktioner. Registreringen flyttas
till en worker ([0003](0003-read-only-verdict-and-worker.md)), som behöver en kö. Driften ska inte behöva drifta mer
än en tjänst med tillstånd.

## Beslut

PostgreSQL (16 eller senare) används för all data och som jobbkö: en tabell `ingest_jobs` som läses med
`FOR UPDATE SKIP LOCKED` och väcks med `LISTEN/NOTIFY`.

## Konsekvenser

- En tjänst med tillstånd att säkerhetskopiera och övervaka (NFR-12, NFR-14).
- Ett jobb och dess resultat sparas i samma transaktion, så ett jobb utförs exakt en gång.
- Vid mycket stora volymer kan en separat kö behövas. Lasttestet visar ungefär 5 900 beroenden per sekund och
  worker, långt över designmålet.
