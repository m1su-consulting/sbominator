# ADR 0003: Ett svar som bara läser, med registrering i en worker

**Status:** Antagen

## Sammanhang

Svaret måste vara snabbt (NFR-1). Okända beroenden tillåts tills någon blockerar dem (FR-3), så svaret behöver
inte ha dem i databasen först.

## Beslut

`POST /api/v1/sbom` kör ett fåtal frågor som bara läser, sparar den tolkade SBOM:en som ett jobb och svarar. En
worker registrerar sedan paket, versioner, inskickningen och dess historik, och slår upp sårbarheter.

## Konsekvenser

- Svaret väntar inte på skrivningar eller på OSV (NFR-4). Det tar ungefär 10–70 ms.
- Registret ligger några sekunder efter svaret. `?wait_for_vulnerabilities=true` väntar när det behövs, till
  exempel i tester.
- Workers skalas för sig: `--scale worker=3` eller fler repliker.
