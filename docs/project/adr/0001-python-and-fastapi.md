# ADR 0001: Python och FastAPI för tjänsten

**Status:** Antagen

## Sammanhang

Beställningen kräver etablerad teknik som kan förvaltas med vanlig kompetens (01, Ramar). Systemet tolkar
SBOM:er, jämför versioner i många ekosystem och tillhandahåller ett API och ett enkelt gränssnitt.

## Beslut

Tjänsten skrivs i Python (3.11 eller senare; avbildningen använder 3.13) med FastAPI (API och gränssnitt),
SQLAlchemy 2 (databasåtkomst), Alembic (migreringar) och Jinja-mallar (gränssnitt). Versionsintervall hanteras av
`univers` och package URL:er av `packageurl-python`, som redan kan ekosystemens versionsregler.

## Konsekvenser

- Python är välkänt, och biblioteken för purl:er och versionsintervall finns bara i den här kvaliteten i Python.
- FastAPI ger en OpenAPI-beskrivning av API:et på köpet (API-specifikationen, [openapi.json](../openapi.json)).
- Rå hastighet är lägre än i ett kompilerat språk. Svarsvägen hålls i stället kort
  ([0003](0003-read-only-verdict-and-worker.md)), och den uppfyller NFR-1 och NFR-2.
