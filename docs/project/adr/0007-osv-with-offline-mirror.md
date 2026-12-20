# ADR 0007: Sårbarhetsdata från OSV, även offline

**Status:** Antagen

## Sammanhang

Sårbarheter måste visas (FR-50), även utan internet (NFR-9). Blockering på dem är valfri (FR-53).

## Beslut

OSV används som enda källa, antingen via dess API eller via en lokal kopia som importeras från OSV:s zip-filer per
ekosystem. Ett separat kommando (`osv-download`, `osv-upload`) kopierar filerna till ett raw-repository i Nexus
eller Artifactory från en dator med internet. Det behöver ingen databas.

## Konsekvenser

- En källa med alla stora ekosystem och CVSS-poäng.
- Flödet utan internet kräver ett schemalagt jobb på utsidan.
- Blockering på sårbarheter är avstängd som standard. Många organisationer gör det i byggsystemet.
