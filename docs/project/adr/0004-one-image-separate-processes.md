# ADR 0004: En avbildning, körd som separata processer för API, gränssnitt och worker

**Status:** Antagen

## Sammanhang

CI-anrop får inte konkurrera med långsamma sidor i gränssnittet, och systemet körs både på en enskild server och i
Kubernetes (NFR-7).

## Beslut

En containeravbildning byggs. Dess kommando väljer vilken del som körs: API, webbgränssnitt, worker eller
migreringar. Standardkommandot kör allt i en process, för provkörningar och små installationer.

## Konsekvenser

- Samma avbildning i Docker Compose och Kubernetes, för amd64 och arm64.
- API och gränssnitt är tillståndslösa och skalas för sig (NFR-5).
- Migreringarna körs en gång, innan de andra delarna startar.
