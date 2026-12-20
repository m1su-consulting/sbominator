# ADR 0005: Ett serverrenderat gränssnitt med lite JavaScript

**Status:** Antagen

## Sammanhang

Gränssnittet är enkelt: listor, filter och formulär (01, Användbarhet). Det måste vara säkert (NFR-10) och lätt att
förvalta.

## Beslut

Sidorna renderas på servern med Jinja. En liten skriptfil används för filtrering medan man skriver, hopfällning och
förslag, och inga inbäddade skript tillåts (Content-Security-Policy tillåter bara skript från webbplatsen själv).
Varje formulär har en CSRF-token.

## Konsekvenser

- Ingen byggkedja för frontend att förvalta.
- En strikt CSP gör cross-site scripting mycket svårare.
- Mycket rika interaktioner skulle kräva mer skript. Inga sådana är planerade.
