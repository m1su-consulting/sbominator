# ADR 0009: API-nycklar sparade som SHA-256-hashar

**Status:** Antagen

## Sammanhang

Varje API-anrop måste hitta sin nyckel snabbt (NFR-1). Nycklarna får inte gå att läsa ur databasen (NFR-11).

## Beslut

Nycklarna genereras med 256 bitars slump (`secrets.token_urlsafe(32)`), visas en gång, och bara deras SHA-256-hash
sparas. CodeQL:s varning om detta markeras som accepterad i `.github/codeql/accepted-alerts.toml`.

## Konsekvenser

- En uppslagning är en indexerad fråga.
- En långsam lösenordshash (bcrypt, Argon2) skyddar lösenord som går att gissa. Dessa nycklar går inte att gissa,
  så den skulle bara kosta tid vid varje anrop.
- Användarnas lösenord hashas med bcrypt, som vanligt.
