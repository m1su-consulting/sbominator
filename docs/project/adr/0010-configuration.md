# ADR 0010: Konfiguration via miljö, hemlighetsfiler och en valfri fil

**Status:** Antagen

## Sammanhang

Samma avbildning körs under Docker Compose och Kubernetes, som skickar in inställningar på olika sätt (NFR-7,
NFR-11).

## Beslut

Varje inställning läses, i fallande företräde, från: en miljövariabel, en fil i `/run/secrets`,
`/etc/sbominator/config.toml` och det inbyggda standardvärdet. En tom miljövariabel räknas som ej satt.

## Konsekvenser

- Kubernetes Secrets och Docker secrets fungerar utan extra kod.
- Långa inställningar (SSO, LDAP) passar bättre i en fil.
- Inställningarnas namn är en del av stabilitetslöftet ([stability.md](../../stability.md)).
