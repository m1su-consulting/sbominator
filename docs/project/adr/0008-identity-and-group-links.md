# ADR 0008: Inloggning med OIDC, och roller från gruppkopplingar

**Status:** Antagen. Rolldelen ersatt av [0013](0013-combinable-roles.md).

## Sammanhang

Inloggning ska ske via Keycloak och AD (01, Identitet), och roller ska följa grupper (FR-31, FR-32).

## Beslut

Inloggning sker med OIDC (authorization code och PKCE). Administratörer kopplar en grupp till en roll, som i
GitLabs gruppkopplingar. Grupperna kommer från token, eller via synk från Keycloak eller LDAP. Administratör är en
separat flagga som inte ger rätt att besluta. Ett inbyggt `root`-konto kan alltid logga in, för uppsättning och
nödlägen.

## Konsekvenser

- Behörigheter hanteras där organisationen redan hanterar dem.
- En användare som lämnar en grupp förlorar rollen vid nästa synk, och sessionen avslutas.
- Root-kontot måste skyddas med ett starkt lösenord.
