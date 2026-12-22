# Single sign-on och gruppsynk

*English: [docs/en/sso.md](en/sso.md)*

SBOMinator loggar in användare med OpenID Connect och ger dem roller utifrån deras grupper. Det fungerar som
GitLabs gruppsynk för LDAP och OIDC:

* **Gruppkopplingar.** En administratör kopplar en grupp till en roll på sidan **Admin**, till exempel
  `sbominator-security` → security. En användare får alla roller från alla kopplingar som matchar hens grupper
  ([ADR 0013](project/adr/0013-combinable-roles.md)). Den som inte finns i någon kopplad grupp kan inte logga in
  med SSO.
* **Vid varje inloggning** sätts användarens roller på nytt utifrån grupperna.
* **Gruppsynk** (valfri, som GitLabs LDAP-gruppsynk varje timme) läser grupper direkt från Keycloak eller Active
  Directory. Den körs vid inloggning och varje timme i workern. Den uppdaterar roller och **spärrar** användare som
  lämnat alla kopplade grupper, eller som inaktiverats eller tagits bort i katalogen. En spärrad användares öppna
  session slutar fungera direkt. Spärren hävs när användaren åter finns i en kopplad grupp. Om katalogen inte går
  att nå ändras inget, och ingen spärras.

## Roller

| Roll | Får |
|------|-----|
| `security` | Tillåta och blockera paket, versioner och namespaces, och importera beslut. Får notiser om beroenden och sårbarheter. |
| `license` | Godkänna och förbjuda licenser, globalt eller per projekt. |
| `admin` | Hantera användare, gruppkopplingar, API-nycklar och inställningar. Fattar inga beslut. |
| `read` | Se och filtrera allt: beroenden, projekt och historik. Ändrar inget. |

Rollerna kan kombineras: den som finns i både security- och license-gruppen får göra båda. Alla inloggade kan läsa.
`owner` och `reporter`, namnen före 1.0, fungerar fortfarande som security och read fram till 2.0.

Inställningarna nedan visas som miljövariabler. De fungerar lika bra i konfigurationsfilen (`[oidc] issuer`,
`[ldap] url`, `[group_sync] source`, ...; se [config.example.toml](../config.example.toml)), och hemligheter som
`SBOMINATOR_OIDC_CLIENT_SECRET` och `SBOMINATOR_LDAP_BIND_PASSWORD` kan vara filer i `/run/secrets`.

## Root-kontot

Första starten skapar ett lokalt `root`-konto med alla roller, som i GitLab. Dess lösenord är
`SBOMINATOR_INITIAL_ROOT_PASSWORD`; utan den har root inget lösenord förrän du kör
`docker compose exec api python -m sbominator.cli set-password root` (ingen hemlighet skrivs någonsin till en logg).
Använd kontot för att logga in innan någon grupp är kopplad, och lägg till de första gruppkopplingarna. Root
behöver ingen grupp, kan inte inaktiveras, och kan logga in med sitt lösenord även när
`SBOMINATOR_LOCAL_LOGIN=false` (via **Sign in as root** på inloggningssidan, eller direkt på adressen
`/login/local`). Sätt `SBOMINATOR_ROOT_LOGIN=false`
för att stänga ute även root. Glömt lösenordet: `python -m sbominator.cli set-password root`.

## Inloggning med OIDC

Registrera SBOMinator som en konfidentiell klient (authorization code flow) med den här omdirigerings-URI:n:
`https://<din värd>/login/oidc/callback`. Registrera också `https://<din värd>/login?signed_out=1` som
*post logout redirect URI*. När någon loggar ut ur SBOMinator loggas den då ut hos leverantören också, så att nästa
inloggning med SSO frågar vem man är (stäng av med `SBOMINATOR_OIDC_LOGOUT=false`).

```
SBOMINATOR_OIDC_ISSUER=https://sso.example.com/realms/acme
SBOMINATOR_OIDC_CLIENT_ID=sbominator
SBOMINATOR_OIDC_CLIENT_SECRET=...
# Medlemmar i dessa grupper är administratörer även utan koppling: vägen in i en ny installation.
SBOMINATOR_SSO_ADMIN_GROUPS=sbominator-admins
# När SSO fungerar, stäng av lösenordsinloggning (lokala konton slutar fungera):
# SBOMINATOR_LOCAL_LOGIN=false
```

| Variabel | Standard | |
|----------|----------|---|
| `SBOMINATOR_OIDC_ISSUER` | tom | Slår på SSO. Måste exakt matcha leverantörens `issuer`. |
| `SBOMINATOR_OIDC_CLIENT_ID` / `_CLIENT_SECRET` | tom | |
| `SBOMINATOR_OIDC_SCOPES` | `openid profile email` | Lägg till ett scope om din leverantör bara skickar grupper med det. |
| `SBOMINATOR_OIDC_USERNAME_CLAIM` | `preferred_username` | |
| `SBOMINATOR_OIDC_GROUPS_CLAIM` | `groups` | Var grupperna finns i ID-token. |
| `SBOMINATOR_SSO_ADMIN_GROUPS` | tom | Kommaseparerade grupper vars medlemmar alltid är administratörer. |
| `SBOMINATOR_OIDC_BUTTON_LABEL` | `Sign in with SSO` | |
| `SBOMINATOR_SSO_AUTO_REDIRECT` | `false` | `true`: inloggningen går direkt till SSO utan SBOMinators inloggningssida. Användarnamn och lösenord (root) finns på `/login/local`. Se [Direkt till SSO](#direkt-till-sso-och-kerberos-med-smartkort). |
| `SBOMINATOR_OIDC_REDIRECT_URI` | från anropet | Sätt den om en proxy döljer det riktiga värdnamnet. |
| `SBOMINATOR_OIDC_LOGOUT` | `true` | Utloggning ur SBOMinator loggar ut hos leverantören också (OIDC RP-initiated logout). |
| `SBOMINATOR_LOCAL_LOGIN` | `true` | Inloggning med användarnamn och lösenord. |
| `SBOMINATOR_ROOT_LOGIN` | `true` | Root får logga in med sitt lösenord även när lokal inloggning är avstängd. |
| `SBOMINATOR_INITIAL_ROOT_PASSWORD` | tom | Roots lösenord vid första starten; tom lämnar root utan lösenord tills `set-password root`. |
| `SBOMINATOR_GROUP_SYNC` | tom | `keycloak` eller `ldap`. Tom använder bara grupperna i token. |
| `SBOMINATOR_GROUP_SYNC_INTERVAL_MINUTES` | 60 | |

ID-token verifieras innan något i den används: signatur (leverantörens JWKS, bara RSA/ECDSA), issuer, audience,
giltighetstid och nonce. Flödet använder PKCE. En SSO-identitet kopplas aldrig till ett befintligt lokalt konto med
samma användarnamn.

## Direkt till SSO, och Kerberos med smartkort

Med `SBOMINATOR_SSO_AUTO_REDIRECT=true` (`[sso] auto_redirect = true` i config.toml) visas inte SBOMinators
inloggningssida. Den som inte är inloggad skickas direkt till SSO och sedan tillbaka till sidan hen ville till.

- **Root och andra lokala konton** loggar in med användarnamn och lösenord på `https://<din värd>/login/local`.
  Det är vägen in om SSO inte fungerar. Med `SBOMINATOR_LOCAL_LOGIN=false` kan bara root logga in där.
- **Utloggning** visar inloggningssidan med texten *You are signed out*, i stället för att logga in igen direkt.
- Inställningen kräver att SSO är påslaget, annars startar SBOMinator inte.

**Utan att någonsin se ett inloggningsformulär.** När användarna loggar in på sina Windows-datorer med smartkort
(till exempel EFOS) eller lösenord får de en Kerberos-biljett från AD. Keycloak kan ta emot den biljetten, så att
SSO-steget sker utan att något visas:

1. I AD: skapa ett tjänstekonto för Keycloak med SPN:et `HTTP/<keycloaks värdnamn>` och en keytab för det
   (`ktpass`).
2. I Keycloak, under **User federation**, i LDAP-leverantören mot AD: slå på **Allow Kerberos authentication** och
   ange Kerberos-realmen, `HTTP/<keycloaks värdnamn>@<REALM>` och sökvägen till keytaben.
3. I webbläsarna: lägg Keycloaks adress i zonen *Lokalt intranät*, eller i grupprincipen `AuthServerAllowlist` för
   Edge och Chrome, så att webbläsaren skickar biljetten.
4. I SBOMinator: `SBOMINATOR_SSO_AUTO_REDIRECT=true`.

Den som öppnar SBOMinator hamnar då inloggad med sina AD-grupper, efter en snabb omdirigering via Keycloak. Utan
biljett (en dator utanför domänen) visar Keycloak sitt vanliga inloggningsformulär. Microsoft Entra ID och ADFS gör
samma sak med *Seamless SSO* respektive *Windows-integrerad autentisering*.

## Keycloak

1. Skapa en klient `sbominator`: client authentication på, standard flow på, valid redirect URI
   `https://<värd>/login/oidc/callback`, valid post logout redirect URI `https://<värd>/login?signed_out=1`.
2. Lägg grupperna i token: **Client scopes → sbominator-dedicated → Add mapper → Group Membership**, token claim
   name `groups`. Med "Full group path" påslaget kopplas grupper via sökväg (`/security/owners`). En koppling kan i
   båda fallen också använda det enkla gruppnamnet. Medlemmar i undergrupper räknas som medlemmar i föräldergruppen.
3. För gruppsynk, slå på **Service accounts** för klienten. Under **Service account roles**, ge den
   `realm-management` → `view-users` och `query-groups`. Sätt sedan:

   ```
   SBOMINATOR_GROUP_SYNC=keycloak
   # räknas ut från issuer; sätt den om Keycloaks admin-API finns någon annanstans
   # SBOMINATOR_KEYCLOAK_ADMIN_URL=https://sso.example.com/admin/realms/acme
   ```

**Keycloak framför Active Directory.** Med AD anslutet som en User Federation-leverantör (LDAP) och en
*group-ldap-mapper* syns AD-grupper som Keycloak-grupper. Allt ovan fungerar då med AD-grupper, och Keycloaks egen
synk håller dem aktuella.

## Active Directory (LDAP)

Använd detta när användare loggar in via en leverantör som inte kan skicka grupper, eller när SBOMinator ska fråga
AD direkt. Nästlade grupper följs (`LDAP_MATCHING_RULE_IN_CHAIN`) inom `SBOMINATOR_LDAP_GROUP_BASE`, och konton som
är inaktiverade i AD (`userAccountControl`) spärras. Koppla grupper via deras CN, som `SBOM Owners`.

```
SBOMINATOR_GROUP_SYNC=ldap
SBOMINATOR_LDAP_URL=ldaps://dc1.corp.example:636
SBOMINATOR_LDAP_BIND_DN=CN=svc-sbominator,OU=Service,DC=corp,DC=example
SBOMINATOR_LDAP_BIND_PASSWORD=...
SBOMINATOR_LDAP_USER_BASE=OU=Users,DC=corp,DC=example
SBOMINATOR_LDAP_GROUP_BASE=OU=Groups,DC=corp,DC=example
# SSO-användarnamnet måste vara lika med detta attribut (sätt t.ex. username claim så att det matchar):
SBOMINATOR_LDAP_USERNAME_ATTRIBUTE=sAMAccountName   # eller userPrincipalName
SBOMINATOR_LDAP_CA_BUNDLE=/etc/ssl/corp-ca.pem
```

`SBOMINATOR_LDAP_CA_BUNDLE` behövs bara om domänkontrollanternas CA inte redan finns i `SBOMINATOR_CA_BUNDLE` (se
installationsguiden, del 4), som även täcker Keycloak och alla andra anslutningar. URL:ens värdnamn måste finnas på
domänkontrollantens certifikat (t.ex. `dc1.corp.example`, inte `dc1`). Vanlig `ldap://` fungerar bara med
`SBOMINATOR_LDAP_START_TLS=true`, eftersom AD vägrar simple bind utan TLS.

| Variabel | Standard | |
|----------|----------|---|
| `SBOMINATOR_LDAP_URL` | tom | `ldaps://` (rekommenderas) eller `ldap://` med `SBOMINATOR_LDAP_START_TLS=true`. |
| `SBOMINATOR_LDAP_BIND_DN` / `_BIND_PASSWORD` | tom | Ett tjänstekonto med bara läsrättighet. |
| `SBOMINATOR_LDAP_USER_BASE` | tom | Där användare söks. |
| `SBOMINATOR_LDAP_GROUP_BASE` | tom | Bara grupper här räknas, även nästlade. |
| `SBOMINATOR_LDAP_USERNAME_ATTRIBUTE` | `sAMAccountName` | |
| `SBOMINATOR_LDAP_USER_FILTER` | `(objectClass=person)` | |
| `SBOMINATOR_LDAP_ACTIVE_DIRECTORY` | `true` | Nästlade grupper och inaktiverade konton. Med `false` läses `memberOf` som det är (OpenLDAP med memberof-overlay). |
| `SBOMINATOR_LDAP_START_TLS` | `false` | |
| `SBOMINATOR_LDAP_CA_BUNDLE` | tom | PEM-fil med domänkontrollanternas CA. |

## Microsoft Entra ID

Issuer `https://login.microsoftonline.com/<tenant id>/v2.0`. Under **Token configuration → Add groups claim**,
välj säkerhetsgrupper. Entra ID skickar gruppernas **object id**, så koppla de id:na (de visas på gruppens
översiktssida). Den som är med i fler än 200 grupper får inget groups-claim alls. Undvik det genom att begränsa
claimet till "Groups assigned to the application" och tilldela SBOMinator-grupperna till appen.

## En användare som skapats om i Keycloak eller AD

SBOMinator känner igen en SSO-användare på dess id hos leverantören (OIDC:s `sub`), inte på namnet. Tas en
användare bort och skapas om i Keycloak eller AD får den ett nytt id, och inloggningen nekas med "An account named
… exists from an earlier single sign-on". Så kan ingen ta över ett konto bara genom att få samma användarnamn.

Är det samma person: klicka **Reset SSO link** på användaren under **Admin → Users**. Nästa inloggning med
användarnamnet kopplas då till kontot, som behåller sin historik. Båda stegen hamnar i granskningsloggen.

## Köra en synk för hand

```
python -m sbominator.cli group-sync
```

Eller använd **Sync now** på sidan Admin. Varje ändring (roll, administratörsrättigheter, spärrad, spärr hävd)
skrivs till historiken.
