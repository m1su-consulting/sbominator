# ADR 0013: Fyra roller som kan kombineras

**Status:** Antagen (beslutad av beställaren 2026-12-20). Ersätter rolldelen av
[ADR 0008](0008-identity-and-group-links.md).

## Sammanhang

Version 0.9 har två roller, owner och reporter, plus en admin-flagga. Licensbeslut (FR-60 till FR-66) fattas
oftast av arkitekter eller jurister, inte av säkerhetspersonalen som tillåter och blockerar beroenden. En enda
owner-roll kan inte skilja dem åt (01, Omfattning; FR-30).

## Beslut

Det finns fyra roller:

| Roll | Får |
| --- | --- |
| **security** | Tillåta och blockera beroenden, hantera namespace- och intervallregler, få säkerhetsnotiser |
| **license** | Godkänna och förbjuda licenser, globalt eller per projektsökväg, på licenssidan; få licensnotiser |
| **read** | Läsa allt, ändra inget |
| **admin** | Hantera användare, gruppkopplingar, API-nycklar och inställningar. Fattar inga beslut om att tillåta, blockera eller godkänna licenser |

- Varje gruppkoppling ger en roll. En användare får alla roller som hens grupper är kopplade till, så en användare
  i både security- och license-gruppen får göra båda.
- Alla inloggade användare kan läsa; read är rollen för den som inte behöver mer.
- Notiser går till de roller de gäller: händelser om beroenden och sårbarheter till security, licenshändelser till
  license, administrativa händelser till admin.
- Det inbyggda `root`-kontot har alla fyra rollerna.

## Migrering

- En databasmigrering gör om owner till security, reporter till read, och admin-flaggan till admin-rollen.
  Gruppkopplingar görs om på samma sätt.
- `owner` och `reporter` accepteras som gamla namn i gruppkopplingar, kommandoraden och API:et fram till 2.0, och
  loggas som föråldrade.
- Efter uppgraderingen har varje användare samma rättigheter som förut (FR-35). Uppgraderingstestet i CI
  kontrollerar det.

## Konsekvenser

- Licensbeslut kan ges till personer som inte är säkerhetspersonal, utan att de får besluta om beroenden.
- Rättigheter kontrolleras per roll, inte efter rang, så kod som frågade "owner eller bättre" måste fråga efter den
  specifika rollen.
- De gamla namnen ingår i stabilitetslöftet och kan bara tas bort i 2.0.
