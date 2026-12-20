# SBOMinator – Beställning

| | |
| --- | --- |
| Steg | 1 av 9 (beställare) |
| Status | Godkänd av beställaren 2026-12-20 (roller och licenser reviderade samma dag) |
| Ägare | M1SU Consulting (Mikael) |
| Nästa | [02 – Kravspecifikation](02-requirements.md) |

*English: [docs/en/project/01-order.md](../en/project/01-order.md)*

## Bakgrund och problem

Våra byggen drar in hundratals beroenden, från tredje part och egenutvecklade, utan att säkerhetsfunktionen har
en samlad bild eller ett sätt att stoppa dem. Byggena tar redan fram SBOM-filer (CycloneDX), men ingen använder
dem.

När en allvarlig sårbarhet blir känd, som Log4Shell, finns i dag inget snabbt sätt att se var komponenten används
eller att stoppa den i alla byggen på en gång.

## Mål och förväntad nytta

Vi beställer ett system där säkerhetspersonalen centralt bestämmer vilka beroenden som får användas, och där varje
bygge automatiskt får ett svar.

- **Central styrning.** Säkerhetspersonalen kan tillåta eller blockera ett paket, ett helt namespace eller vissa
  versioner, och beslutet gäller direkt i alla byggen.
- **Inget stopp för det nya.** Ett beroende som ingen har beslutat om släpps igenom, men markeras tydligt som nytt
  och overifierat.
- **Snabbt svar.** Svaret till bygget är så snabbt att det inte märks i pipelinen.
- **Synliga sårbarheter.** Kända sårbarheter och deras allvarlighetsgrad visas. Blockering på sårbarheter görs i
  byggsystemet.
- **Licenser.** Beroendenas licenser visas. Blockering på licens kan slås på av den som inte redan gör det i sitt
  byggsystem, men är avstängd som standard.
- **Spårbarhet.** Det går att se vilka beroenden ett projekt hade vid ett visst bygge, och vad som har ändrats
  sedan dess.

Nyttan är att okända beroenden upptäcks direkt, och att en farlig komponent kan stoppas i alla byggen inom några
minuter. Det ger också underlag vid revisioner och incidenter.

## Omfattning

**Ingår:**

- Ta emot SBOM-filer från byggen via ett API och ge ett svar (verdict) per bygge.
- Ett kontrollanrop som ger svaret men inte sparar något, så att utvecklare kan prova lokalt.
- Ett register över alla beroenden. Nya beroenden registreras automatiskt.
- Ett webbgränssnitt för att se, filtrera och besluta per projekt, paket, namespace och version.
- Fyra roller som kan kombineras: security (beslutar om beroenden), license (beslutar om licenser), read (läser)
  och admin (driver systemet). En användare i flera grupper får alla sina roller.
- Inloggning med företagets identitet (SSO), med roller från grupper.
- Notiser om nya beroenden, blockerade byggen och nya sårbarheter till security-rollen, och om licenser som inte
  är godkända till license-rollen.
- Sårbarhetsdata som fungerar även utan internet, via ett internt repository.
- Historik per inskickad SBOM.
- Licensinformation per beroende, och en licenspolicy på en egen sida där godkända licenser väljs för alla
  projekt eller per projekt. Den kan slås på och är avstängd som standard.
- Installation och uppgradering i vår egen miljö, både på en enskild server och i Kubernetes.

**Ingår inte i denna beställning:**

- Att ta fram SBOM-filer. Det gör byggverktygen.

## Intressenter och roller

| Intressent | Roll i systemet | Behov |
| --- | --- | --- |
| Beställare (M1SU Consulting, Mikael) | – | Godkänner krav, arkitektur och leverans. Den enda som godkänner ändringar i huvudgrenen. |
| Säkerhetspersonal | security | Tillåta och blockera beroenden; få notiser om nya beroenden och sårbarheter. |
| Arkitekter (eller jurister) | license | Godkänna licenser för alla projekt eller per projekt; få notiser om licenser som inte är godkända. |
| Utvecklingsteam och förvaltning | read | Se status för sina projekt och beroenden, filtrera per projekt. |
| Systemadministratör | admin | Användare, gruppkopplingar, API-nycklar och inställningar. Fattar inga beslut om beroenden eller licenser. |
| Byggsystem (CI) | API-klient | Skicka en SBOM och få ett snabbt svar. |
| Drift | – | Installera, uppgradera, säkerhetskopiera och övervaka. |

## Ramar

- **Miljö:** systemet ska köras i vår egen miljö, både i vårt Kubernetes-kluster och på en enskild Linuxserver,
  på både x86- och ARM-servrar.
- **Utan internet:** systemet ska fungera helt utan internetåtkomst. Sårbarhetsdata ska då komma via vårt interna
  Nexus- eller Artifactory-repository.
- **Identitet:** inloggning sker via våra befintliga identitetstjänster (Keycloak och AD), och behörighet styrs av
  grupper där.
- **Förvaltningsbarhet:** tekniken ska vara etablerad och gå att förvalta med vanlig kompetens. Nya versioner ska
  kunna installeras utan dataförlust.
- **Användbarhet:** gränssnittet ska vara enkelt men snyggt.
- **Öppen källkod:** publik på GitHub under licensen Apache-2.0, med M1SU Consulting som upphovsman.
- **Dokumentation:** installation, uppgradering och drift beskrivs för båda miljöerna, Kubernetes och en enskild
  Linuxserver. Dokumentationen är på svenska, med en engelsk kopia.
- **Ändringar:** sker via pull requests, och bara beställaren godkänner att de slås ihop.

Arkitekterna väljer programspråk, databas och hur systemet paketeras och installeras, i steg 3 och 4, inom dessa
ramar.

## Leveranser

Arbetet sker i nio steg. Varje steg levererar ett dokument som beställaren godkänner innan nästa steg börjar.
Statusen gäller dokumentationen; själva systemet finns redan i version 0.9.4.

| Steg | Roll | Leverans | Status |
| --- | --- | --- | --- |
| 1 | Beställare | Beställning (detta dokument) | Godkänd |
| 2 | Kravställare | Kravspecifikation med acceptanskriterier | Godkänd |
| 3 | IT-arkitekt | Lösningsarkitektur och säkerhetsanalys | Godkänd |
| 4 | Mjukvaruarkitekt | Systemarkitektur, beslutsposter (ADR) och API-specifikation | Godkänd |
| 5 | Utveckling och test | Testplan spårad mot kraven, säkerhetsgranskning och lasttest | Godkänd |
| 6 | Dokumentationsspecialist | Användarhandbok, administratörshandbok, installation och release notes | Godkänd |
| 7 | Senior utvecklare | Kodgranskning mot krav och arkitektur, med rättningar för prestanda och förvaltningsbarhet | Godkänd |
| 8 | Drift och förvaltning | Överlämning till drift (förvaltningsplanen hör till utvecklingen, beställaren 2026-12-20) | Godkänd |
| 9 | Beställare | Acceptans mot kraven, därefter version 1.0.0 | Ej påbörjad |

Steg 2–8 tas ett i taget, i den takt beställaren hinner granska. Version 1.0.0 släpps när acceptansen är godkänd.

## Öppna frågor till beställaren

Besvarade i kravspecifikationen (steg 2), avsnitt 1.

- Hur snabbt måste svaret till bygget vara?
- Hur många byggen per dag, projekt och beroenden måste systemet klara de kommande åren?
- Vilken tillgänglighet behövs, och vad händer med byggena om systemet ligger nere: släpps de igenom eller stoppas?
- Vilka behov finns för säkerhetskopiering och återläsning: hur mycket data får gå förlorad, och hur snabbt måste
  systemet vara uppe igen?
- Vilka SBOM-format måste stödjas: bara CycloneDX, eller även SPDX?
- Vem tar över förvaltningen efter version 1.0.0?
