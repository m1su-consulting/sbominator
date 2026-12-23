# Användarhandbok

*English: [docs/en/user-guide.md](en/user-guide.md)*

För dem som använder SBOMinator i vardagen: säkerhetspersonal som tillåter och blockerar beroenden, licensgranskare
som godkänner licenser, och alla som bara läser. Installation och drift finns i [install.md](install.md);
hantering av användare, nycklar och inställningar finns i [administratörshandboken](admin-guide.md).

> Rollerna är **security**, **license**, **read** och **admin**, och de kan kombineras. Före 1.0 hette security
> `owner` och read `reporter`. Avsnitt märkta *1.0* beskriver funktioner som kommer med version 1.0.0.
> Gränssnittet är på engelska, så knappar och sidor anges med sina engelska namn.

## 1. Vad SBOMinator gör

Varje bygge skickar en lista över sina beroenden, en SBOM, till SBOMinator och får ett svar tillbaka: **allowed**
eller **blocked**. Du bestämmer vad som är tillåtet. Allt du inte har beslutat om släpps igenom, men visas som
**unverified** och markeras som **new**, så att du ser vad som kommit in och kan besluta i din egen takt.

Ett beroende identifieras av sin *purl*, till exempel `pkg:npm/lodash@4.17.21` eller
`pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1`. Gränssnittet visar namnen utan prefixet `pkg:`.

## 2. Logga in

Öppna SBOMinator i en webbläsare. Med single sign-on, välj **Sign in with SSO** och logga in som du gör på andra
ställen i organisationen. Vad du får göra beror på dina grupper. Om du får veta att du saknar behörighet, be en
administratör koppla en av dina grupper till en roll.

Lokala konton loggar in med formuläret för användarnamn och lösenord. Byt lösenord under **Account**.

| Roll | Får |
| --- | --- |
| read | Se allt: beroenden, projekt, regler, historik |
| security | Dessutom tillåta och blockera beroenden, och få säkerhetsnotiser |
| license | Dessutom godkänna licenser, och få licensnotiser |
| admin | Hantera användare, nycklar och inställningar; se [administratörshandboken](admin-guide.md) |

En person kan ha flera roller, till exempel både security och license.

## 3. Sidorna

| Sida | Vad den visar |
| --- | --- |
| **Overview** | De senaste ogranskade beroendena, projekt som använder blockerade beroenden, kända sårbarheter som används och de senaste SBOM:erna |
| **Dependencies** | Alla paket, med typ, status, om de är nya och var de kommer ifrån. Filtrera på beroendets sökväg från början (`org`, sedan `org.spring`), licens från början av namnet (`apache`, `gpl`), med förslag medan du skriver, och på typ, status, ursprung och *new*, eller sök fritt (från början av ett ord) i rutan längst till höger; listan uppdateras medan du skriver. *Open in Dependencies* på ett projekts sida visar bara det projektets paket |
| **Namespaces** | Ett träd per ekosystem (maven-grupper, npm-scopes, Go-sökvägar) med antal nya och blockerade paket på varje nivå |
| **Rules** | Alla regler på ett ställe: namespace-regler, paketbeslut och versionsregler, och ett formulär för att lägga till en |
| **Projects** | Alla projekt som skickat en SBOM, deras aktuella beroenden och deras SBOM-historik |
| **History** | Varje beslut och administrativ ändring: vem, när och varför |
| **Licences** | Licenser som används, vilka projekt och paket som använder dem, licensreglerna och vilka projekt policyn blockerar (eller skulle blockera) |

![Dependencies: alla paket med typ, licens och status, filter och markering för beslut om flera på en gång](images/packages.png)

## 4. Besluta om beroenden (security)

### Vad som kan beslutas

- Ett **paket** (`npm lodash`): gäller alla versioner.
- En **version** (`lodash 4.17.20`): går före paketets beslut för just den versionen.
- Ett **versionsintervall** (`<2.17.1`, eller `>=2.0.0|<2.17.1`): alla versioner i intervallet. Versioner jämförs
  så som varje ekosystem ordnar dem.
- Ett **namespace** (`org.springframework`, `@acme`): allt under det, även paket som aldrig setts.
  `org.springframework` täcker `org.springframework.boot` men inte `org.springframeworkx`.

När flera regler gäller vinner den mest specifika: exakt version, sedan versionsintervall (ett blockerande
intervall vinner över ett tillåtande), sedan paketet, sedan det mest specifika namespacet. Varje svar till ett
bygge säger vilken regel som avgjorde, så att en utvecklare kan se varför ett bygge stoppades.

Varje beslut kräver ett **skäl**: att blockera, tillåta eller häva, att lägga till eller ta bort en regel, ett
undantag för en sårbarhet och en import av beslut. Utan skäl sparas ingenting. Skälet står i **History** tillsammans
med vem som gjorde ändringen och när, och skälet till ett blockerat paket visas också i svaret till bygget.

### Granska det som är nytt

1. På **Overview**, öppna *Newest unreviewed*, eller kryssa i *new* på **Dependencies**.
2. Öppna ett paket för att se dess versioner, kända sårbarheter, projekten som använder det och dess historik.
3. Välj **Approve** eller **Block**, med ett skäl. Skälet visas för alla och i byggens resultat.

För att besluta om många på en gång, kryssa i dem i listan på **Dependencies** och välj **Allow selected** eller
**Block selected**.

### Blockera en version som används

Kolumnen **Versions in use** på **Dependencies** visar de versioner som projekten använder just nu, nyaste först,
med antalet projekt efter varje version. En blockerad version är röd, och en version med kända sårbarheter har en
orange kant. Klicka på versionerna för att fälla ut dem: varje version visas med status, sårbarheter och projekten
som använder den, och med **Block this version** (eller **Unblock**) direkt i listan. Skälet i fältet ovanför
listan sparas med beslutet. På paketets sida visar kolumnen **Used in** samma sak för alla versioner, och de som
inget projekt använder längre ligger sist och nedtonade.

Är en version blockerad fast paketet inte är det (en versionsregel, ett intervall eller en sårbarhet) står det
**1 version blocked** under paketets status och på namnrymdens rad. Namnrymdens rad visar också regeln som gäller
för den, även när regeln ligger högre upp (till exempel *rule on org.apache*).

![Dependencies: versionerna av log4j-api utfällda, med projekten som använder dem och knappen Block this version](images/packages-versions.png)

![Ett paket: beslutet, ett blockerat versionsintervall, projekten som använder det och versionerna med licens och sårbarheter](images/package.png)

### Lägga till en regel innan ett paket har setts

På **Rules**, under *Block or allow*:

1. Välj typ (maven, npm, pypi, ...) och om det gäller ett namespace eller ett paket.
2. Börja skriva namnet. SBOMinator föreslår namespaces och paket som redan finns.
3. Ange versioner om du vill, till exempel `<2.17.1`. Lämna tomt för alla versioner.
4. Skriv ett skäl, och välj **Block** eller **Allow**.

Regler tas bort på samma sida. På en paketsida kan du också lägga till versionsintervall och tillåta eller
blockera en enskild version.

**Från Dependencies.** Länken **Block or allow…** på en namnrymd, ett paket eller (bland de utfällda versionerna,
som **Range…**) en version öppnar formuläret ovan redan ifyllt. När du klickar **Block** eller **Allow** kommer du
tillbaka till listan med samma filter.

**Blockera en namnrymd men släppa in vissa versioner av ett paket.** Blockera namnrymden, till exempel
`org.apache.logging.log4j`. Tillåt sedan paketet med versionerna ifyllda, till exempel
`org.apache.logging.log4j/log4j-api` och `>=2.17.1`. De versionerna går igenom, andra versioner av paketet och
alla andra paket i namnrymden förblir blockerade. Lämna versionerna tomma för att släppa in alla versioner av
paketet.

![Rules: formuläret för att blockera eller tillåta, namespace-regler och paketbeslut](images/rules.png)

### Egen kod

Markera din organisations egna namespaces som egna på sidan **Namespaces** (**Mark … as in-house**). Egna paket
visas inte som nya, och filtret för ursprung skiljer dem från paket från tredje part.

## 5. Sårbarheter

Kända sårbarheter från OSV visas på varje version, med allvarlighetsgrad och CVSS-poäng, och sammanfattas på
**Overview**. Som standard visas de bara: SBOMinator stoppar inga byggen på grund av dem. En administratör kan slå
på blockering från en viss allvarlighetsgrad eller CVSS-poäng.

När blockeringen är på kan security-rollen **godkänna en enskild sårbarhet** under *Accepted vulnerabilities* på
paketsidan, för en version eller alla versioner av paketet. Man väljer sårbarheten och anger ett skäl, och kan välja
ett slutdatum. Sårbarheten blockerar då inte, men andra sårbarheter i samma version blockerar som vanligt, och
dagen efter slutdatumet blockerar den igen. En godkänd sårbarhet visas överstruken, och i API-svaret har den
`accepted` med skälet. Att i stället tillåta hela versionen med en versionsregel gäller även sårbarheter som hittas
senare, så ett undantag för sårbarheten är oftast bättre.

## 6. Licenser (license-rollen)

Licenser läses från varje SBOM och sparas som beroenden, oavsett om licenspolicyn är på eller inte.

- På **Licences** finns varje licens som används, med antal paket och projekt. Klicka på en licens för att se alla
  projekt som använder den i sin senaste SBOM, med paketen och en länk till SBOM:en, och alla paket som har en
  version under den. Listan på **Dependencies** kan filtreras på licens, och paketsidan visar licensen per version.
- En SBOM i projektets historik visar licensen per beroende och vilka licenser som kom in i projektet med den.
- Licenser skrivs som SPDX-id (`MIT`, `Apache-2.0`). Vanliga namn som "Apache License, Version 2.0" översätts.
- Ett beroende utan licens, eller med en licens som inte går att läsa, får licensen `unknown`.

**Licenspolicyn** är avstängd som standard. Titta på översikten på **Licences** innan den slås på: varje licens som
används, hur många paket och projekt som använder den, och vilka byggen som skulle blockeras.

![Licences: med policyn avstängd visas vilka projekt som skulle blockeras, och varje licens som används](images/licenses.png)

Med policyn på fungerar licenser tvärtom mot beroenden:

- **En licens är godkänd först när någon har godkänt den.** En licens som ingen har godkänt stoppar bygget.
- Godkänn en licens **för alla projekt**, eller **för en projektsökväg** och allt under den (`acme/tools/` täcker
  `acme/tools/cli`). Den mest specifika regeln vinner, så en licens som är godkänd för alla kan dras tillbaka för
  en sökväg.
- Godkänn på **Licences** under *Approve a licence*: licens, projektsökväg (tom för alla projekt) och en anteckning,
  till exempel avtalets ärendenummer. *Not approved here* tar tillbaka ett godkännande för en sökväg. En regel tas
  bort med **Remove**.
- Varje licens i ett uttryck bedöms för sig. `MIT OR GPL-3.0` går igenom bara om båda är godkända.
- `unknown` godkänns som vilken licens som helst.
- Inget beslut om beroenden går före policyn: ett tillåtet paket med en licens som inte är godkänd blockeras ändå.
  Har juristerna gjort ett särskilt avtal, godkänn licensen för de projekt avtalet gäller.

## 7. Projekt och historik

Ett **projekt** är sökvägen ett bygge skickar med sin SBOM, till exempel `acme/payments/api`. Projektsidan visar
beroendena i den senaste SBOM:en, filtrerbara som listan på Dependencies, och SBOM-historiken: varje SBOM med gren,
commit och en länk till pipelinen. Öppna en för att se beroendena vid tillfället och vad som ändrats sedan SBOM:en
före den på samma gren.

**History** listar varje beslut och administrativ ändring med vem, när och skälet.

![Ett projekt: beroendena i den senaste SBOM:en med status och sårbarheter](images/project.png)

![En SBOM i historiken: vad som ändrats sedan föregående SBOM på samma gren, och beroendena vid tillfället](images/submission.png)

## 8. Notiser

Säkerhetspersonalen får veta om nya beroenden, projekt som blir blockerade, nya sårbarheter och beslut;
licensgranskarna om licensbeslut och om projekt som börjar använda en licens som inte är godkänd för dem. Notiserna går till de kanaler en administratör har satt upp (Slack,
Teams, e-post eller webhook). Du kan också få dem själv via e-post: under **Account**, *Email notifications*.
Read-rollen får inga notiser.

## 9. Kontrollera från din egen dator

Utvecklare kan kontrollera ett projekts beroenden innan de pushar, utan API-nyckel:

```sh
curl -s -X POST --data-binary @bom.json "https://sbominator.example.com/api/v1/check?project=acme/payments/api" | jq
```

Svaret listar varje beroende med status, skäl och licens, och inget sparas. `project` är valfritt och behövs bara
för att projektets licensregler ska gälla. [README](../README.md#api) visar varje
API-anrop, och hur SBOMinator anropas från GitHub Actions, GitLab CI och Jenkins.
