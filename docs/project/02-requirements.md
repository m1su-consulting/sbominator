# SBOMinator – Kravspecifikation

| | |
| --- | --- |
| Steg | 2 av 9 (kravställare) |
| Status | Godkänd av beställaren 2026-12-20 |
| Bygger på | [01 – Beställning](01-order.md) |
| Nästa | [03 – Lösningsarkitektur och säkerhetsanalys](03-solution-architecture.md) |

*English: [docs/en/project/02-requirements.md](../en/project/02-requirements.md)*

Specifikationen gör om beställningen till krav som går att testa. Varje krav har ett ID, en prioritet, ett
acceptanskriterium och sin status i version 0.9.4, så att det som återstår syns.

- **Prioritet:** *Ska* behövs för version 1.0.0. *Bör* önskas till 1.0.0 men stoppar inte releasen.
  *Senare* kommer efter 1.0.0, som ett önskemål.
- **Status i 0.9.4:** *Uppfyllt*, *Delvis* eller *Ej uppfyllt*. Testplanen (steg 5) kopplar varje krav till de
  tester som visar det.

## 1. Svar på beställningens öppna frågor

Beställaren svarade 2026-12-20. Där beställaren bad om hjälp föreslog kravställaren ett svar, med motivering under
tabellen.

| Fråga | Svar | Används i |
| --- | --- | --- |
| Hur snabbt måste svaret vara? | p99 under 500 ms per SBOM med 300 beroenden, vid 100 SBOM:er per sekund. | NFR-1, NFR-2 |
| Volymer de kommande åren? | Okänt. Systemet dimensioneras för ett designmål (nedan), och dess gränser mäts och publiceras, så att varje organisation kan dimensionera sin egen installation. | NFR-3 |
| Vad händer med byggena när systemet ligger nere? | **Byggena släpps igenom.** Ett bygge som inte når systemet släpps igenom, och pipeline-loggen säger det. | NFR-5, NFR-6 |
| Säkerhetskopiering och återläsning? | Högst 24 timmars beslut får gå förlorade (RPO), och systemet är uppe igen inom 4 timmar (RTO). Säkerhetskopior tas varje natt och sparas i 30 dagar. | NFR-12 |
| SBOM-format? | Både CycloneDX och SPDX. | FR-1 |
| Vem äger och förvaltar? | Beställaren (M1SU Consulting) äger projektet, som är öppen källkod. Vem som helst får ta koden och bygga vidare under Apache-2.0. Önskemål om funktioner skickas som ärenden (issues) på GitHub. | NFR-19 |
| Språk i dokumentationen? | Svenska, med en engelsk kopia av varje dokument under `docs/en/` (ändrat av beställaren 2026-12-20). Gränssnitt, kod och commit-meddelanden förblir på engelska. | Alla |

**Designmål för volymer.** 2 000 projekt, 50 000 paket, 500 000 versioner och 20 000 SBOM:er per dag. Det
motsvarar en stor organisation med många byggen per dag; en mindre ryms med god marginal. Lasttestet körs mot en
databas av den storleken, och resultaten förs in i installationsguiden som en dimensioneringstabell.

**Varför RPO 24 timmar och RTO 4 timmar.** Eftersom byggena släpps igenom när systemet ligger nere stoppar ett
avbrott ingen; nya beroenden kontrolleras bara inte under en tid. Beslut ändras långsamt, ett fåtal per dag, så att
förlora ett dygn innebär att göra om några beslut, vilket granskningsloggen i den återlästa kopian och de skickade
notiserna hjälper till med. Registret och historiken byggs upp igen av sig själva när byggena skickar sina SBOM:er.
En nattlig säkerhetskopia av databasen täcker därför behovet, och fyra timmar räcker för att läsa tillbaka den på
en ny server eller i klustret.

## 2. Användare och användningsfall

| ID | Aktör | Användningsfall |
| --- | --- | --- |
| UC-1 | Byggsystem | Skickar byggets SBOM och får allowed eller blocked, med skälet per beroende. |
| UC-2 | Utvecklare | Kontrollerar en SBOM från sin egen dator utan att något sparas. |
| UC-3 | security | Ser nya och overifierade beroenden, och tillåter eller blockerar dem. |
| UC-4 | security | Blockerar ett helt namespace, eller ett versionsintervall, i förväg. |
| UC-5 | security | När en sårbarhet blir känd: hittar projekten som använder komponenten och blockerar den. |
| UC-6 | security | Får notiser om nya beroenden, blockerade byggen och nya sårbarheter. |
| UC-6a | license | Godkänner licenser för alla projekt eller per projekt, och får notiser om licenser som inte är godkända. |
| UC-7 | read | Följer status för sina egna projekt och deras historik. |
| UC-8 | admin | Hanterar användare, gruppkopplingar, API-nycklar och inställningar. |
| UC-9 | Drift | Installerar, uppgraderar, säkerhetskopierar och övervakar systemet, även utan internet. |

## 3. Funktionella krav

### Mottagning av SBOM och svar

| ID | Krav | Acceptanskriterium | Prio | 0.9.4 |
| --- | --- | --- | --- | --- |
| FR-1 | Systemet tar emot SBOM:er i både CycloneDX (JSON, XML) och SPDX (JSON). | En SBOM i varje format ger samma beroenden. En trasig eller okänd fil får ett tydligt 4xx-svar. | Ska | Uppfyllt |
| FR-1a | Systemet tar även emot SPDX i textformatet tag-value. | En SPDX-fil i tag-value ger samma beroenden som samma SBOM i SPDX JSON. | Bör | Utgår ur 1.0 (beställaren 2026-12-20); kan önskas som funktion senare |
| FR-2 | Ett bygge skickar sin SBOM med en projektsökväg och får ett svar: allowed eller blocked. | Svaret innehåller verdict, och per beroende dess status och skäl. | Ska | Uppfyllt |
| FR-3 | Ett beroende som ingen har beslutat om tillåts, men visas som overifierat och nytt. | Ett okänt beroende ger verdict allowed, status unverified, och markeras som nytt i gränssnittet. | Ska | Uppfyllt |
| FR-4 | Ett kontrollanrop ger samma svar utan att spara något, och kräver ingen API-nyckel. | Efter en kontroll har databasen inga nya rader. En kontroll utan nyckel fungerar, inom en gräns per IP-adress. | Ska | Uppfyllt |
| FR-5 | En enskild paketversion kan slås upp utan SBOM. | En uppslagning via purl ger samma status som i en SBOM. | Bör | Uppfyllt |
| FR-6 | Beroenden i en SBOM registreras automatiskt. | Efter en inskickning finns varje beroende i registret, kopplat till projektet. | Ska | Uppfyllt |

### Beslut

| ID | Krav | Acceptanskriterium | Prio | 0.9.4 |
| --- | --- | --- | --- | --- |
| FR-10 | Security-rollen kan tillåta eller blockera ett paket. | Nästa SBOM med paketet får den nya statusen. | Ska | Uppfyllt |
| FR-11 | Security-rollen kan tillåta eller blockera en version eller ett versionsintervall. | Ett intervall som `<2.17.1` blockerar de versionerna och inga andra. | Ska | Uppfyllt |
| FR-12 | Security-rollen kan tillåta eller blockera ett helt namespace, även innan något paket i det har setts. | Ett paket som senare dyker upp under namespacet får dess status. Paketets eget beslut går före namespace-regeln. | Ska | Uppfyllt |
| FR-13 | Egna namespaces kan markeras, så att egenutvecklade paket inte behandlas som nya. | Ett paket under ett eget namespace markeras inte som nytt. | Bör | Uppfyllt |
| FR-14 | Varje beslut registrerar vem, när och varför. | Granskningsloggen visar användare, tid och skäl för varje ändring. | Ska | Uppfyllt |
| FR-15 | Alla beslut kan exporteras och importeras. | En export som importeras i en tom installation ger samma svar. | Bör | Uppfyllt |

### Webbgränssnitt

| ID | Krav | Acceptanskriterium | Prio | 0.9.4 |
| --- | --- | --- | --- | --- |
| FR-20 | Beroenden kan listas och filtreras på projekt, typ, status och text medan man skriver. | Listan uppdateras utan sidladdning och visar den gällande statusen, inklusive namespace-regler. | Ska | Uppfyllt |
| FR-21 | En sida visar alla regler: namespaces, paket och versioner. | Varje gällande regel finns på sidan Rules och kan tas bort där. | Ska | Uppfyllt |
| FR-22 | När man skriver in en regel föreslår systemet namespaces och paket som redan finns. | En del av ett namn listar träffar från registret. | Bör | Uppfyllt |
| FR-23 | En projektsida visar projektets beroenden och SBOM-historik. | Varje inskickning visar gren, commit och pipeline, och vad som ändrats sedan föregående. | Ska | Uppfyllt |

### Roller, inloggning och behörighet

| ID | Krav | Acceptanskriterium | Prio | 0.9.4 |
| --- | --- | --- | --- | --- |
| FR-30 | Det finns fyra roller som kan kombineras: **security** tillåter och blockerar beroenden, **license** godkänner licenser, **read** läser, och **admin** hanterar användare, gruppkopplingar, nycklar och inställningar men beslutar inget. En användare får alla roller som hens grupper är kopplade till. | En användare med bara läsbehörighet får 403 på varje ändring. admin ensam kan inte tillåta, blockera eller godkänna. En användare i både security- och license-gruppen kan göra båda. | Ska | Uppfyllt |
| FR-35 | Befintliga installationer fortsätter fungera när rollerna ändras: owner blir security, reporter blir read, administratörer behåller admin. `owner` och `reporter` accepteras som gamla namn i gruppkopplingar och API fram till 2.0. | Efter uppgraderingen har varje användare samma rättigheter som förut. | Ska | Uppfyllt |
| FR-31 | Användare loggar in via OIDC (Keycloak), och rollen kommer från deras grupper i Keycloak eller AD. | En användare i en kopplad grupp får rollen vid inloggning. En användare som tas bort ur gruppen förlorar den vid nästa synk. | Ska | Uppfyllt |
| FR-32 | Admin-rollen kopplar en grupp till en roll i gränssnittet. | En ny gruppkoppling gäller från nästa inloggning eller synk. | Ska | Uppfyllt |
| FR-33 | Ett inbyggt root-konto kan logga in utan grupp, för att sätta upp systemet. | Root kan logga in när SSO inte är uppsatt än. | Ska | Uppfyllt |
| FR-34 | Byggen autentiserar sig med API-nycklar som admin-rollen skapar och kan återkalla. | En återkallad nyckel får 401. Nyckeln visas bara en gång. | Ska | Uppfyllt |

### Notiser

| ID | Krav | Acceptanskriterium | Prio | 0.9.4 |
| --- | --- | --- | --- | --- |
| FR-40 | Security-rollen får notiser om nya beroenden, blockerade byggen, nya sårbarheter och beslut. License-rollen får notiser om licenser som inte är godkända och om licensbeslut. | Varje händelse når den inställda kanalen. Händelser som kommer samtidigt skickas som ett meddelande. | Ska | Uppfyllt |
| FR-41 | Notiser går via webhook, Slack, Teams eller e-post, med regler per projektsökväg. | Ett testmeddelande per kanal kommer fram. En regel för `acme/` får inga händelser från andra projekt. | Ska | Uppfyllt |
| FR-42 | Bara security- och license-rollerna får notiser, var och en om sitt eget område. | En användare med bara read- eller admin-rollen kan inte ställa in egna notiser. | Ska | Uppfyllt |

### Sårbarheter

| ID | Krav | Acceptanskriterium | Prio | 0.9.4 |
| --- | --- | --- | --- | --- |
| FR-50 | Kända sårbarheter visas per version, med allvarlighetsgrad och CVSS-poäng. | En version med en känd OSV-post visar dess ID, allvarlighetsgrad och poäng. | Ska | Uppfyllt |
| FR-51 | Sårbarhetsdata kan komma från OSV.dev, eller från en lokal kopia som fungerar utan internet. | Med den lokala källan och utan internet hittas samma sårbarheter. | Ska | Uppfyllt |
| FR-52 | Ett separat verktyg hämtar OSV-data på en dator med internet och laddar upp den till Nexus eller Artifactory, utan databas. | Hämtning och uppladdning fungerar på en dator utan SBOMinator-databas. | Ska | Uppfyllt |
| FR-53 | Blockering på sårbarheter kan slås på, efter allvarlighetsgrad eller CVSS-poäng. Den är avstängd som standard. | Med inställningen av tillåts en sårbar version. Med den på 9.0 blockeras en version med poängen 9.8. | Ska | Uppfyllt |

### Licenser

| ID | Krav | Acceptanskriterium | Prio | 0.9.4 |
| --- | --- | --- | --- | --- |
| FR-60 | Licensen för varje beroende läses från SBOM:en och visas. | En komponent med ett SPDX-licens-ID eller -uttryck visar det i gränssnittet och API:et. | Ska | Uppfyllt |
| FR-61 | En licenspolicy, på en egen licenssida, listar de godkända licenserna. Den kan slås på och är avstängd som standard. När den är på är en licens godkänd först när någon har godkänt den, tvärtom mot beroenden: en overifierad licens blockerar. | Med policyn av är svaret oförändrat. Med den på blockerar en licens som ingen har godkänt bygget, och skälet namnger den. Varje licens i ett uttryck bedöms för sig: `MIT OR GPL-3.0` går igenom bara om båda är godkända. | Ska | Uppfyllt |
| FR-64 | License-rollen godkänner licenser antingen för alla projekt eller bara för vissa, via projektsökväg. En licens kan också dras tillbaka för en projektsökväg där den är godkänd på en högre nivå. | Med `MIT` godkänd för alla och `GPL-3.0-only` godkänd bara för `acme/tools/` går ett GPL-beroende igenom i `acme/tools/cli` och blockeras i `acme/shop`. | Ska | Uppfyllt |
| FR-65 | Innan policyn slås på ser license-rollen vilka licenser som används, i vilka projekt och vilka byggen som skulle blockeras. | Licenssidan listar varje licens som används, med antal paket och projekt, och om den är godkänd. | Ska | Uppfyllt |
| FR-66 | Licenser sparas som beroenden: per version, per projekt och i varje SBOM:s historik, oavsett om policyn är på. Alla med läsbehörighet kan se vilka projekt och paket som använder en viss licens, och filtrera beroendelistan på licens. | En sökning på en licens på licenssidan listar alla projekt och paket som använder den, med den senaste SBOM:en den kom från. Historiken visar när en licens först dök upp i ett projekt. | Ska | Uppfyllt |
| FR-67 | En administratör slår på och av licenspolicyn och blockering på sårbarheter (allvarlighetsgrad, CVSS) i webbgränssnittet, utan omstart (beställaren 2026-12-21). Värden i miljön eller `config.toml` vinner och låser reglaget. | Ändringen gäller för nästa verdict på alla instanser inom några sekunder och hamnar i granskningsloggen. Bara admin-rollen kan ändra. | Ska | Uppfyllt |
| FR-68 | En person med säkerhetsrollen godkänner en enskild sårbarhet för ett paket, i en version eller alla, med skäl och valfritt slutdatum (beställaren 2026-12-23). | Sårbarheten blockerar inte så länge undantaget gäller. Andra sårbarheter i samma version blockerar som vanligt, och dagen efter slutdatumet blockerar den igen. Undantaget syns på paketsidan och i svaret från API:t, och följer med i export och import. | Ska | Uppfyllt |
| FR-69 | Varje beslut kräver ett skäl: blockera, tillåta, häva, regler för versioner, intervall, namnrymder och licenser, borttagning av regler, undantag och import av beslut (beställaren 2026-12-23). | Utan skäl sparas ingenting. Skälet står i historiken med vem och när. | Ska | Uppfyllt |
| FR-70 | CI-exemplen (GitHub Actions, GitLab CI, Jenkins) registrerar bara defaultbranchen. En merge request eller pull request kontrolleras och fäller bygget, och andra brancher kontrolleras och varnar (beställaren 2026-12-31). | Defaultbranchen anropar `/sbom` och fallerar på blocked. En merge request anropar `/check` och fallerar på blocked. En annan branch anropar `/check` och går vidare med en varning. Inget annat än defaultbranchen sparas. | Ska | Uppfyllt |
| FR-62 | När licenspolicyn är på går inget beslut om beroenden före den: ett tillåtet paket eller en tillåten version blockeras ändå om licensen inte är godkänd. Ett undantag, till exempel ett särskilt avtal som juristerna gjort, görs genom att godkänna licensen, för alla projekt eller för de berörda projekten (FR-64). | Ett tillåtet paket med en licens som inte är godkänd blockeras, och skälet namnger licensen. | Ska | Uppfyllt |
| FR-63 | Beroenden med saknad eller oläslig licens får licensen *unknown*. Den listas och godkänns som vilken licens som helst: inte godkänd förrän license-rollen godkänner den, för alla projekt eller per projektsökväg. | En komponent utan licens visar *unknown*, blockerar med policyn på, och går igenom när *unknown* är godkänd för dess projekt. | Ska | Uppfyllt |

## 4. Icke-funktionella krav

| ID | Område | Krav | Acceptanskriterium | Prio | 0.9.4 |
| --- | --- | --- | --- | --- | --- |
| NFR-1 | Prestanda | Svaret är så snabbt att det inte märks i en pipeline. | p99 under 500 ms för en SBOM med 300 beroenden. | Ska | Uppfyllt (220 ms) |
| NFR-2 | Prestanda | Systemet klarar många byggen samtidigt. | 100 SBOM:er per sekund på en server med 4 vCPU, utan fel. | Ska | Uppfyllt (137/s) |
| NFR-3 | Kapacitet | Systemet klarar designmålet i avsnitt 1, och dess gränser publiceras. | Ett lasttest mot en databas av den storleken uppfyller NFR-1, och installationsguiden har en dimensioneringstabell. | Bör | Uppfyllt |
| NFR-4 | Prestanda | Registrering av nya beroenden gör inte svaret långsammare. | Svaret väntar inte på registrering eller på sårbarhetsuppslag. | Ska | Uppfyllt |
| NFR-5 | Tillgänglighet | Flera instanser kan köras sida vid sida, så att en kan uppgraderas eller falla bort utan avbrott. | Två API-instanser bakom en lastbalanserare ger samma svar, och en kan stoppas utan fel. | Ska | Uppfyllt |
| NFR-6 | Tillgänglighet | Ett bygge som inte når systemet släpps igenom, och loggen säger att kontrollen hoppades över. Bara svaret blocked stoppar ett bygge. | CI-exemplen släpper igenom bygget vid timeout, anslutningsfel eller 5xx-svar, och stoppar det bara vid blocked. | Ska | Uppfyllt |
| NFR-7 | Miljö | Systemet körs både i Kubernetes och på en enskild Linuxserver. | Installation enligt dokumentationen fungerar i båda. | Ska | Uppfyllt |
| NFR-8 | Miljö | Systemet körs på x86 och ARM. | Avbildningarna körs på amd64 och arm64. | Ska | Uppfyllt |
| NFR-9 | Miljö | Systemet fungerar utan internetåtkomst. | En fullständig installation utan internet ger svar, och sårbarheter via den interna spegeln. | Ska | Uppfyllt |
| NFR-10 | Säkerhet | Varje skrivning kräver inloggning eller API-nyckel. Sessioner, CSRF och omdirigeringar är skyddade. | En säkerhetsgranskning hittar inga problem med hög allvarlighetsgrad. Kodskanningen är grön. | Ska | Uppfyllt |
| NFR-11 | Säkerhet | Hemligheter loggas aldrig och kan komma från filer (`/run/secrets`). | Loggarna innehåller inga nycklar eller lösenord. Inställningar från hemlighetsfiler fungerar. | Ska | Uppfyllt |
| NFR-12 | Drift | Säkerhetskopiering och återläsning inom RPO 24 h och RTO 4 h, för båda miljöerna. | Dokumentationen beskriver nattliga säkerhetskopior som sparas 30 dagar, och återläsning, för en enskild server och för Kubernetes. Ett återläsningstest håller tiderna. | Ska | Uppfyllt (återläsningsövning mot RTO: manuellt test) |
| NFR-13 | Drift | Uppgraderingar behåller all data, och databasen migreras automatiskt. | Uppgraderingstestet i CI, från varje release sedan 0.1.0, går igenom. | Ska | Uppfyllt |
| NFR-14 | Drift | Hälsan kan kontrolleras, och fel loggas. | En hälsoendpoint svarar. Fel loggas med tillräckligt sammanhang för att kunna åtgärdas. | Ska | Uppfyllt |
| NFR-15 | Förvaltningsbarhet | Publika gränssnitt (API, inställningar, kommandorad, webhooks) ändras bara enligt stabilitetslöftet. | [stability.md](../stability.md) följs. Bakåtinkompatibla ändringar kommer bara i en ny huvudversion. | Ska | Uppfyllt |
| NFR-16 | Användbarhet | Gränssnittet är enkelt och lättläst, och fungerar med tangentbord och skärmläsare. | Huvuduppgifterna (UC-3, UC-4, UC-7) kan göras med tangentbord. Kontrasten uppfyller WCAG 2.1 AA. | Senare | Ej verifierat. Efter 1.0, som önskemål (beställaren 2026-12-20) |
| NFR-17 | Dokumentation | Installation, uppgradering och drift beskrivs för Kubernetes och en enskild server. | Dokumentationen täcker båda miljöerna steg för steg. | Ska | Uppfyllt (genomläsning på ren server: manuellt test) |
| NFR-18 | Licensiering | Öppen källkod under Apache-2.0, med M1SU Consulting som upphovsman. | LICENSE och NOTICE finns i repot. Beroendena har kompatibla licenser. | Ska | Uppfyllt |
| NFR-19 | Förvaltning | Vem som helst kan rapportera buggar och önska funktioner, och vet hur. | Repot har ärendemallar för buggar och önskemål, och README säger hur man bidrar. | Ska | Uppfyllt |

## 5. Det som återstår till version 1.0.0

Alla *Ska*-krav är uppfyllda. Helm-chartet (NFR-7, NFR-17) installeras på kind i CI-jobbet *Helm*, som också
verifierar NFR-5 (en av två API-poddar stoppas under last) och NFR-12 (säkerhetskopiering i Kubernetes).

Lasttestet mot en databas i designmålets storlek (NFR-3) uppfyller NFR-1; siffrorna och en dimensioneringstabell
finns i installationsguiden, del 11. FR-1a (SPDX tag-value) utgår ur 1.0 efter beslut av
beställaren 2026-12-20.

Beställaren gick igenom *Bör*-kraven 2026-12-20: FR-62, FR-63, FR-65, NFR-5 och NFR-19 blev *Ska*, FR-62 och
FR-63 ändrades (inga undantag per paket; *unknown* är en licens som alla andra), och NFR-16 flyttades till efter
1.0.0.

## 6. Godkännande

Beställaren godkänner specifikationen, och svaren i avsnitt 1, innan steg 3 börjar.
