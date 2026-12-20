# SBOMinator – Lösningsarkitektur och säkerhetsanalys

| | |
| --- | --- |
| Steg | 3 av 9 (IT-arkitekt) |
| Status | Godkänd av beställaren 2026-12-20 |
| Bygger på | [01 – Beställning](01-order.md), [02 – Kravspecifikation](02-requirements.md) |
| Nästa | [04 – Systemarkitektur, beslutsposter och API-specifikation](04-system-architecture.md) |

*English: [docs/en/project/03-solution-architecture.md](../en/project/03-solution-architecture.md)*

Dokumentet placerar SBOMinator i organisationens landskap: vad systemet pratar med, var det körs, vilken
information det har och hur den skyddas. Hur systemet är byggt inuti beskrivs i steg 4.

## 1. Sammanfattning

SBOMinator är en webbtjänst som organisationen driver själv, med en egen databas. Byggpipelines anropar den över
HTTPS, människor använder den i en webbläsare, och inloggning sker via de befintliga identitetstjänsterna. Den körs
från samma containeravbildning i Kubernetes eller på en enskild Linuxserver. Den behöver ingen internetåtkomst:
sårbarhetsdata kommer via det interna artefaktrepositoryt, som ett separat jobb håller uppdaterat.

Byggen släpps igenom när SBOMinator inte går att nå (NFR-6), så systemet ligger inte på den kritiska vägen för
leveranser av mjukvara. Det håller behoven av tillgänglighet och säkerhetskopiering måttliga. Informationen i
systemet klassas som **intern, måttlig riktighet**: den största risken är att någon ändrar beslut, inte att någon
läser dem.

## 2. Sammanhang

```mermaid
flowchart LR
    subgraph users["Människor"]
        owner["Säkerhetspersonal<br/>(security)"]
        lic["Arkitekter<br/>(license)"]
        reader["Utvecklare, förvaltning<br/>(read)"]
        admin["Administratörer<br/>(admin)"]
    end
    ci["Byggpipelines<br/>GitHub Actions, GitLab CI, Jenkins"]
    dev["Utvecklarens dator<br/>(bara kontroll)"]

    sbom["SBOMinator"]

    idp["Keycloak<br/>(OIDC-inloggning)"]
    ad["Active Directory<br/>(grupper, LDAP)"]
    repo["Nexus / Artifactory<br/>(OSV-sårbarhetsdata)"]
    chat["Slack, Teams,<br/>webhooks, e-post"]
    feeder["OSV-överföringsjobb<br/>(dator med internet)"]
    osv["osv.dev<br/>(internet)"]

    owner & lic & reader & admin -->|HTTPS, webbläsare| sbom
    ci -->|HTTPS, API-nyckel| sbom
    dev -->|HTTPS, ingen nyckel, begränsat| sbom
    sbom -->|OIDC| idp
    sbom -->|LDAPS, bara läsning| ad
    sbom -->|HTTPS-hämtning| repo
    sbom -->|notiser| chat
    feeder -->|hämtning| osv
    feeder -->|HTTPS-uppladdning| repo
```

| Integration | Riktning | Protokoll | Syfte | Om den ligger nere |
| --- | --- | --- | --- | --- |
| Byggpipelines | In | HTTPS, API-nyckel per pipeline | Skicka SBOM:er, få svaret | – |
| Utvecklares datorer | In | HTTPS, ingen nyckel (kan krävas) | Kontrollera en SBOM, inget sparas | – |
| Webbläsare | In | HTTPS, sessionscookie | Gränssnitt för alla roller | – |
| Keycloak | Ut | OIDC (authorization code + PKCE) | Inloggning | Bara root och lokala konton kan logga in. Svaren fortsätter. |
| Active Directory eller Keycloak | Ut | LDAPS eller Keycloaks admin-API, bara läsning | Gruppsynk till roller | Rollerna behåller sitt senast synkade läge. |
| Nexus eller Artifactory | Ut | HTTPS-hämtning | OSV-sårbarhetsdata, dagligen | Sårbarhetsdatan blir äldre. Svaren fortsätter. |
| Slack, Teams, webhooks, SMTP | Ut | HTTPS, SMTP med TLS | Notiser till security- och license-rollerna | Notiser försöks igen senare. Inget går förlorat. |
| OSV-överföringsjobb | Separat | HTTPS | Kopierar OSV-data från internet till repositoryt | Sårbarhetsdatan blir äldre. |

## 3. Driftsättning

Samma containeravbildning körs i båda miljöerna (NFR-7, NFR-8). Den publiceras för amd64 och arm64.

```mermaid
flowchart TB
    subgraph single["Enskild Linuxserver (Docker Compose)"]
        p1["Omvänd proxy<br/>HTTPS"] --> a1["API"] & w1["Webbgränssnitt"]
        a1 & w1 & k1["Worker"] --> d1[("PostgreSQL<br/>i en container eller extern")]
    end
    subgraph k8s["Kubernetes (Helm-chart)"]
        i2["Ingress<br/>HTTPS"] --> a2["API<br/>Deployment, 2+ repliker"] & w2["Webbgränssnitt<br/>Deployment"]
        a2 & w2 & k2["Worker<br/>Deployment, 1+ repliker"] --> d2[("PostgreSQL<br/>tjänst eller operator")]
        m2["Migrerings-Job<br/>körs före uppgradering"] --> d2
    end
```

| | Enskild Linuxserver | Kubernetes |
| --- | --- | --- |
| Paket | Docker Compose-filer i repot | Helm-chart i `deploy/helm/sbominator` |
| HTTPS | Medföljande omvänd proxy (Caddy) eller organisationens egen | Klustrets ingress-controller och certifikathantering |
| Databas | PostgreSQL i en container, eller en befintlig PostgreSQL | En befintlig PostgreSQL (driftad tjänst eller operator). Medföljer inte. |
| Skalning | Fler API-processer och workers på samma värd | Fler repliker. API och webb är tillståndslösa. |
| Databasmigrering | En engångstjänst `migrate` före start | Ett Job före uppgradering |
| Hemligheter | Filer i `/run/secrets` eller miljövariabler | Kubernetes Secrets monterade som filer |
| Säkerhetskopiering | Nattlig `pg_dump`, sparas 30 dagar | Databasplattformens säkerhetskopior, eller ett CronJob med `pg_dump` |

**Plattformsval.** Det här är IT-arkitektens val, inom beställningens ramar.

- **Containeravbildningar**, så att samma bygge körs i båda miljöerna och på båda processorarkitekturerna.
- **PostgreSQL**, eftersom det är den vanligaste relationsdatabasen med öppen källkod, och de flesta organisationer
  redan driftar och säkerhetskopierar den. Den håller också jobbkön, så det finns ingen separat meddelandemäklare
  att drifta.
- **Ingen medföljande databas i Kubernetes**, eftersom en databas i ett kluster kräver egen drift. Organisationens
  befintliga plattform gör det bättre.
- **Tillståndslösa API- och gränssnittsprocesser**, så att instanser kan läggas till, tas bort och uppgraderas en
  i taget (NFR-5).

## 4. Information

| Information | Exempel | Konfidentialitet | Riktighet | Tillgänglighet |
| --- | --- | --- | --- | --- |
| Beslut och regler | Tillåten eller blockerad, skäl, versionsintervall | Intern | **Hög**: ett ändrat beslut släpper igenom ett farligt paket, eller stoppar byggen | Måttlig |
| Beroenderegister och historik | Paket, versioner, vilket projekt som använde vad och när | Intern: visar organisationens teknik | Måttlig | Låg: byggs upp igen av nästa byggen |
| Sårbarhetsdata | OSV-poster, CVSS | Publik | Måttlig | Låg |
| Användare och gruppkopplingar | Namn, e-postadresser, roller | Intern, personuppgifter (GDPR) | Hög | Måttlig |
| Granskningslogg | Vem som ändrade vad och när | Intern | Hög | Måttlig |
| Hemligheter | Hashar av API-nycklar, sessionsnyckel, uppgifter för SSO och LDAP | Hemlig | Hög | Måttlig |

**Personuppgifter.** Systemet sparar användarnamn, visningsnamn och e-postadresser för inloggning,
granskningsloggen och notiser. Den rättsliga grunden är arbetsgivarens berättigade intresse av att driva tjänsten.
Användare behålls när de inaktiveras, så att granskningsloggen förblir fullständig. Varje organisations egna
gallringsregler gäller för dem.

## 5. Säkerhetsanalys

Analysen följer informationsklassningen ovan. Hoten är ordnade efter risk innan åtgärderna vidtas.
Restrisken är det som återstår med åtgärderna på plats.

| # | Hot | Konsekvens | Åtgärder | Restrisk |
| --- | --- | --- | --- | --- |
| T1 | Någon utan behörighet ändrar ett beslut | Ett farligt paket släpps igenom, eller byggen stoppas | Roller från grupper (FR-30–32). CSRF-skydd på varje formulär. Varje ändring i granskningsloggen (FR-14). Notiser om beslut (FR-40). | Låg |
| T2 | En läckt API-nyckel | Någon skickar SBOM:er i en pipelines namn, eller importerar en hel policy | En nyckel per pipeline. Nycklar hashas och visas en gång. Separata behörigheter för inskickning och administration. Återkallelse (FR-34). | Låg |
| T3 | Manipulerad eller överstor SBOM | Överbelastning, eller en parser som utnyttjas | Storleksgränser innan läsning. Härdad XML-parser. Ingen kod från SBOM:en körs. | Låg |
| T4 | Kapad session | Någon agerar som security eller license | Säkra cookies (Secure, HttpOnly, SameSite), HTTPS med HSTS. Sessioner avslutas vid lösenordsbyte, inaktivering eller förlorade grupper. | Låg |
| T5 | Anonym kontroll avslöjar information | Den som når systemet får veta status och säkerhetspersonalens anteckningar för paket den namnger | Gräns per IP-adress. Kan stängas av (`CHECK_REQUIRES_KEY`). Rekommenderas när systemet kan nås från internet. | Accepterad, låg |
| T6 | Manipulerad sårbarhetsdata i repositoryt | Sårbarheter döljs eller hittas på | Skrivbehörighet till repositoryt bara för överföringsjobbet. TLS med den interna CA:n. Datan visas bara, och blockerar bara om det är påslaget. | Låg |
| T7 | En administratör missbrukar sin behörighet | Ger sig själv eller andra security- eller license-rollen | Gruppkopplingar loggas. Få administratörer. Säkerhetsmodellen i SECURITY.md säger att administratörer är de mest betrodda. | Accepterad, låg |
| T8 | SBOMinator går inte att nå | Byggen körs utan kontroll en stund | Byggen släpps igenom med avsikt (NFR-6), och loggen säger att kontrollen hoppades över. Övervakning och flera instanser (NFR-5, NFR-14). | Accepterad, måttlig |
| T9 | Sårbarheter i SBOMinator eller dess beroenden | Något av ovanstående | Kodskanning (CodeQL), automatiska PR:er för beroendeuppdateringar (Dependabot, ska slås på), en privat rapporteringskanal (SECURITY.md). Rättningar kommer i den senaste releasen. | Låg |
| T10 | Databasen förloras eller skadas | Beslut och granskningslogg förloras | Nattliga säkerhetskopior som sparas 30 dagar, ett återläsningstest (NFR-12). | Låg |

**Rekommendationer till driften.**

- Gör systemet nåbart bara från det interna nätet. Om det måste nås från internet: kräv nyckel för kontroller och
  lägg det bakom organisationens brandvägg för webbapplikationer.
- Högst två eller tre administratörer. Security- och license-rollerna kommer bara från särskilda grupper.
- Ett larm när ingen SBOM har kommit in på ett tag under arbetstid, eftersom byggen släpps igenom i tysthet när
  systemet ligger nere.
- Förvara databasens säkerhetskopior skilt från databasservern.

## 6. Beställarens beslut

Beslutat 2026-12-20:

- Kubernetes-paketet använder alltid en befintlig PostgreSQL. Det har ingen medföljande databas.
- Kontrollen utan nyckel är fortsatt påslagen som standard. Installationsguiden rekommenderar att stänga av den
  (`SBOMINATOR_CHECK_REQUIRES_KEY=true`) när systemet kan nås från internet.
