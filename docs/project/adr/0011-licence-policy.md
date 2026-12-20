# ADR 0011: Licensinformation och en valfri licenspolicy

**Status:** Antagen (beslutad av beställaren 2026-12-20)

## Sammanhang

Licenser ska visas (FR-60), och en policy med godkända licenser kan slås på (FR-61), för alla projekt eller bara
för vissa (FR-64). Den är avstängd som standard. SBOM:er anger licenser som SPDX-ID:n, SPDX-uttryck
(`MIT OR Apache-2.0`) eller fritext.

## Beslut

- Licenserna läses per komponent från SBOM:en och sparas per version, med SBOM:en som källa, och i varje
  inskicknings historik. Projekt kopplas till versioner som för beroenden, så att licenssidan kan visa vilka projekt
  och paket som använder en licens, även med policyn avstängd (FR-66).
- De normaliseras till SPDX-uttryck.
- **Godkänd betyder godkänd av någon.** Det är tvärtom mot beroenden: med policyn på är en licens som ingen har
  godkänt inte godkänd, och blockerar (FR-61). Ett beroende släpps igenom tills någon blockerar det; en licens
  stoppas tills någon godkänner den.
- En saknad licens, eller en som inte går att läsa, får licensen `unknown`. Den godkänns som vilken licens som
  helst, och är inte godkänd förrän någon godkänner den (FR-63).
- Policyn är en mängd licensregler. Varje regel godkänner ett licens-ID, eller drar tillbaka det, antingen för
  alla projekt eller för en projektsökväg och allt under den (`acme/tools/` täcker `acme/tools/cli`) (FR-64).
- För ett projekt vinner den mest specifika regeln för en licens: en regel för `acme/tools/` går före en för
  `acme/`, som går före regeln för alla projekt. Utan någon regel alls är licensen inte godkänd.
- Varje licens som nämns i ett uttryck bedöms för sig, och var och en måste vara godkänd. Det gäller för `OR` lika
  väl som `AND`: `MIT OR GPL-3.0` går igenom bara om både MIT och GPL-3.0 är godkända (beslutat av beställaren
  2026-12-20). Skälet namnger varje licens som inte är godkänd.
- Ett anrop utan projekt, som `/check` utan `project` eller `/lookup`, använder bara reglerna för alla projekt.
  `/check` tar ett valfritt `project`, så att en utvecklare kan kontrollera mot sitt projekts regler.
- Reglerna redigeras på licenssidan, listade per licens och projektsökväg, och exporteras med de andra besluten
  (FR-15). Innan policyn slås på visar sidan varje licens som används, hur många paket och projekt som använder
  den, och om den är godkänd (FR-65).
- Inget beslut om beroenden går före policyn: ett tillåtet paket eller en tillåten version blockeras ändå om
  licensen inte är godkänd (FR-62, beslutat av beställaren 2026-12-20). Ett undantag, till exempel ett särskilt
  avtal som juristerna gjort, görs genom att godkänna licensen för de berörda projekten.
- Avstängd som standard (`SBOMINATOR_LICENCE_POLICY=false`).

## Konsekvenser

- Att slå på policyn utan godkända licenser skulle blockera alla byggen. Översikten (FR-65) och en varning på
  inställningssidan förhindrar det.
- En ny databasmigrering (licenser per version, licensregler med valfri projektsökväg) och en ny licenssida.
- Svaret för samma SBOM kan skilja mellan projekt. Skälet i svaret namnger regeln, till exempel
  `licence GPL-3.0-only not approved for acme/shop`.
- Visas överallt där en status visas: gränssnitt, API och notiser.
