# ADR 0006: Hur ett beroendes status bestäms

**Status:** Antagen

## Sammanhang

Beslut finns på flera nivåer: version, intervall, paket och namespace. Sårbarheter och licenser kan också blockera,
om det är påslaget. Resultatet måste vara förutsägbart och gå att förklara (FR-2).

## Beslut

Den första regeln som gäller vinner, i den här ordningen:

1. Ett beslut om den exakta versionen.
2. En känd sårbarhet på eller över blockeringsgränsen, om det är påslaget (FR-53).
3. En licens som inte är godkänd, om licenspolicyn är på (FR-61, se [0011](0011-licence-policy.md)). Det
   kontrolleras för varje beroende, så inget beslut att tillåta går före (FR-62).
4. Regler för versionsintervall. Blockerat vinner över tillåtet.
5. Paketets eget beslut.
6. Den mest specifika namespace-regeln.
7. Annars tillåtet, visat som *unverified*.

Varje svar innehåller skälet, till exempel `range <2.17.1 blocked`.

## Konsekvenser

- Ett specifikt beslut vinner alltid över ett generellt, så ett undantag för ett enskilt paket är alltid möjligt.
  Licenspolicyn är det enda undantaget från den regeln: licenser godkänns per licens och projekt, inte per paket.
- Skälet i varje svar gör att en utvecklare förstår ett blockerat bygge utan att behöva fråga.
