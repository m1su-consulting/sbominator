# Notiser

*English: [docs/en/notifications.md](en/notifications.md)*

SBOMinator meddelar säkerhetspersonalen (**security**-rollen) och licensgranskarna (**license**-rollen) när något
behöver deras uppmärksamhet. Den som bara har read-rollen får inga notiser.

## Vad som kan skickas

| Händelse | När |
|----------|-----|
| Nya beroenden | En SBOM innehåller paket som ingen sett förut och som ingen regel täcker. En notis per SBOM listar dem. |
| SBOM blockerad | Ett projekts SBOM går från allowed till blocked. Inget mer skickas så länge den förblir blockerad. |
| Sårbarheter | En version som ett projekt använder (i sin senaste SBOM) får en ny känd sårbarhet. Filtrera på allvarlighetsgrad. |
| Beslut | Någon tillåter eller blockerar ett paket, en version, ett versionsintervall eller ett namespace (även via import av policy). |
| Licens inte godkänd | Ett projekt börjar använda en licens som inte är godkänd för det. Bara när licenspolicyn är på, och en gång per ny licens i projektet. Till license-rollen. |
| Licensbeslut | Någon godkänner en licens, tar tillbaka ett godkännande eller tar bort en licensregel (även via import av policy). Till license-rollen. |
| Administration | Användare, administratörsrättigheter, spärrar från gruppsynk, API-nycklar, gruppkopplingar och notisregler. Bara för gemensamma kanaler som en administratör har satt upp. |

Händelser som sker samtidigt, som 30 nya beroenden i en SBOM eller en skanning som hittar flera sårbarheter, skickas
som ett meddelande. Välj **every 15 minutes**, **hourly** eller **daily** för att samla händelser i en
sammanställning. Workern skickar meddelandena. Inget skickas på API:ets svarsväg, så API:et förblir snabbt.

## Gemensamma kanaler (sidan Admin)

Administratörer lägger till regler under **Admin → Notifications**. En regel har en kanal, vilka händelser den
skickar, och valfritt vilka projekt den täcker (`acme/payments` täcker `acme/payments/*`), lägsta allvarlighetsgrad
för sårbarheter, och hur ofta den skickar. Använd **Test** för att skicka ett exempelmeddelande.

| Kanal | Adress |
|-------|--------|
| Slack | En URL till en [incoming webhook](https://api.slack.com/messaging/webhooks) (`https://hooks.slack.com/services/...`). |
| Microsoft Teams | En webhook-URL från Workflows. I kanalen: **... → Workflows → "Post to a channel when a webhook request is received"**. Meddelandena är Adaptive Cards. |
| E-post | En eller flera adresser, separerade med kommatecken. Kräver SMTP (nedan). |
| Webhook | Valfri HTTPS-URL. SBOMinator skickar JSON med POST (nedan) och signerar den. |

### Webhook-format

```json
{
  "source": "sbominator",
  "title": "SBOMinator: 3 new dependencies",
  "url": "https://sbominator.example.com/",
  "events": [
    {"id": 812, "kind": "new_dependencies", "project": "acme/payments/api", "severity": null,
     "created_at": "2026-12-19T11:05:00+00:00", "text": "acme/payments/api: 3 new dependencies: ...",
     "count": 3, "packages": ["pkg:npm/left-pad@1.3.0", "..."]}
  ]
}
```

`kind` är en av `new_dependencies`, `sbom_blocked`, `vulnerability`, `decision`, `license_not_approved`,
`license_decision` och `admin`. Varje anrop har
`X-SBOMinator-Event` (händelsetyperna i det) och `X-SBOMinator-Signature: sha256=<hex>`: HMAC-SHA256 av den råa
bodyn med regelns signeringshemlighet. Hemligheten visas en gång, när regeln skapas. Kontrollera signaturen med en
jämförelse i konstant tid innan du litar på bodyn.

## Egen e-post för security- och license-rollerna (sidan Account)

Den som har security- eller license-rollen kan slå på e-post för sig själv under **Account → Email notifications**,
med samma filter. Security väljer bland händelserna om beroenden, license bland licenshändelserna, och den som har
båda rollerna bland alla. SSO-användare får e-post till adressen som deras identitetsleverantör skickar; lokala
användare anger en. Om någon förlorar en roll upphör notiserna som hör till den.

## Leverans

* En misslyckad leverans försöks igen senare (efter 2, 4, 8 ... upp till 60 minuter) utan att händelser förloras
  eller upprepas. Felet visas bredvid regeln.
* Pausade regler börjar om från "nu" när de återupptas.
* Händelser sparas i `SBOMINATOR_NOTIFICATION_RETENTION_DAYS` dagar (30).

## Inställningar

| Variabel | Standard | |
|----------|----------|---|
| `SBOMINATOR_PUBLIC_URL` | tom | Adressen där man öppnar SBOMinator, för länkar i meddelanden. |
| `SBOMINATOR_SMTP_HOST` / `_PORT` | tom / 587 | E-postserver för e-postnotiser. |
| `SBOMINATOR_SMTP_USERNAME` / `_PASSWORD` | tom | Lämna tomt för en relä utan inloggning. Lägg lösenordet i en hemlighet. |
| `SBOMINATOR_SMTP_FROM` | användarnamnet | t.ex. `SBOMinator <sbominator@example.com>`. |
| `SBOMINATOR_SMTP_SECURITY` | `starttls` | `starttls`, `ssl` (port 465) eller `none`. |
| `SBOMINATOR_NOTIFICATION_RETENTION_DAYS` | 30 | |

I `config.toml` heter de `public_url` och `[smtp] host`, `port` och så vidare.
