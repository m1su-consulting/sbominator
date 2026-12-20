# Notifications

*Svenska: [notifications.md](../notifications.md)*

SBOMinator tells security staff (the **security** role) and licence reviewers (the **license** role) when
something needs their attention. People with only the read role get no notifications.

## What can be sent

| Event | When |
|-------|------|
| New dependencies | An SBOM contains packages nobody has seen before and no rule covers them. One notice per SBOM lists them. |
| SBOM blocked | A project's SBOM goes from allowed to blocked. Nothing more is sent while it stays blocked. |
| Vulnerabilities | A version used by a project (in its latest SBOM) gets a new known vulnerability. Filter by severity. |
| Decisions | Someone allows or blocks a package, version, version range or namespace (also by policy import). |
| Licence not approved | A project starts using a licence that isn't approved for it. Only while the licence policy is on, and once per new licence in the project. For the license role. |
| Licence decisions | Someone approves a licence, takes an approval back or removes a licence rule (also by policy import). For the license role. |
| Administration | Users, administrator rights, group sync blocks, API keys, group links and notification rules. Only for shared channels set up by an administrator. |

Events that happen together, like 30 new dependencies in one SBOM or a scan that finds several
vulnerabilities, go out as one message. Choose **every 15 minutes**, **hourly** or **daily** to collect
events into a summary. The worker sends the messages. Nothing is sent on the API's verdict path, so the API
stays fast.

## Shared channels (Admin page)

Administrators add rules under **Admin → Notifications**. A rule has a channel, which events it sends, and,
optionally, which projects it covers (`acme/payments` covers `acme/payments/*`), the lowest vulnerability
severity, and how often it sends. Use **Test** to send a sample message.

| Channel | Address |
|---------|---------|
| Slack | An [incoming webhook](https://api.slack.com/messaging/webhooks) URL (`https://hooks.slack.com/services/...`). |
| Microsoft Teams | A Workflows webhook URL. In the channel: **... → Workflows → "Post to a channel when a webhook request is received"**. Messages are Adaptive Cards. |
| Email | One or more addresses, separated by commas. Needs SMTP (below). |
| Webhook | Any HTTPS URL. SBOMinator POSTs JSON (below) and signs it. |

### Webhook format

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

`kind` is one of `new_dependencies`, `sbom_blocked`, `vulnerability`, `decision`, `license_not_approved`,
`license_decision` and `admin`. Each request
carries `X-SBOMinator-Event` (the kinds in it) and `X-SBOMinator-Signature: sha256=<hex>`: the HMAC-SHA256 of
the raw body with the rule's signing secret. The secret is shown once, when the rule is created. Check the
signature with a constant-time compare before you trust the body.

## Own email for the security and license roles (Account page)

Everyone with the security or license role can turn on email for themselves under **Account → Email
notifications**, with the same filters. Security picks among the dependency events, license among the licence
events, and someone with both roles among all of them. SSO users get mail at the address their identity provider
sends; local users enter one. If someone loses a role, the notifications that belong to it stop.

## Delivery

* A failed delivery is retried later (after 2, 4, 8 ... up to 60 minutes) without losing or repeating
  events. The error is shown next to the rule.
* Paused rules start again from "now" when they are resumed.
* Events are kept for `SBOMINATOR_NOTIFICATION_RETENTION_DAYS` (30).

## Settings

| Variable | Default | |
|----------|---------|---|
| `SBOMINATOR_PUBLIC_URL` | empty | The address people open SBOMinator at, for links in messages. |
| `SBOMINATOR_SMTP_HOST` / `_PORT` | empty / 587 | Mail server for email notifications. |
| `SBOMINATOR_SMTP_USERNAME` / `_PASSWORD` | empty | Leave empty for a relay without sign-in. Put the password in a secret. |
| `SBOMINATOR_SMTP_FROM` | the username | e.g. `SBOMinator <sbominator@example.com>`. |
| `SBOMINATOR_SMTP_SECURITY` | `starttls` | `starttls`, `ssl` (port 465) or `none`. |
| `SBOMINATOR_NOTIFICATION_RETENTION_DAYS` | 30 | |

In `config.toml` they are `public_url` and `[smtp] host`, `port`, and so on.
