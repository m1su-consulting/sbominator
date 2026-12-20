# Security policy

SBOMinator is a security tool, so we take vulnerabilities in it seriously.

## Reporting a vulnerability

Please **do not open a public issue**. Report it privately through GitHub:
**Security → Report a vulnerability** on this repository
(<https://github.com/m1su-consulting/sbominator/security/advisories/new>).

Include what you found, how to reproduce it and the impact you expect. You can expect an
acknowledgement within a few working days. We will agree on a disclosure date with you and credit you
in the advisory unless you prefer otherwise.

## Supported versions

Only the latest release on `main` receives security fixes.

## Hardening notes for operators

- Set `SBOMINATOR_SECRET_KEY` to a long random value and keep it secret. Never use `SBOMINATOR_DEV_MODE` in production.
- Serve the app over HTTPS only; session cookies are `Secure` and HSTS is sent.
- API keys are shown once and stored hashed. Give each pipeline its own key and revoke keys you no longer use.
- Sign-in throttling is per process; add rate limiting in your reverse proxy if you run several processes.
- Behind your own proxy (not the bundled Caddy), set `FORWARDED_ALLOW_IPS` to the proxy's address, never `*`
  if the app's port can be reached directly.

## Security model

What SBOMinator trusts, so you can decide where to draw your own lines.

- **Administrators are the most trusted users.** They make no allow/block decisions themselves, but they
  create users (owners too), group links and API keys, including admin-scoped keys that can import a
  whole policy. Give administrator rights as sparingly as you would give owner rights.
- **Owners** decide what is allowed and blocked. Only owners receive notifications.
- **Reporters** can see every project, package and decision, but change nothing. With a browser session they
  can read through the API; storing anything (`POST /api/v1/sbom`, policy import) needs an API key.
- **`POST /api/v1/check` needs no API key** by default, so developers can check an SBOM from their own
  machine. It stores nothing, but its answer shows the status, reason and owner's note of every dependency
  in the SBOM, and its known vulnerabilities. Anyone who can reach SBOMinator can therefore ask about the
  packages they name. Calls without a key are limited per IP address (`SBOMINATOR_ANONYMOUS_CHECK_PER_MINUTE`).
  Set `SBOMINATOR_CHECK_REQUIRES_KEY=true` if that is too open for you, for example when SBOMinator is
  reachable from the internet.
- **API keys** are stored as SHA-256 hashes and shown once. `submit` keys can send SBOMs and read; `admin`
  keys can also import policy.
- **Sessions** are signed cookies (`SBOMINATOR_SECRET_KEY`), `HttpOnly`, `Secure`, `SameSite=Lax`, valid for
  `SBOMINATOR_SESSION_MAX_AGE_SECONDS` (8 hours). Changing a password, deactivating a user, a user leaving
  their linked groups, or changing the secret key ends sessions straight away. Signing out removes the
  cookie from that browser. All forms carry a CSRF token.
- **SBOM input** is untrusted: XML is parsed with `defusedxml`, size is limited by
  `SBOMINATOR_MAX_SBOM_BYTES` (checked before the body is read when the size is declared) and by the proxy.
- **Outgoing connections** (SSO, directory, OSV, webhooks, email) verify TLS with the public CAs plus
  `SBOMINATOR_CA_BUNDLE`. Webhook and Slack/Teams addresses are set by administrators and may point inside
  your network; that is intended.
- **Single sign-on** checks the ID token's signature, issuer, audience, expiry and nonce, and uses PKCE. An
  SSO identity is never attached to an existing local account with the same name.
