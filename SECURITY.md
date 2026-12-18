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
