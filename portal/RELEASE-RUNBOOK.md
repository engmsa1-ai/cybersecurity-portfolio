# Portal release and environment runbook

## Scope and release safety
This runbook separates code validation from deployment. The Portal quality gate only installs locked dependencies, validates public browser configuration, builds the static portal, and verifies dist/index.html. It does not deploy, publish, change aliases, or modify Production.

The Vercel project is global-line-assessment-portal. Its Git source is engmsa1-ai/cybersecurity-portfolio, and its project root must remain portal. Keep SSO deployment protection enabled.

## Required Vercel environment
Use a dedicated Vercel custom environment named staging (slug staging), not the built-in Production target. Confirm that it exists before creating a deployment. If the account/API integration cannot create or select that custom environment, stop and configure it in the Vercel dashboard; do not substitute production.

- Use a dedicated staging branch after review.
- Require SSO deployment protection.
- Do not assign Production domains or aliases to staging.
- Keep environment variables separate from Production.
- Use synthetic fixtures only; never customer data.

Before deployment, inspect the request and confirm the target is the exact custom environment identifier returned by Vercel. After deployment, verify target/environment ID, project ID, commit SHA, and protection state. If target is Production or ambiguous, cancel immediately and stop.

## Browser configuration
portal/public/config.js contains public browser configuration only. Never place client secrets, private keys, database URLs, storage credentials, or server-side API keys there.

- apiBaseUrl: HTTPS API base ending in /api/v1.
- authority: HTTPS OIDC issuer.
- clientId: public browser-client identifier.
- apiAudience: exact audience accepted by the API.
- redirectUri and postLogoutRedirectUri: exact HTTPS staging origin and registered callback path.
- scope: must include openid.

Normal CI allows placeholders so builds can run before infrastructure exists. After configuring staging values, run npm run validate:config -- --strict; strict mode rejects placeholders and requires valid HTTPS endpoints.

## Backend staging prerequisites
1. Dedicated HTTPS staging API endpoint.
2. OIDC public client using Authorization Code + PKCE (S256), exact redirect URIs, and MFA policy.
3. Verified issuer, audience, JWKS URL, and real signed test tokens.
4. Disposable staging PostgreSQL database, reviewed migrations, and TLS certificate verification.
5. Exact CORS origin; no wildcard.
6. Private evidence storage, quarantine, malware scanning, and short-lived authorized downloads before file transfer is enabled.
7. Centralized secret storage, rotation, backups, retention, monitoring, and incident-response ownership.

## Release gates
- CI quality gate passes on the exact commit.
- Strict portal configuration validation passes.
- Backend unit and integration tests pass against disposable staging infrastructure.
- Negative authorization tests prove tenant isolation, role enforcement, revoked-membership rejection, and reviewer separation of duties.
- Evidence storage and report handling are fully tested or explicitly disabled.
- Vercel confirms the deployment is attached to the dedicated custom staging environment and remains protected by SSO.

Production remains a separate change requiring explicit authorization and independent release review.
