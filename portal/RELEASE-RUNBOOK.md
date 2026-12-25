# Portal release and environment runbook

## Scope and release safety
The Portal quality gate validates configuration, installs locked dependencies, builds the static portal, and verifies the output. It does not deploy, publish, change aliases, or modify Production.

The Vercel project is global-line-assessment-portal. Its Git source is engmsa1-ai/cybersecurity-portfolio, and its project root must remain portal. Keep SSO deployment protection enabled.

## Microsoft Entra ID application registrations
Use a single-tenant Microsoft Entra tenant and two separate app registrations:

1. **SPA client**: platform type Single-page application; no client secret; Authorization Code flow with PKCE (S256). Register the exact staging redirect URI and post-logout redirect URI. Do not register wildcard callback URLs.
2. **Resource/API**: expose one delegated scope named `access_as_user`. Set the API app registration Application (client) ID as the API audience. Grant the SPA client the delegated permission and obtain admin consent where tenant policy requires it.

Configure SPA public values in `portal/public/config.js`:
- `tenantId`: Directory (tenant) ID GUID.
- `authority`: `https://login.microsoftonline.com/{tenantId}/v2.0`.
- `clientId`: SPA app registration Application (client) ID.
- Backend `ENTRA_SPA_CLIENT_ID`: the same SPA app registration ID; the API rejects access tokens whose v2 `azp` claim does not match this value.
- `apiAudience`: API app registration Application (client) ID GUID.
- `apiScope`: `api://{apiAudience}/access_as_user`.
- `scope`: `openid profile email`; the portal adds the API delegated scope to this request.
- `apiBaseUrl`: HTTPS API base ending in `/api/v1`.
- `redirectUri` and `postLogoutRedirectUri`: exact registered HTTPS staging origin and path.

The SPA config is public. Never add client secrets, certificates, private keys, database URLs, or storage credentials to browser files. Do not enable implicit grant or password grant. Keep access tokens in session-scoped storage and do not enable silent token renewal until its threat model and session lifecycle are reviewed.

## Backend Entra token validation
The API accepts only RS256-signed Entra v2 delegated access tokens with:
- Exact tenant-specific issuer `https://login.microsoftonline.com/{tenantId}/v2.0`.
- Exact API audience equal to the API app registration client ID GUID.
- A matching `tid` tenant claim and `ver=2.0`.
- An exact `azp` match to the approved SPA application client ID.
- The delegated `scp` claim containing `access_as_user`; app-only `roles` tokens are rejected.
- Signing keys fetched from the tenant-specific Microsoft Entra v2 JWKS endpoint.

Use the tenant-specific discovery/keys endpoint:
`https://login.microsoftonline.com/{tenantId}/discovery/v2.0/keys`.

Populate backend environment values from the Entra tenant and app registrations. Never use ID tokens as API bearer tokens. Database account provisioning and tenant memberships remain separate from Entra authentication; a valid Entra identity alone does not grant platform access.

## Required Vercel staging environment
Use a dedicated Vercel custom environment named staging (slug staging), not the built-in Production target. Confirm that it exists before creating a deployment. If the account/API integration cannot create or select that custom environment, stop and configure it in the Vercel dashboard; do not substitute Production.

- Use a dedicated staging branch after review.
- Require SSO deployment protection.
- Do not assign Production domains or aliases to staging.
- Keep environment variables separate from Production.
- Use synthetic fixtures only; never customer data.

Before deployment, inspect the target and confirm the exact custom environment identifier returned by Vercel. After deployment, verify environment ID, project ID, commit SHA, and protection state. If target is Production or ambiguous, cancel immediately and stop.

## Backend staging prerequisites
1. Dedicated HTTPS staging API endpoint and exact CORS origin.
2. Tenant-specific Entra SPA and API registrations, PKCE, exact redirect URIs, and MFA/Conditional Access policy.
3. Verified issuer, audience, JWKS endpoint, and signed test access tokens.
4. Disposable staging PostgreSQL database, reviewed migrations, TLS certificate verification, and tested tenant RLS.
5. Private evidence storage, quarantine, malware scanning, and short-lived authorized downloads before file transfer is enabled.
6. Centralized secret storage, rotation, backups, retention, monitoring, and incident-response ownership.

## Release gates
- CI passes on the exact commit.
- Normal config validation passes; strict config validation passes after staging values are set.
- Entra negative tests reject wrong tenant, wrong issuer, wrong audience, wrong signature, expired token, and v1 token.
- Backend unit and integration tests pass against disposable staging infrastructure.
- Negative authorization tests prove tenant isolation, role enforcement, revoked-membership rejection, and reviewer separation of duties.
- Evidence storage and report handling are fully tested or explicitly disabled.
- Vercel confirms the deployment is attached to the dedicated custom staging environment and remains protected by SSO.

Production remains separate and requires explicit authorization and independent release review.
