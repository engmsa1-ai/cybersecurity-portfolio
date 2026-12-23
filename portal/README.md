# Global Line Enterprise Assessment Portal

## Included

- Persian RTL responsive web interface.
- OIDC Authorization Code flow with PKCE through oidc-client-ts.
- Browser session storage for the OIDC user; no access token is written to localStorage or repository files.
- Tenant membership selection from the authenticated /me response.
- Tenant-scoped engagement, findings, control assessment, evidence metadata, report, and audit views.
- Role-gated creation forms for engagements, findings, control assessments, evidence metadata, and remediation actions, backed by an authenticated control catalog endpoint.
- Tenant administrator member management for role changes and membership suspend/reactivate operations.
- Reviewer action for pending control assessments and report submit/approve/publish workflow actions with self-review UI guardrails.
- Tenant administrator member view with role changes and suspend/reactivate actions; backend protects the final active administrator.
- Report preview fetched with the authenticated API request and opened from a temporary browser blob URL.
- Authenticated on-demand PDF export for authorized report viewers; downloads are generated in memory and are not archived.
- No synthetic records are presented as live customer data.

## Configure before use

Edit config.js with values supplied by the deployment administrator:

- apiBaseUrl: exact HTTPS API base ending in /api/v1.
- authority: OIDC issuer/discovery authority.
- clientId: public browser client identifier. This is not a secret.
- apiAudience: resource audience expected by the API verifier. This key is required by the portal startup check.
- redirectUri and postLogoutRedirectUri: exact portal origin and callback path.
- scope: identity scopes allowed by the provider.

Register this as a public OIDC client using Authorization Code + PKCE (S256). Do not create or embed a client secret. Configure the identity provider to issue an access token whose issuer and audience match the backend configuration. Ensure MFA is required by the identity provider.

## Build

From this directory, with Node.js 22 or later:

    npm install --ignore-scripts --no-audit --no-fund
    npm run build

The static site is written to dist/. Run `npm run validate:config` to verify that all required public OIDC configuration keys exist and no private credential field is present. The CI workflow runs this check, builds the output, and does not deploy it.

## Hosting and browser security

- Serve the built site only over HTTPS from an approved static host.
- Configure the backend CORS origin to the exact portal origin.
- Add a Content-Security-Policy at the hosting layer. At minimum restrict default-src to self; allow the selected identity provider and API only in connect-src; allow the selected font provider only if retained; disallow object-src and base-uri; set frame-ancestors to none.
- Configure Referrer-Policy: strict-origin-when-cross-origin, X-Content-Type-Options: nosniff, and a restrictive Permissions-Policy.
- Do not expose the backend database, private storage, or secret-management endpoints to the browser.
- Use a managed secret store for server-side configuration. Browser config values are public by design.

## Current limitations

- OIDC provider and client registration are placeholders and must be configured by the operator.
- Evidence files cannot be uploaded or downloaded. The UI displays metadata only because private object storage and malware scanning are not configured.
- Reports can be previewed as HTML and exported as on-demand PDFs. PDF files are not digitally signed, archived, or immutable; private artifact storage is not configured.
- Engagement creation, finding editing, control review, remediation updates, and membership administration are not exposed as UI workflows yet.
- No live service is deployed. Build success does not prove browser, identity-provider, or production integration.
- Do not enter customer-confidential information until the production security and privacy release gates are completed.
