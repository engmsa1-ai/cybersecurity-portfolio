# Rust Portal Feature-Parity Gate — 2026-12-31

## Scope and reviewed revision

- Repository: `engmsa1-ai/cybersecurity-portfolio`
- Branch: `migration/remove-typescript-rust-backend`
- Reviewed source revision: `4d75f7d36c77e3ed98279a7b943edb70a7c3add0`
- Pull request: #61 (Draft; intentionally not merged)
- This document is a source-level review, not a claim of production readiness.

## Executive finding

The TypeScript backend source has been removed from this branch, and the Rust workspace, OIDC/BFF transport, session validation, and PostgreSQL authorization work have passing CI evidence. However, the Rust portal is **not yet a functional replacement** for the existing browser portal.

The current Rust portal renders a server-side RTL navigation shell. Its own `render_page` implementation labels non-overview sections as presentation shells and explicitly says data binding, organizational permissions, and complete workflows remain outstanding. The BFF safely proxies same-origin API requests, but the rendered pages do not yet invoke those operations or present interactive forms.

The legacy portal's `portal/src/main.js` currently implements materially more user-facing behavior. Replacing it with the current Rust shell would therefore be a feature regression even though the TypeScript backend migration checks pass.

## Evidence-based parity matrix

| Capability | Existing portal implementation | Rust portal branch state | Gate |
|---|---|---|---|
| Entra sign-in / callback / logout | OIDC client and API calls | Rust BFF routes and server-side session validation | Transport exists; full browser journey still needs staging proof |
| Current user and memberships | Loads `/me`, displays identity and tenant picker | Protected shell only; no profile or tenant data rendered | Open |
| Engagements | Lists, creates, selects engagements | Static section shell | Open |
| Findings | Lists findings, creates findings, opens remediation form | Static section shell | Open |
| Control assessments | Loads definitions, creates assessments, reviewer approval | Static section shell | Open |
| Evidence | Registers evidence metadata and displays scan/upload status | Static section shell | Open |
| Remediation | Creates remediation actions for findings | Static section shell | Open |
| Reports | Lists, previews, downloads PDF, submits and reviews | Static section shell | Open |
| Audit events | Dedicated audit view | Static section shell | Open |
| Assignments | Dedicated assignment view in navigation | Static section shell | Open |
| Members and roles | Membership and member UI | Static section shell | Open |
| Tenant-aware navigation and authorization UX | Tenant selection and role-gated actions | Not wired to server-rendered pages | Open |
| Browser JavaScript / Node / Vite removal | Existing JS/Vite package remains transitional | Rust shell itself has no browser script | Partial; build pipeline still includes transitional assets |

## Security and architecture observations

1. Keep the API as the authority for authentication, session validity, authorization, tenant membership, and RLS. The portal must not duplicate or weaken those decisions.
2. Continue using the BFF as a same-origin boundary. Do not expose Entra client secrets, API credentials, or access tokens to browser code.
3. For every mutating HTML form, add explicit CSRF protection and validate request origin/token server-side. Do not rely on SameSite cookies alone.
4. Preserve tenant scoping in every API call. Never accept a tenant ID from a form as authorization evidence; derive allowed tenant context from the authenticated API identity/membership.
5. Avoid logging callback query parameters, cookies, authorization headers, CSRF tokens, or evidence contents.
6. Render untrusted values with HTML escaping; use a safe, reviewed rendering strategy rather than interpolating untrusted strings into markup.
7. Keep request and response size limits, redirect policy, upstream target validation, and security headers covered by tests.

## Required implementation sequence

### Gate A — identity and tenant context
- Complete the end-to-end Entra login, callback, cookie, refresh/expiry, logout, and revoked-session staging journey.
- Add a server-side identity loader for `/api/v1/me`.
- Render the authenticated user's display name and memberships.
- Add a tenant selector backed only by memberships returned by the API.
- Verify that switching tenant resets selected engagement and reloads all tenant-scoped data.

### Gate B — read-only data views
- Connect engagement list and selection.
- Connect findings, controls, evidence, reports, audit events, assignments, and members.
- Add loading, empty, forbidden, upstream-failure, and retry states.
- Ensure every list and detail request is scoped to the selected authorized tenant and engagement.

### Gate C — controlled mutations
- Add validated, CSRF-protected server-side forms for engagement creation, finding creation, control assessment, evidence metadata, and remediation actions.
- Implement reviewer-only control and report decisions with self-review prevention.
- Preserve backend validation errors without leaking internal diagnostics.
- Add idempotency or duplicate-submission protection where the API contract supports it.

### Gate D — evidence and reporting
- Complete evidence upload/download using bounded streaming and server-side authorization.
- Verify malware-scan status transitions and rejected file types.
- Complete report preview/PDF download and submit/review lifecycle.
- Add audit assertions for each privileged mutation.

### Gate E — replacement and retirement
- Add browser-level and API integration coverage for all parity rows.
- Compare role/tenant behavior against the existing portal.
- Run accessibility, RTL, keyboard, and no-JavaScript checks.
- Only after parity and security gates pass, remove the legacy `portal/` Node/Vite assets and their CI steps.
- Retain a rollback path until a production owner explicitly authorizes cutover.

## Release-blocking acceptance criteria

- [ ] Every parity-matrix capability is implemented and verified.
- [ ] Entra login and logout pass against a dedicated staging tenant.
- [ ] Tenant switching cannot read or mutate another tenant's records.
- [ ] CSRF, authorization, and self-review controls have integration tests.
- [ ] Evidence upload and report download are bounded and authorized.
- [ ] Rust portal container smoke test passes under the configured non-root, read-only, no-capabilities policy.
- [ ] Release artifact provenance and checksums verify.
- [ ] Transitional Node/Vite assets are removed only after the Rust portal reaches parity.
- [ ] Security review and explicit release authorization are recorded.

## Current decision

**NO-GO for production cutover.** This is a feature-parity blocker, not a failure of the completed Rust workspace checks. Keep PR #61 in Draft and keep production deployment disabled until the acceptance criteria above are evidenced.
