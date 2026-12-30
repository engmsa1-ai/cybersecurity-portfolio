# Rust Portal Feature-Parity Inventory

**Baseline:** `portal/src/main.js`, `portal/index.html`, `portal/config.js`, and `api/openapi-v1.yaml` on the migration branch.  
**Target:** `portal-rust/`.  
**Status:** Inventory only; this document does not claim that the Rust portal implements these workflows.

## Acceptance rule

A feature is not migrated merely because a navigation link or placeholder page exists. Each row below is complete only when the Rust portal has equivalent user-visible behavior, server-side authorization, API integration, error handling, accessibility coverage, and automated tests. Keep the existing portal available until every required row is accepted.

## Feature inventory

| Area | Existing behavior to preserve | Rust migration acceptance |
|---|---|---|
| Identity | OIDC authorization-code callback, login, logout, authenticated profile lookup | Entra ID authorization-code flow with PKCE, validated state/nonce, server-side token handling, secure session cookie, logout/revocation behavior, and callback/error tests |
| Membership context | Load `/me`, list memberships, select active tenant, show current user | Server derives identity from session; every tenant switch rechecks active membership and clears engagement context |
| Engagements | List and select engagements; create engagement with name and dates; refresh list | Equivalent create/list/select flows, validation, role checks, empty/error/loading states |
| Findings | List findings; create title/description/severity/likelihood/impact; open remediation form | Equivalent CRUD supported by API, validated numeric ranges, authorized remediation creation, tests |
| Control assessments | Load control catalog; create assessment with maturity/status/notes; reviewer accepts pending assessment | Preserve role matrix, prevent self-review, enforce server-side authorization, and test accepted/rejected states |
| Evidence | Register evidence metadata including type, filename, media type, byte size, sensitivity; show upload/scan status | Preserve quarantine semantics; do not expose object keys or enable uploads until private storage and scanning are configured |
| Remediation | Create remediation action with description and due date for a finding | Equivalent authorized workflow, validation, refresh/status visibility |
| Reports | Create draft; list; HTML preview; PDF download; submit for review; approve; publication remains disabled pending secure archive | Preserve lifecycle and reviewer separation; safe preview, authenticated PDF delivery, immutable archive gate |
| Audit | Display latest 50 tenant audit events with action, resource, timestamp, outcome | Tenant-scoped read-only view, pagination/limits, no-store responses |
| Members | Administrator-only list; update member role; suspend/reactivate member | Server-enforced administrator authorization, allowed-role validation, protection against privilege escalation/last-admin lockout |
| Navigation and accessibility | Eight existing views, Persian RTL, active view state, keyboard-operable controls, notices | Full route parity, semantic landmarks, accessible forms/errors, RTL and responsive tests |
| Configuration | API base URL, OIDC authority, client ID, redirect URIs, API audience, scope | Validate configuration at startup; never expose secrets or rely on browser-provided tenant/role claims |

## Important contract mismatches to resolve

1. The current browser client sends tenant IDs in URL paths. The API contract says tenant identity must be resolved from authenticated membership. The Rust portal must not treat a client-selected tenant ID as authorization; switching tenant must be checked server-side.
2. The current browser client stores OIDC state and tokens in browser session storage. The Rust portal target is a server-side session with secure, HttpOnly, SameSite cookie settings and CSRF protection for state-changing requests.
3. The existing portal's role checks improve the UI but are not a security boundary. All permissions must be enforced by the API.
4. Evidence registration is metadata-only until private object storage and malware scanning are operational. Do not implement a fake upload or claim that evidence content is scanned.
5. Report publication is intentionally unavailable until immutable snapshot and private archive requirements are satisfied.

## Suggested implementation order

1. Entra ID OIDC callback and server-side session lifecycle, including CSRF and cookie tests.
2. Authenticated API client/proxy with strict tenant membership resolution and role enforcement.
3. Engagement and membership workflows.
4. Findings, control assessments, remediation, and review separation.
5. Evidence metadata and quarantine lifecycle.
6. Report preview/PDF/review lifecycle and archive gate.
7. Audit and member administration.
8. End-to-end parity, accessibility, security, and operational acceptance.

## Release gates

- No placeholder-only page counted as migrated.
- No tokens or client secrets rendered into HTML, logs, or browser storage.
- No cross-tenant access through path, query, form, or session tampering.
- CSRF, session fixation, expired-session, logout, and authorization-denial tests pass.
- Existing API integration and database RLS tests pass.
- All features above are verified against the baseline before removing `portal/`.
- No production deployment is implied by merging this migration work.
