# Rust Portal Migration — Feature Parity Gate

**Status:** In progress. This document is an acceptance contract, not a completion claim.

## Migration rule

Do not delete `portal/` or remove its Node/Vite build until every required workflow below has a Rust implementation, automated tests, and verified browser behavior. The Rust portal is the intended replacement; the current JavaScript portal remains the reference implementation during the transition.

## Verified reference workflows

The legacy browser client currently implements the following user-visible workflows:

| Capability | Legacy reference | Rust replacement status | Required evidence before cutover |
|---|---|---|---|
| Microsoft Entra sign-in | Authorization Code + PKCE via `oidc-client-ts` | Server-side callback/BFF foundation exists | End-to-end Entra tenant test; state, nonce, PKCE, issuer, audience, expiry and logout checks |
| Current user and tenant membership | `GET /me`, tenant picker | Identity lookup and tenant membership checks exist in Rust | Browser test for zero, one and multiple memberships; tenant-switch isolation |
| Engagements | List and create; select active engagement | Rust list page exists; create and selection workflow not yet equivalent | Create/list/select tests, role matrix, invalid-date and duplicate-submit tests |
| Security findings | List, create, remediation action | Rust read page exists; create and remediation UI not yet equivalent | CRUD/workflow tests, input validation, role and tenant-boundary tests |
| Control assessments | List, create, review/approve | Rust read page exists; create and review UI not yet equivalent | Catalog selection, maturity validation, reviewer separation-of-duties tests |
| Evidence register | Register metadata and list evidence | Rust read page exists; metadata registration UI not yet equivalent | Allowlist, size, sensitivity and quarantine-state tests; no file transfer until private storage and malware scanning are operational |
| Reports | Create draft, preview, PDF export, submit, approve | Rust report page and complete BFF/API workflow not yet implemented | HTML escaping, authorization, PDF integrity/RTL shaping, review separation, archive and immutability tests |
| Audit events | List recent tenant audit events | Rust audit page and validated API reader not yet implemented | Tenant/role access, pagination/limits, event integrity and no sensitive data leakage |
| Tenant members | List, change role, suspend/reactivate | Rust member administration workflow not yet implemented | Last-active-administrator concurrency tests, role transition matrix, audit coverage |
| Assignments | Navigation section exists in the reference shell | Product/API contract must be confirmed before claiming parity | Define requirements and permission model, then implement and test |
| Responsive RTL and accessibility | Persian RTL responsive client | Rust server-rendered shell exists | Keyboard-only, screen-reader labels, focus order, mobile viewport and contrast checks |

## Security invariants

- The API and PostgreSQL row-level security remain authoritative for identity, tenant membership, roles and data access. Hiding a control in HTML is not authorization.
- Browser-facing pages must not receive access tokens, refresh tokens, client secrets, database credentials or private storage credentials.
- Mutating cookie-authenticated requests must enforce exact same-origin checks and CSRF verification.
- OIDC state, nonce and PKCE verifier handling must be single-use and bound to the initiating browser session.
- Every tenant-scoped read and write must be tested with both authorized and unauthorized tenant identities.
- Evidence upload and report publication remain disabled until private object storage, malware scanning, immutable snapshots and archive controls are implemented and tested.
- Error pages must not reveal upstream response bodies, tokens, SQL details, or internal configuration.
- The portal must retain restrictive security headers, bounded request/response sizes, timeouts, and safe HTML escaping.

## Cutover checklist

A migration reviewer must verify all items against the same candidate commit:

1. [ ] Rust route and API coverage exists for every approved workflow above.
2. [ ] Each workflow has positive, negative, role, tenant-isolation and malformed-input tests.
3. [ ] Entra ID sign-in, callback, session refresh/expiry and logout pass against a dedicated test tenant.
4. [ ] Browser end-to-end tests pass on desktop and mobile viewports.
5. [ ] Persian RTL, keyboard navigation, focus visibility, labels and contrast are reviewed.
6. [ ] Evidence storage, malware scanning, PDF rendering and immutable report archive gates are either implemented and validated or explicitly remain disabled.
7. [ ] Rust release candidate builds reproducibly from the committed lockfile and passes dependency, container and secret-history checks.
8. [ ] A staging deployment is tested with non-production identities and synthetic data; rollback is rehearsed.
9. [ ] The product owner approves the parity report and cutover plan.
10. [ ] Only after all applicable gates pass may the legacy `portal/` directory, `portal/package.json`, `portal/package-lock.json`, `portal/vite.config.js`, and Node-based CI steps be removed.

## Current verified state

At the time this gate was added, the repository contains both `portal/` (JavaScript/Vite) and `portal-rust/` (Rust/Axum). TypeScript source/compiler configuration has already been removed, but JavaScript, Node.js and Vite remain in the legacy portal build. Rust workspace CI and PostgreSQL migration/RLS integration checks have passed on the current candidate commit; browser-level parity and staging validation are not complete.

This gate must be updated with commit-specific test evidence as workflows are migrated. A green compile or unit-test run alone does not satisfy feature parity.
