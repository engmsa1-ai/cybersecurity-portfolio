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

The repository still contains `portal/` as a JavaScript/Vite reference implementation and `portal-rust/` as the Rust/Axum candidate. TypeScript source/compiler configuration has been removed. The release-candidate workflow and dependency-security workflow have now stopped installing Node.js, running npm audit, building Vite assets, or packaging the legacy browser bundle; the Rust portal container no longer copies the legacy JavaScript config, and its runtime uses `APP_ENV` rather than the Node-specific `NODE_ENV`. The legacy `portal/` source, `package.json`, lockfile, Vite config, and browser JavaScript are intentionally retained only as a feature-parity reference until the Rust workflows pass the acceptance gates above. Therefore Node.js/Vite are removed from the current Rust release pipeline, but JavaScript/Vite source has not yet been fully deleted from the repository. For candidate commit `5b1011b428ab3a2dbc3df7ce09addc3e3d3803d7` (2027-01-02 verification), the Rust workspace quality/security workflow, dependency and supply-chain checks, PostgreSQL migration validation, repository quality, and full-history secret scan completed successfully. The release-candidate workflow was still pending at verification time. Browser-level parity and staging validation are not complete.

This gate must be updated with commit-specific test evidence as workflows are migrated. A green compile or unit-test run alone does not satisfy feature parity.


## Commit-specific CI evidence

Candidate: `5b1011b428ab3a2dbc3df7ce09addc3e3d3803d7`

Verified GitHub Actions results on 2027-01-02:

| Workflow | Result | Evidence |
|---|---|---|
| Rust workspace quality and security | Passed | Formatting, whitespace, Clippy with warnings denied, all workspace tests, all workspace targets build, Rust dependency audit |
| Dependency and supply-chain checks | Passed | Rust dependency audit |
| PostgreSQL migration validation | Passed | Ordered migrations, required schema/security controls, OIDC/session integration, tenant-administrator concurrency test |
| Repository quality | Passed | Workflow conclusion: success |
| Full Git history secret scan | Passed | Workflow conclusion: success |
| Build release candidate | Pending | No successful release-candidate result available at verification time |

These results validate the Rust workspace and database migration checks for this candidate commit; they do **not** establish full portal feature parity, Entra end-to-end behavior, browser accessibility, staging readiness, or permission to remove the legacy portal.

The legacy `portal/` JavaScript/Vite reference remains in the branch, including `portal/package.json` and `portal/vite.config.js`. Do not delete it until the parity and cutover checklist above is satisfied.
