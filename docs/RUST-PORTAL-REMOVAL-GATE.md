# Rust Portal Migration — Legacy Removal Gate

Status: OPEN — legacy portal removal is blocked until functional parity is demonstrated.

## Objective

Retire the Node.js/Vite/browser-JavaScript portal and operate the enterprise assessment portal as a Rust-native, server-rendered application. Do not remove working user workflows merely to obtain a zero-JavaScript file scan.

## Confirmed legacy inventory

The migration branch currently contains these executable legacy frontend files:

- `portal/package.json` — Node.js package manifest; declares Vite and oidc-client-ts.
- `portal/package-lock.json` — npm dependency lockfile.
- `portal/vite.config.js` — Vite build configuration.
- `portal/public/config.js` — public browser OIDC/API configuration.
- `portal/src/main.js` — browser application, OIDC client, API calls, forms and workflow interactions.

The legacy HTML entrypoint is `portal/index.html`. The former portal stylesheet is `portal/src/style.css`. These are not JavaScript runtime dependencies, but their required presentation and accessibility behavior must be accounted for before retirement.

The Rust portal is under `portal-rust/`. Its Dockerfile builds and runs the Rust executable and does not copy the legacy portal tree.

## Parity gates — all required before deletion

1. Microsoft Entra ID Authorization Code + PKCE: server-side state and nonce validation, callback handling, token exchange, issuer/audience validation, safe redirect handling, and logout.
2. Server-side session lifecycle: opaque cookies, rotation/expiry, revocation, CSRF enforcement, and secure cookie attributes.
3. Tenant isolation and role enforcement: administrator, engagement manager, assessor, reviewer, and client viewer.
4. Engagement workflows: list, create, detail, selection, date validation and error handling.
5. Findings workflows: list, create/update, severity, likelihood, impact and remediation actions.
6. Controls: catalog, assessment creation, review, status and maturity.
7. Evidence: metadata, private upload/download, size/type validation, malware scanning and authorization. If file operations are not implemented, preserve an explicit unavailable state rather than implying support.
8. Reports: draft, preview, submit, approve, publish, authorized PDF export, and immutable/private artifact handling where required.
9. Audit: tenant-scoped event visibility, pagination and access restrictions.
10. Members: role changes, suspend/reactivate, protection of the final active administrator.
11. Persian RTL layout, responsive behavior, keyboard navigation, semantic HTML and accessibility.
12. Integration tests against a disposable test identity provider/API and PostgreSQL; negative authorization tests for cross-tenant access.
13. Security review, dependency audit, release container smoke tests and documented staging acceptance.

## Deletion sequence

Only after all gates above have passing evidence:

1. Switch deployment and release packaging to the Rust portal.
2. Remove the legacy portal from build, test, hosting and documentation references.
3. Delete `portal/src/main.js`, `portal/public/config.js`, `portal/vite.config.js`, `portal/package.json`, and `portal/package-lock.json`.
4. Remove obsolete `portal/index.html` and `portal/src/style.css` only after confirming their UI behavior is represented in Rust HTML/CSS.
5. Remove unused portal directory and any obsolete Node.js workflows or setup steps.
6. Run repository-wide searches for Node.js, npm, Vite, JavaScript/TypeScript build tooling, and browser runtime dependencies. Distinguish historical documentation from executable dependencies.
7. Run Rust format, Clippy with warnings denied, full tests, dependency audit, container build and hardened smoke tests.
8. Verify the release artifact contains only the approved Rust services and static CSS; do not publish until staging acceptance.

## Current verified blockers

- The Rust README explicitly records that tenant-aware API proxying and existing business workflows are not implemented.
- The Rust portal README says full browser-flow, tenant workflow and staging validation remain outstanding.
- The legacy portal README documents report and member workflows that are not yet exposed in Rust.
- The legacy portal still contains an OIDC browser client and active workflow code. Its removal now would be a breaking change.

## Release policy

No production deployment, merge, or destructive legacy-file deletion is authorized by this migration record. A successful Rust container build alone is not proof of feature parity.
