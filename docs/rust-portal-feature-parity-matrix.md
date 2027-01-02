# Rust Portal Feature-Parity Matrix

**Latest implementation commit:** `eb933d418d2729ecc3514e2d7b98caadb871302d` (Rust evidence metadata workflow formatting; handler/render/test commits: `64b2d5b945464614cd30f65c0dcb34f334448cc3`, `82384946fbe17d0779beb6cd59ba88e7027f6d66`, `9812070b96270bb82eda344e00a9edf55a1f72f6`, `c0ba516339adc5dae04a8d54aae88f25694dcac5`).
**Latest implementation commit:** `52f18f33e2ba65f2ef191c2c5ce220f5addacea2` (Rust portal lifecycle parser formatting and validation; UI and route commits: `18131d5e694ffc2721c402d1023e03daf139b0ed`, `763a254ba700aefdbbb62ff22373509f62281d13`; parser/render tests: `c912f00b8cbe25c0a33a762580e067f2afe525d7`). Earlier API commits: `249cf3969e276a779932472ea5d75b54b49b53fa`, `173f3f11062885ac45c68d1e0bd0ea92ce4f4d85`, `763a254ba700aefdbbb62ff22373509f62281d13`, `18131d5e694ffc2721c402d1023e03daf139b0ed`).
**Repository:** `engmsa1-ai/cybersecurity-portfolio`
**Branch:** `migration/remove-typescript-rust-backend`
**PR:** #61 (Draft/Open; do not merge or deploy)
**Baseline commit:** `8660768ab2281fdbbc3ecee619b56be53c827381`

This matrix prevents the legacy browser portal from being removed based only on a successful Rust compilation. Statuses below are conservative and based on the migration documentation present at the baseline commit. A feature is not "complete" until its acceptance evidence is linked from CI or a reviewed test report.

## Status definitions

- **Implemented — needs acceptance evidence:** code is documented, but end-to-end parity/security proof is still required.
- **Partial:** a subset of the workflow exists; the legacy capability is not fully replaced.
- **Not migrated:** the legacy workflow has no equivalent Rust portal workflow.
- **Blocked:** required infrastructure or policy is not configured.

## Workflow matrix

| Capability | Legacy behavior | Rust replacement at baseline | Status | Required acceptance evidence |
|---|---|---|---|---|
| Sign-in / Entra ID | Browser OIDC Authorization Code + PKCE | Rust BFF forwards Entra start/callback/logout to API; API callback/token exchange/session issuance is documented | Partial | Dedicated Entra test tenant; PKCE S256, one-time state, nonce, issuer/audience/signature/expiry validation; callback replay and error tests |
| Session lifecycle | Browser OIDC session | Opaque server-side session, PostgreSQL lifecycle functions, CSRF digest checks, revocation | Implemented — needs acceptance evidence | Browser E2E for login, rotation, expiry, logout, revocation, cookie flags, CSRF and duplicate-cookie rejection |
| Tenant selection / isolation | Select tenant from authenticated identity and scope every request | Rust API/BFF architecture delegates principal and tenant authorization to API/RLS | Partial | Cross-tenant denial tests for every read/write route and forged tenant/engagement identifiers |
| Overview / dashboard | Tenant summary and navigation | RTL server-rendered shell and section routes | Partial | Route-by-route content parity, role visibility, empty/error/loading states, accessibility checks |
| Engagements | List, create, select and manage engagements | Rust API and portal UI support tenant-scoped list/create and role-gated lifecycle transitions (draft→active/cancelled, active→in_review/cancelled, in_review→active/completed/cancelled); portal form enforces CSRF/Origin and the API enforces management role, optimistic expected-status matching, and an atomic audit event | Partial | PostgreSQL-backed API integration, browser list/create/select/transition parity, concurrency conflict test, role/tenant isolation and full lifecycle audit verification |
| Findings | List and create/update findings | Rust API supports tenant/engagement-scoped list/create/update, role checks, owner-assignment validation and closed-engagement protections; Rust portal provides finding list/create and remediation-action list/create/update forms with role and CSRF/Origin checks | Partial | PostgreSQL-backed API integration, full finding update UI, role/tenant matrix, remediation workflow E2E and audit coverage |
| Controls / assessments | Control catalog, assessment, reviewer assignment and review | Rust API and portal support control definitions, assessment list/create/update, reviewer assignment, accept/reject review, bounded form validation, role separation and CSRF/Origin forwarding | Partial — workflow implemented; acceptance pending | PostgreSQL-backed lifecycle tests, reviewer/assessor separation matrix, concurrency, tenant/scope isolation, audit completeness and browser E2E |
| Evidence metadata | Create and view evidence metadata | Rust API and portal support tenant/engagement-scoped evidence metadata creation/listing, sensitivity and retention metadata, strict media-type/filename/size validation; storage bytes and keys are not exposed | Implemented — needs acceptance evidence | PostgreSQL-backed CRUD/role tests, audit verification and browser E2E |
| Evidence files | Upload/download evidence | No secure file lifecycle established | Blocked | Private object storage, signed/authorized transfer, size/type limits, malware quarantine, retention/deletion and audit tests |
| Reports list | Tenant-scoped report list and versions/statuses | Rust portal retrieves and validates a bounded report-list response through same-origin BFF | Implemented — needs acceptance evidence | Contract tests, pagination/size limits, role/tenant isolation and browser E2E |
| Report preview | Authorized report preview | Same-origin authenticated preview proxy | Implemented — needs acceptance evidence | Cross-tenant denial, reviewer/author policy, cache/content-type/disposition and audit tests |
| Report creation / submission / review / publication | Create, submit, approve and publish report | Rust API and portal support report record creation, submit and approve actions with author/reviewer role gates, version allocation and database-triggered audit; final publication remains intentionally disabled | Partial | Immutable report snapshot/evidence attachment, reviewer separation E2E, rejected-report lifecycle, publication authorization and persistence tests |
| PDF export | On-demand PDF export | Rust report workflow has documented PDF/internationalization limitations | Partial / blocked | Persian/Arabic shaping + bidi layout, mixed-direction generated-PDF tests, authorization, size limits and safe headers |
| Audit trail | Tenant audit view | Rust portal provides tenant-scoped audit view; finding mutations write audit events transactionally; database tests verify rollback on audit failure and append-only UPDATE/DELETE rejection; report events are database-triggered | Partial | Verify runtime grants/RLS, extend event coverage to every mutation, add audit filters/pagination and browser authorization tests |
| Assignments | Assignment list and lifecycle | Rust server-rendered, tenant/engagement-scoped list plus create/revoke forms; BFF validates bounded responses, handlers enforce role limits and CSRF/Origin, API enforces manager authorization and RLS. | Partial — implementation present, acceptance pending | Confirm create/revoke integration test in current CI; browser authorization tests for administrator/engagement manager/non-manager, persisted audit evidence and full lifecycle E2E |
| Member directory | Tenant member list, role/status filters and keyset pagination | Rust route and bounded/validated API response are documented | Implemented — needs acceptance evidence | Browser E2E, cursor tampering, duplicate IDs, escaping, tenant isolation and pagination tests |
| Member role/status changes | Admin changes roles and suspends/reactivates members | Rust same-origin form handlers with CSRF/Origin checks and allowlisted values; API lifecycle protects final active admin | Implemented — needs acceptance evidence | Admin/non-admin matrix, last-admin invariant, race/concurrency and audit tests |
| Invitations | Invite members to tenant | Not included in Rust member workflow | Not migrated | Invitation creation, expiry, one-time acceptance, domain policy and audit tests |
| Accessibility / RTL | Persian RTL responsive interface | RTL shell and CSS exist | Partial | Keyboard-only flow, semantic labels, contrast, screen-reader checks, responsive snapshots |
| Runtime / packaging | Vite static build and browser JavaScript | Rust server-rendered Axum portal, locked Cargo workspace and non-root container exist; legacy Vite package remains in repository and CI still validates its build | Partial | Switch all supported CI/release/deployment workflows to Rust only, complete container smoke test/read-only filesystem/no-capabilities checks, SBOM/provenance and artifact inspection before removing legacy assets |

## New PostgreSQL audit evidence

- `database/tests/finding_audit_atomicity.sql` exercises both create and update transaction contracts: an audit foreign-key failure must roll back the matching finding mutation; successful operations must leave the matching audit event.
- `database/tests/audit_events_append_only.sql` verifies that UPDATE and DELETE are rejected and the original event remains intact.
- Both scripts are wired into `.github/workflows/postgres-migrations.yml` on the disposable PostgreSQL 16 database. They are acceptance tests, not a substitute for API-level integration and role/RLS tests; CI must pass on the current head before marking them validated.

## Mandatory exit gates

1. Replace every **Not migrated**, **Partial**, and **Blocked** workflow in scope with an explicitly tested Rust implementation, or explicitly remove that capability from the approved release scope and UI.
2. Link each acceptance artifact to a test name, CI run, or reviewed evidence document. A README statement alone is not test evidence.
3. Run role-based browser end-to-end tests, including tenant administrator, reviewer, author, and read-only member roles where applicable.
4. Verify all mutations require server-side authorization, same-origin/CSRF protection for cookie sessions, input validation, bounded request bodies, and auditable outcomes.
5. Verify all tenant and engagement identifiers are authorized server-side; never rely on hidden UI controls.
6. Complete Entra ID integration against a dedicated test tenant. Do not substitute mocked identity tests for provider integration.
7. Complete secure evidence storage and Persian/Arabic PDF requirements before enabling those features.
8. Update CI, Docker, deployment manifests, documentation, and repository checks to use the Rust portal only.
9. Search the full repository and reachable Git history for legacy runtime references. The five legacy portal files must remain until parity and acceptance gates pass.
10. Keep PR #61 Draft/Open. No merge, production deployment, or customer-data use is authorized by this matrix.

## Immediate engineering sequence

- **P0 — identity/session:** complete Entra integration and browser E2E for PKCE, state, nonce, session rotation, CSRF, logout and revocation.
- **P0 — tenant authorization:** build a route/role/tenant matrix and automated cross-tenant denial tests for every endpoint.
- **P1 — core business workflows:** implement and test engagements, findings, control assessment/review, assignments and audit.
- **P1 — evidence/report lifecycle:** implement private evidence storage and complete report state transitions; keep unsupported operations disabled.
- **P1 — localization/accessibility:** deliver Persian/Arabic PDF shaping/bidi tests and portal accessibility checks.
- **P2 — legacy retirement:** only after all gates pass, remove legacy manifests/assets and migrate CI/container/deployment references; then run a clean Rust-only build and repository-wide forbidden-tool scan.

## Reproducible dependency resolution

At the current migration branch, the workspace `Cargo.lock` is committed. The Rust quality and dependency-audit workflows now fail closed if it is absent and run `cargo metadata --locked`; they no longer generate a temporary lockfile during CI. This ensures that formatting, lint, tests, builds, and advisory scans evaluate the reviewed dependency graph rather than silently resolving a different graph.

Release-candidate packaging already requires the committed lockfile and runs locked metadata, lint, tests, release builds, container smoke checks, and checksum packaging. A passing release-candidate workflow still does not authorize deployment or merge; the feature-parity and identity/storage gates above remain controlling.

## CI baseline snapshot

At the baseline commit, the following checks were observed:

- Documentation/defensive artifact validation: **success**.
- PostgreSQL migration and tenant RLS integration: **success**.
- Git history secret scan: **success**.
- Existing legacy portal build validation: **success** (this confirms the transitional Vite app still builds; it does not prove Rust parity).
- Rust workspace build/lint/tests: **in progress**.
- Rust dependency audit: **in progress**.
- Ordered PostgreSQL migration validation: **in progress**.
- Release-candidate workflow: **pending**.

Recheck the current commit's GitHub Actions status before making any release decision.

## Engagement lifecycle engineering update

- `backend-rust/src/routes/engagements.rs` now exposes a lifecycle transition handler with an explicit allowlist; completed and cancelled engagements are terminal.
- The request includes `expectedStatus`, so stale concurrent updates return a conflict instead of silently overwriting a newer state.
- The transition and `engagement.status_changed` audit event share one tenant-scoped SQL transaction; audit failure prevents the lifecycle change from committing.
- The route is exposed at `PATCH /api/v1/tenants/{tenant_id}/engagements/{engagement_id}/status`.
- Unit tests cover allowed/forbidden transitions and strict request deserialization. PostgreSQL-backed handler tests, browser workflow parity, and CI validation on the new head remain outstanding.

## Portal lifecycle UI update

- The Rust portal now renders lifecycle controls for tenant administrators and engagement managers while an engagement is in a non-terminal state.
- The form posts an explicit expected status and proposed status; the portal validates the form shape, cookie, Origin, and CSRF token before proxying a PATCH to the Rust API.
- Parser and rendering tests cover duplicate/unknown fields, invalid terminal transitions, and presence of the manager-only form. Full request-to-database integration and real Entra browser testing remain acceptance gates.

## Report workflow UI update

- Rust portal report rows now expose draft submission to tenant administrators and engagement managers.
- In-review approval is rendered only for tenant administrators/reviewers and not for the report author.
- The action handler validates tenant, engagement and report UUIDs, role, single CSRF form field, session cookie, Origin, and forwards the action to the Rust API.
- The API remains the authority for reviewer assignment and final state transition; portal visibility does not replace backend authorization.
- Render tests cover submit eligibility and prevention of self-approval UI. Full request-to-database and browser E2E tests remain outstanding.

## Evidence metadata portal update

- The Rust portal now supports registering evidence metadata through a role-gated form and CSRF/Origin-protected POST handler.
- The form validates evidence category, filename, media type, byte-size limit, and sensitivity before proxying to the Rust API.
- It deliberately does not upload or expose a file: the backend currently returns `storage_not_configured` and does not issue upload URLs until private object storage and malware scanning are configured.
- Unit tests cover invalid size, unknown form fields, and the assessor-facing metadata form. Binary upload, private object storage, malware scanning, and download authorization remain release blockers.
