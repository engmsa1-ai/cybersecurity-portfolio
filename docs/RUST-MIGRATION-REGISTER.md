# Rust Module Migration Register

**Status:** Incremental migration in progress  
**Migration strategy:** Preserve the existing HTTP contract, port one bounded capability at a time, verify parity, then retire the legacy implementation only after evidence supports cutover.  
**Current safety posture:** No production deployment, no traffic cutover, and no deletion of the TypeScript implementation in this phase.

## Architecture boundaries

| Area | Current implementation | Target decision |
|---|---|---|
| API runtime and business rules | TypeScript/Fastify plus an expanding Rust/Axum API | Rust/Axum is the target API runtime. Keep the old service available until route-level parity and operational gates pass. |
| Browser portal | JavaScript, HTML, CSS, Vite, OIDC browser client | Keep browser/UI work in JavaScript/TypeScript. Rust is not a replacement for DOM and browser integration. Consider Rust/WASM only for isolated CPU-heavy shared logic with a measured benefit. |
| Database schema, RLS, triggers and security-definer functions | PostgreSQL SQL and PL/pgSQL | Keep database invariants in PostgreSQL. Rust calls the reviewed database boundary; do not translate RLS or transactional constraints into application-only checks. |
| Repository validation utilities | Python scripts under `tools/` | Keep as Python while they remain repository QA/fixture validators. Port only if a specific tool becomes a production runtime component or a measured maintenance issue justifies it. |
| CI/CD and packaging | GitHub Actions YAML, Dockerfiles, shell/PowerShell | Keep native declarative/build formats. Rust is for executable application logic, not workflow definitions or container manifests. |

## Module inventory and migration order

| Capability | Legacy module | Rust target | Status / acceptance gate |
|---|---|---|---|
| Process startup and configuration | `backend/src/server.ts`, `app.ts`, `config.ts` | `backend-rust/src/main.rs`, `config.rs`, `lib.rs` | Rust implementation exists; finish config parity, graceful shutdown, readiness and production preflight tests. |
| Database access | `backend/src/db.ts` | `backend-rust/src/db.rs`, `tenant_context.rs` | Rust implementation exists; validate transaction-local tenant context reset, pool reuse and least-privilege runtime role. |
| Entra/OIDC authentication | `backend/src/auth/oidc.ts`, `entra-claims.ts`, `auth-plugin.ts` | `backend-rust/src/auth/entra.rs` | Rust verifier exists; live Entra issuer/audience/scope/expiry/tenant and key-rotation integration evidence remains required. |
| Current identity / memberships | `backend/src/routes/me.ts` | `identity.rs`, `routes/identity.rs` | **Phase 2 in progress:** preserve the legacy nullable `displayName` and `email` fields and omit the extra membership `status` field; add JSON contract test. PostgreSQL-backed identity/RLS test remains required. |
| Tenant directory | Existing API tenant resolution | `routes/tenants.rs` | Rust implementation exists; verify pagination and cross-tenant isolation. |
| Membership directory and lifecycle | `backend/src/routes/members.ts`, `membership-policy.ts` | `routes/membership_directory.rs`, `routes/memberships.rs` | **Phase 1 in progress:** preserve portal `/members` URLs and snake_case directory fields; make PATCH role/status independently optional while preserving omitted values; retain database-enforced last-admin protection and audit. |
| Engagements | `backend/src/routes/engagements.ts` | `routes/engagements.rs` | Rust implementation exists; compare request validation, response schema, status transitions and authorization. |
| Engagement assignments | `backend/src/routes/assignments.ts`, `assignment-policy.ts` | `routes/assignments.rs` | Rust role-grant matrix tests exist; revocation response now matches the legacy API shape. Authenticated route/DB audit integration coverage remains a follow-up gate. |
| Scope items | No separate legacy route in current tree | `routes/scope_items.rs` | Rust capability; verify it is intentionally new and not an accidental omission in the portal/API contract. |
| Findings | `backend/src/routes/findings.ts` | `routes/findings.rs` | Rust route implements list/create/update; PostgreSQL migration 011 enforces assignment-aware writes and emits append-only created/updated audit events with transaction request IDs. Remaining: authenticated PostgreSQL route-level create/update parity and transition matrix coverage. |
| Remediation | `backend/src/routes/remediation.ts` | `routes/remediation.rs` | Rust list/create/update exists; request parsing now accepts portal `dueDate`/`ownerUserId` camelCase and snake_case aliases. PostgreSQL migration 011 enforces assigned-owner/role rules and append-only audit events. Remaining: authenticated PostgreSQL route-level lifecycle and transition matrix coverage. |
| Control assessments | `backend/src/routes/control-assessments.ts` | `routes/control_assessments.rs` | Rust implementation exists; verify separation of duties and review transitions. |
| Evidence metadata and lifecycle | `backend/src/routes/evidence.ts` | `routes/evidence.rs` | Rust now covers list/create/detail metadata routes; create DTO accepts portal camelCase (`evidenceType`, `mediaType`, `byteSize`, `controlAssessmentId`, `retentionUntil`) plus snake_case aliases; evidence audit includes transaction request ID. Private object storage, short-lived transfer, checksum, quarantine worker, scanner integration and retention execution remain release blockers. |
| Reports and workflow | `backend/src/routes/reports.ts` | `routes/reports.rs` | Rust list/create/workflow responses preserve the legacy snake_case report JSON contract. The create response now has its own DTO matching the legacy INSERT projection exactly (without approval/rejection-only fields); the list DTO likewise matches its legacy projection. Client viewers see published reports only. Report lifecycle authorization is codified in a role matrix and reinforced by migration 012 database guards. Rust relies on the migration's single correlated audit trigger rather than duplicating route-level inserts (the legacy route currently issues extra manual audit inserts in addition to the trigger). The list DTO now matches the legacy Fastify projection exactly and excludes rejection-only/internal fields; client_viewer report lists are filtered to published records only (closing a cross-role data-visibility gap). Publication remains fail-closed. Immutable signed archive, private storage, Unicode-safe PDF rendering and authenticated lifecycle integration parity remain incomplete. Rust now mounts the legacy tenant-scoped PDF endpoint as an authenticated, report-visibility-checked fail-closed route returning 503 until secure artifact infrastructure is available. |
| Audit events | `backend/src/routes/audit.ts` | `routes/audit.rs` | Rust route exists; prove append-only behavior, retention, pagination and audit completeness. |
| PDF/report rendering | Existing backend dependency / report workflow | Rust report service (not yet certified) | Keep behind an explicit artifact boundary; validate Persian/English fonts and deterministic output before replacing any renderer. |

## Phase 1 change set — membership lifecycle

The first migration slice is the membership lifecycle because it is bounded, security-sensitive, and already has a database-enforced transactional boundary.

1. Add Rust route aliases for the portal's existing `GET /tenants/:tenantId/members` and `PATCH /tenants/:tenantId/members/:membershipId` contract. Keep the newer `/memberships` paths too.
2. Preserve the legacy directory response field names (`user_id`, `display_name`, `created_at`) that the current portal reads.
3. Make membership PATCH accept either `role` or `status` alone. Read the current row inside the tenant-scoped transaction and preserve the omitted value.
4. Continue to delegate the final update to `membership_private.app_update_tenant_membership`, which serializes tenant lifecycle changes, prevents self-role changes, protects the last active administrator, and appends the audit event.
5. Add unauthenticated route checks and serializer/partial-update unit tests. Run Rust formatting, Clippy, unit tests, PostgreSQL/RLS integration tests, and portal build before declaring this slice complete.

## Phase 2 change set — identity and Entra parity

1. Match the existing `GET /me` response exactly: camelCase portal fields, nullable email/displayName, and membership objects containing tenantId, tenantName and role only.
2. Keep identity resolution inside a transaction; set the transaction-local `app.user_id` before reading RLS-protected memberships.
3. Match the existing Entra delegated-scope setting by validating `OIDC_REQUIRED_SCOPE` against the approved `access_as_user` scope, and require an exact whitespace-delimited scope token rather than a substring.
4. Keep issuer and audience verification, tenant binding, v2 token version, approved SPA client (`azp`), RS256-only signatures, expiry validation, and bounded JWKS caching.
5. Reject access tokens whose required `iat` claim is more than 60 seconds in the future, while retaining the JWT library's expiry validation. The bounded clock-skew rule has a regression test for the exact boundary and overflow input.
6. Complete live Entra and PostgreSQL-backed HTTP tests before marking the module complete.

## Findings and remediation parity hardening

- Remediation request DTOs accept the existing portal's `dueDate` JSON field and the Rust API's `due_date` alias; the optional owner field similarly accepts `ownerUserId` and `owner_user_id`.
- Regression tests cover both naming conventions, PATCH payload parsing, empty updates, invalid dates and unsupported states.
- The router's security-header test now exercises unauthenticated GET/POST/PATCH requests for findings and remediation routes, proving that these endpoints are mounted behind authentication.
- Finding and remediation write auditing is enforced by PostgreSQL migration 011 triggers, not duplicate application inserts. Those triggers read the transaction-local `app.request_id` generated by the Rust tenant context and append immutable audit records.
- The next acceptance gate is an authenticated PostgreSQL HTTP lifecycle test that exercises create/update operations and verifies both authorization behavior and audit rows using the least-privilege runtime role.

## PDF export route parity (fail-closed)

- Added the tenant-scoped `GET /api/v1/tenants/{tenant_id}/reports/{report_id}/pdf` route corresponding to the legacy PDF export capability.
- The route validates UUIDs, requires an active tenant membership, verifies report existence, and applies the same client-viewer published-only visibility rule as HTML preview.
- It deliberately returns `503 Service Unavailable` after authorization until Unicode-safe rendering, private immutable artifact storage, and signed archive infrastructure are implemented. It does not emit a placeholder or unsigned file and does not claim that a PDF was generated.
- Mounted the route in Axum, added an unauthenticated route-guard case, and aligned the OpenAPI contract to the fail-closed behavior.

## Report draft response and lifecycle authorization parity

- Compared the Rust draft-creation `RETURNING` projection with the legacy Fastify insert response. Rust previously reused the full report DTO, exposing approval/rejection fields that the legacy create response does not return.
- Added a dedicated `ReportCreateItem` DTO and narrowed SQL `RETURNING` to the exact legacy fields: `id`, `engagement_id`, `report_version`, `status`, `generated_by`, `generated_at`, and `created_at`.
- Updated OpenAPI to use a strict `AssessmentReportCreateItem` schema with `additionalProperties: false`.
- Added serialization regression coverage for exact create-response fields and a role-matrix test covering create, submit, and approve/reject capabilities.
- Database migration 012 remains the authoritative enforcement boundary, including assigned manager/assessor creation and assigned reviewer decisions. Rust route checks provide early denial; database guards remain decisive.

## Report lifecycle route authentication coverage

- Expanded the unauthenticated router guard suite to exercise each mounted report lifecycle endpoint independently: list, draft creation, submit, HTML preview, approve, reject, publication, and PDF export.
- Each protected route must reject a request without a bearer token before attempting tenant database access; the test also checks the shared no-store and browser security headers.
- The reject handler now uses the same centralized `can_decide_report` policy helper as approval, preventing authorization policy drift between the two decision paths. PostgreSQL migration 012 remains the authoritative role, assignment, and separation-of-duties enforcement layer.
- This is route-level negative-path coverage only; authenticated state-transition and assignment tests against PostgreSQL remain part of the next integration gate.

## Report audit trigger parity correction

- Inspected `database/migrations/012_report_workflow_authorization.sql` and confirmed that `assessment_reports_audit_write` already appends immutable, request-correlated audit rows for report INSERT and UPDATE transitions.
- Removed the newly introduced route-level audit INSERT helper from Rust report handlers. Keeping both paths would have emitted duplicate audit events for every draft creation, submission, approval, and rejection.
- Rust now relies on the authoritative database trigger, which also records transition metadata and enforces the append-only audit model.
- The report lifecycle remains transactionally atomic: the report mutation and trigger-generated audit row commit or roll back together.

## Report list authorization and response-shape correction

- Compared the Rust report-list handler with the legacy Fastify query and found two parity/security defects: Rust returned report rows to client viewers regardless of publication status, and its shared DTO exposed rejection metadata absent from the legacy list projection.
- Added a dedicated `ReportListItem` DTO matching the legacy selected columns exactly.
- Added a database predicate that returns only `published` reports to `client_viewer`; internal tenant roles retain their existing visibility.
- Added regression coverage for the exact snake_case list projection and the client-viewer visibility policy.
- This is a targeted authorization correction, not a claim that the report workflow or publication pipeline is production complete.

## Evidence and report API contract hardening

- Evidence create payloads now accept the portal's camelCase JSON names and preserve snake_case aliases for Rust clients; regression tests cover both forms.
- Added the missing tenant-scoped evidence detail endpoint `GET /api/v1/tenants/{tenant_id}/engagements/{engagement_id}/evidence/{evidence_id}`. It checks tenant membership, engagement visibility and non-client-viewer role, and never returns the private storage object key or file bytes.
- Evidence metadata registration audit rows now carry the transaction-local `app.request_id`, matching the report/finding/remediation audit correlation approach.
- Added unauthenticated route-guard coverage for evidence list/create/detail and report list/create/publication routes.
- Removed Rust's camelCase serialization override from report DTOs: the legacy Fastify API returns PostgreSQL snake_case row fields, so Rust now preserves `report_version`, `engagement_id`, and related field names. A serialization regression test locks this contract.
- Evidence upload remains deliberately unavailable. The API registers metadata only; no presigned URL, file transfer, or claim of malware scanning is exposed until private storage and a scanner worker are actually configured.

## Cross-cutting request correlation

- After an active tenant membership is verified, `begin_for_tenant` creates a transaction-local UUID and stores it in `app.request_id`.
- Database lifecycle functions and audit triggers can use the same request identifier without trusting a client-supplied value.
- The membership lifecycle HTTP integration test verifies that resulting audit events carry a request ID; engagement creation reads the same transaction-local setting.
- The request identifier is transaction-local and resets automatically when the transaction completes, preventing pooled-connection leakage.

## Required migration controls

- Do not use a big-bang rewrite. Keep legacy and Rust implementations available until contract tests and staged verification pass.
- Keep API paths, status codes, error envelopes, field names, pagination behavior and security semantics compatible unless a separately versioned API change is approved.
- Add characterization tests against legacy behavior before changing a module; test success, validation errors, unauthorized access, cross-tenant access, concurrency and rollback.
- Prefer one-way database writes through the Rust service during a cutover. Avoid uncoordinated dual writes.
- Use feature flags or route-level proxying for staged traffic movement. Shadow comparison must not duplicate side effects.
- Do not remove TypeScript modules until all callers use Rust, parity tests pass, observability is healthy, and rollback has been rehearsed.
- Do not claim that a module is migrated merely because a Rust file exists. Mark it complete only after behavioral parity, integration tests and operational evidence.
- Keep production deployment disabled until the enterprise release P0 register is closed and the owner explicitly approves the release.

## Completion definition

A module is considered migrated only when:
1. its API contract is documented and version-compatible;
2. positive, negative, authorization, tenant-isolation and concurrency tests pass;
3. database transactions and audit events are verified;
4. telemetry and rollback are ready;
5. the Rust implementation has passed CI on the intended release commit;
6. legacy code can be retired without breaking any known consumer.

## Report publication precondition hardening

- The fail-closed publication route now validates both tenant and report UUIDs instead of ignoring the report identifier.
- It verifies the report exists inside the authorized tenant context and returns 404 for an unknown report.
- Publication is only eligible from the approved state; other states return 409 Conflict before the archive-not-configured response.
- The route remains disabled with 503 Service Unavailable for approved reports until immutable snapshot generation, private archive storage and signed publication are implemented.
- Added a focused state-precondition unit test and documented the 400, 404, 409 and 503 OpenAPI responses.

## Evidence metadata security regression coverage

- Added serialization tests that explicitly forbid private storage object keys, upload/download URLs and file bytes from the public evidence metadata DTO.
- Added a regression test locking the upload-availability response to disabled with the storage-not-configured state until private storage is actually configured.
- Expanded filename validation tests to cover Windows path separators and literal control characters, in addition to empty, traversal-style and oversized names.
- These are metadata/API boundary tests only. They do not claim that object storage, upload transfer, malware scanning, quarantine processing or retention workers are implemented.

## Report workflow validation boundary regression coverage

- Added explicit Unicode-aware rejection-reason boundary tests. Minimum and maximum lengths are measured after trimming and in Unicode scalar values, including exact 2,000-character acceptance and 2,001-character rejection boundaries, matching the route validator and database constraint semantics.
- Expanded publication-state regression coverage to reject uppercase, empty and unknown states as well as all known non-approved workflow states.
- These tests verify input and state preconditions only. They do not enable publication or replace authenticated PostgreSQL workflow integration coverage.


## Evidence metadata validation boundary regression coverage

- Added explicit evidence byte-size boundary tests: 1 byte and the configured 25,000,000-byte maximum are accepted; zero, negative values and values above the maximum are rejected.
- Added Unicode filename boundary coverage: the 255-scalar limit is measured after trimming and rejects 256 scalar values.
- Added MIME allowlist regression coverage proving case-insensitive matching while rejecting MIME parameters and unapproved executable media types.
- These tests validate metadata input only. They do not inspect file contents or establish that uploads, content-type sniffing, malware scanning, quarantine processing, or private object storage are operational.
