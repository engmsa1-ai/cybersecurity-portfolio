# Rust Enterprise Engineering — 100-Stage Execution Ledger
Date: 2026-12-31
Repository: engmsa1-ai/cybersecurity-portfolio
Branch: migration/remove-typescript-rust-backend
Reviewed PR: #61
Reviewed head: 7087f50e65f4254036069bcd67216c3063d2fdcf

## Scope and evidence rules

This ledger is the execution plan and evidence register for the next 100 engineering stages. A stage is marked VERIFIED only when its implementation and corresponding test or external evidence are available. A workflow being in progress is not a pass. Documentation of a control is not implementation of that control. No merge, production deployment, customer onboarding, or destructive legacy-source removal is authorized by this ledger.

At review time, PR #61 is open, Draft, and not merged. The Rust-native portal has server-rendered pages and a same-origin BFF, but its home and section routes are directly registered without session-validation middleware. Those routes must not be treated as authenticated or production-ready. The BFF forwards authentication/session/CSRF headers to the API; the API remains the authority for identity and authorization. The current Rust portal is a shell, not a complete set of authenticated business workflows.

## Verified evidence at reviewed head

- Full-history secret scan: completed successfully.
- PostgreSQL migration and tenant RLS integration workflow: completed successfully.
- Repository quality documentation/defensive checks: completed successfully.
- Existing portal frontend build validation: completed successfully (this still uses Node/Vite as a transitional compatibility check).
- On earlier reviewed commits, Rust formatting, Clippy, workspace tests/build, PostgreSQL migration/RLS, dependency audits, Git history scan, and transitional frontend build had passed; those results do not establish the status of the current head.
- The latest observed repository-quality run failed only because the ledger contained two consecutive blank lines (MD012); that whitespace issue was corrected in commit `563e8dd9f13c8189ba953482cb2ee2661ec33a98`.
- Exact-head CI for `7087f50e65f4254036069bcd67216c3063d2fdcf` has not yet been observed to completion. Treat all checks as pending until the current SHA reports results.

## 100 stages

Status vocabulary: VERIFIED = evidence observed; PARTIAL = foundation exists but acceptance incomplete; BLOCKED = prerequisite or implementation gap; PLANNED = not yet evidenced.

### A. Identity, sessions, and browser protection (1–15)
1. PARTIAL — Keep Entra OIDC authorization-code flow with PKCE and exact redirect URI allowlist.
1. PARTIAL — Verify issuer, audience, tenant, signature, key rotation, nonce, and state in the API.
1. PARTIAL — Keep OIDC state and nonce short-lived, browser-bound, and single-use.
1. PARTIAL — Store only opaque session-token digests in PostgreSQL.
1. PARTIAL — Bound session lifetime and reject expired, revoked, deleted-user, and inactive-user sessions.
1. PARTIAL — Use host-only Secure HttpOnly session cookies with explicit SameSite policy.
1. PARTIAL — Bind CSRF tokens to the server-side session and reject duplicate/malformed headers.
1. PARTIAL — Added portal middleware that validates the session by calling the Rust API `/api/v1/me`; anonymous requests redirect to Entra and upstream failures fail closed. Exact-head CI is pending.
1. BLOCKED — Redirect unauthenticated browser navigation to Entra start without leaking callback parameters.
1. BLOCKED — Add explicit authenticated logout flow and reliable cookie/session revocation.
1. PLANNED — Add idle timeout and absolute timeout behavior with clear user experience.
1. PLANNED — Add session rotation after authentication and privilege changes.
1. PLANNED — Add concurrent-session policy and administrative revocation.
1. PLANNED — Add browser end-to-end tests for login, callback, expiry, logout, and replay rejection.
1. PLANNED — Verify MFA and account-recovery policy in a non-production Entra tenant.

### B. BFF, HTTP, and application boundary (16–30)
1. PARTIAL — Restrict BFF destinations to the configured API origin.
1. PARTIAL — Restrict forwarded HTTP methods and route prefixes.
1. PARTIAL — Disable upstream redirects and preserve multiple Set-Cookie headers separately.
1. PARTIAL — Enforce request and response size limits and upstream timeouts.
1. PARTIAL — Use request-header allowlisting and avoid forwarding Host or arbitrary forwarding headers.
1. PARTIAL — Added BFF rejection for encoded slash/backslash/NUL/percent, raw backslash/NUL, and double-encoding path ambiguities, with unit tests; CI for the new commit is not yet available.
1. PLANNED — Verify URL normalization cannot escape the allowed API path namespace.
1. PLANNED — Add per-route content-type and body-schema validation at the API boundary.
1. PLANNED — Add request correlation IDs with strict validation and safe propagation.
1. PLANNED — Add structured redaction for authorization, cookies, tokens, OIDC codes, and personal data.
1. PLANNED — Add configurable per-user and per-IP rate limits with trusted-proxy rules.
1. PLANNED — Add bounded concurrency and backpressure for upstream calls.
1. PLANNED — Add safe error mapping that never returns upstream internals.
1. PLANNED — Add timeout, cancellation, and disconnect propagation tests.
1. PLANNED — Add fuzz/property tests for BFF target parsing and security-sensitive headers.

### C. Tenant isolation and authorization (31–40)
1. VERIFIED — Existing PostgreSQL tenant RLS integration workflow passed at reviewed head.
1. PARTIAL — Keep tenant identity derived from authenticated server-side principal, never request-supplied tenant IDs.
1. PLANNED — Build a route-by-route role and tenant authorization matrix.
1. PLANNED — Add cross-tenant read denial tests for every tenant-owned resource.
1. PLANNED — Add cross-tenant write, update, delete, and bulk-operation denial tests.
1. PLANNED — Test nested-resource and relationship authorization to prevent IDOR.
1. PLANNED — Verify background jobs preserve tenant context and cannot cross tenant boundaries.
1. PLANNED — Verify exports, reports, search, and aggregate endpoints enforce tenant scope.
1. PLANNED — Test tenant isolation using the least-privileged production runtime database role.
1. PLANNED — Obtain independent review of tenant boundary and authorization design.

### D. PostgreSQL and data lifecycle (41–50)
1. VERIFIED — Migration/RLS integration passed in the reviewed CI workflow.
1. PARTIAL — Preserve separate migration identity and runtime identity.
1. PLANNED — Prove runtime role is not table owner and lacks BYPASSRLS.
1. PLANNED — Verify all SECURITY DEFINER functions pin a safe search_path and have narrow EXECUTE grants.
1. PLANNED — Add migration rollback/forward-recovery procedures and compatibility tests.
1. PLANNED — Add indexes and query-plan checks for tenant-scoped high-volume tables.
1. PLANNED — Add transaction boundaries and concurrency tests for critical workflows.
1. PLANNED — Define retention, archival, and deletion policy for tenant records.
1. PLANNED — Add backup encryption, point-in-time recovery, and restore drills.
1. PLANNED — Add data integrity checks and audit trails for privileged mutations.

### E. Authenticated enterprise portal workflows (51–60)
1. PARTIAL — Rust server-rendered Persian RTL portal shell exists.
1. PARTIAL — Overview and section routes now use the session-validation middleware; integration tests were added, but exact-head CI is pending.
1. PLANNED — Add authenticated organization profile and member management.
1. PLANNED — Add engagement and assessment lifecycle screens.
1. PLANNED — Add findings, severity, ownership, remediation, and status workflows.
1. PLANNED — Add controls, evidence metadata, and control-to-finding relationships.
1. PLANNED — Add assignments, comments, approvals, and activity history.
1. PLANNED — Add tenant-aware dashboard queries and safe pagination/filtering.
1. PLANNED — Add accessible keyboard navigation, RTL review, and responsive behavior.
1. PLANNED — Complete workflow parity and acceptance tests against approved product requirements.

### F. Evidence, reports, and publication (61–68)
1. PARTIAL — Evidence metadata registration exists; it is not equivalent to secure file upload.
1. BLOCKED — Implement private object storage with tenant-scoped upload/download authorization.
1. PLANNED — Add quarantine and malware scanning before evidence becomes accessible.
1. PLANNED — Add file type, size, checksum, and content validation.
1. PLANNED — Add retention, legal hold, deletion, and access audit for evidence.
1. PARTIAL — On-demand PDF export exists; immutable report archive is not complete.
1. PLANNED — Validate Persian glyph coverage, shaping, pagination, and RTL rendering with representative documents.
1. BLOCKED — Keep report publication disabled until immutable snapshots, private archive, integrity verification, and approval separation are tested.

### G. Supply chain, containers, and release engineering (69–78)
1. PARTIAL — Rust dependency audit workflow is configured; reviewed run was still in progress.
1. PARTIAL — Existing Node/Vite portal dependency audit is a transitional check, not evidence of full JS removal.
1. PLANNED — Pin toolchains and action versions and document update policy.
1. PLANNED — Generate SBOM for each release candidate and verify dependency provenance.
1. PLANNED — Build reproducible release artifacts and record cryptographic checksums.
1. PLANNED — Build minimal non-root API and portal containers.
1. PLANNED — Verify read-only filesystem, dropped capabilities, resource limits, and restricted network egress.
1. PLANNED — Scan container images and base-image vulnerabilities.
1. PLANNED — Add hardened runtime smoke tests using synthetic data.
1. PLANNED — Verify rollback to the last approved artifact digest.

### H. Observability and operations (79–85)
1. PLANNED — Add health/readiness semantics that distinguish process liveness from dependency readiness.
1. PLANNED — Add metrics for request latency, errors, saturation, and auth outcomes without sensitive labels.
1. PLANNED — Add structured security audit events with tamper-resistant retention.
1. PLANNED — Add alert thresholds and on-call escalation runbooks.
1. PLANNED — Add incident response playbook and credential rotation procedure.
1. PLANNED — Run disaster-recovery and backup restoration exercises.
1. PLANNED — Verify graceful shutdown, connection draining, and deployment interruption behavior.

### I. Legacy retirement and migration parity (86–92)
1. PARTIAL — TypeScript backend source and its npm manifest were removed in the migration branch according to the PR summary.
1. BLOCKED — JavaScript/Vite frontend and its Node build remain present as transitional compatibility code.
1. PLANNED — Inventory every remaining JS/TS file, package, lockfile, workflow, script, and deployment reference.
1. PLANNED — Map every legacy user-visible workflow to a Rust implementation and automated acceptance test.
1. PLANNED — Compare API contracts, error semantics, authorization, and pagination for parity.
1. PLANNED — Remove legacy browser assets only after staging parity acceptance and rollback plan.
1. PLANNED — Prove clean checkout builds and deploys without Node/npm/Vite after approved retirement.

### J. Staging, independent review, and release decision (93–100)
1. PLANNED — Configure isolated staging with synthetic data and no production credentials.
1. PLANNED — Validate Entra login, tenant isolation, portal workflows, and audit trails end to end.
1. PLANNED — Run dependency, secret, container, static, dynamic, and penetration testing.
1. PLANNED — Complete accessibility, RTL, performance, and resilience acceptance.
1. PLANNED — Complete legal/privacy review, customer authorization terms, and retention policy.
1. PLANNED — Obtain independent security review and remediate all critical/high findings.
1. PLANNED — Freeze exact artifact digests, approve rollback, and obtain explicit release authorization.
1. PLANNED — Promote only the exact tested artifact to production after written approval.

## Latest code change (2026-12-31)

Commit `1df9b6af8e290e1a68c1958337e6e878c050c0d4` adds a fail-closed BFF path precheck. It rejects encoded slash (`%2f`), backslash (`%5c`), NUL (`%00`), encoded percent (`%25`, preventing a second decoding layer), and raw backslash/NUL in the path component while leaving query-string values untouched. Unit tests cover case variants, double encoding, raw backslash, and an encoded query value. The commit is present on the PR branch; automated CI results for this exact SHA were not yet visible at the time of this update.

## Portal session guard change (2026-12-31)

Commit `10d972e254a75e1d403e7ad6ef82b75c6a1e8495` adds server-side protection to the root and `/portal/{section}` HTML routes. The guard rejects missing or duplicate Cookie headers, asks the Rust API's `/api/v1/me` endpoint to resolve the cookie-backed `AuthenticatedPrincipal`, redirects unauthenticated sessions to `/auth/entra/start`, and returns 503 when the identity service cannot be reached. Static CSS, liveness, and Entra start/callback/logout routes remain outside this page guard. Tests cover anonymous redirects and authenticated rendering against a local test API. The implementation is committed. Additional BFF unit tests now verify that `/api/v1/me` is authoritative: 200 accepts a session, 401/403 reject it, 5xx and connection failures fail closed, and a missing cookie is rejected without an upstream request. The first CI attempt failed at `cargo fmt --all -- --check` because the newly added assertions needed rustfmt wrapping and one trailing blank line had to be removed. No compiler, Clippy, or test failure was reached in that job. The formatting was corrected in commits `d9b3d47a7938b1665fb3655db14a43ea05484fe4` and `ca2b99b4ede9bd89c45007e1db064a13da487aa8`; the latest commit's CI is running. Do not mark this control VERIFIED until the full Rust quality workflow succeeds.

## Immediate next execution sequence

1. Confirm the Rust formatting correction and complete Clippy, test, and build workflow on the latest commit.
1. Add API-backed integration tests for session expiry, revocation/logout, and cross-tenant authorization using the restricted PostgreSQL runtime role; current PostgreSQL tenant RLS integration is green, but session lifecycle end-to-end coverage remains incomplete.
1. Verify callback/logout behavior, CSRF enforcement, and session cookie rotation end to end.
1. Complete API authorization and tenant RLS tests for every sensitive business endpoint.
1. Re-run formatting, Clippy, workspace tests, PostgreSQL/RLS, dependency audits, secret scan, and release-candidate checks on the exact candidate SHA.
1. Keep PR #61 Draft until required feature parity and security gates are satisfied.

## Release decision

NOT APPROVED FOR PRODUCTION. PR #61 remains Draft and unmerged. No production credentials, cloud resources, customer data, or external deployment are to be created by this plan.

Markdown quality gate: keep exactly one blank line between the release decision and the following section heading; this prevents MD012 failures on the PR merge ref.

## PostgreSQL portal-session integration coverage (2026-12-31)

Added `portal-rust/tests/session_store_postgres.rs` to exercise the Rust session-store against PostgreSQL using the restricted `portal_session_runtime` role. The integration tests cover session creation, validation, matching and malformed CSRF tokens, idempotent revocation, rejection after revocation, and database-enforced expiry. The test pool is limited to one connection and explicitly assumes the NOINHERIT runtime role before invoking session functions. When the database URL is absent, these integration tests skip cleanly so ordinary workspace unit-test runs remain self-contained. The PostgreSQL workflow now provisions an ephemeral CI login and active synthetic user, then runs this integration target. The portal package's existing `src/lib.rs` now exports the BFF and config modules as well as session modules, and the binary imports those shared library modules. These changes are committed, but no exact-head CI pass has been observed; do not mark the lifecycle coverage VERIFIED until the PostgreSQL integration and full Rust workspace workflows pass.

The markdownlint MD012 failure was traced to one extra blank line before the release-candidate investigation section and corrected in commit `563e8dd9f13c8189ba953482cb2ee2661ec33a98`. The portal-session integration work was added in commits `c6e3b38a53531b796da0e02c467f83b79a481fa2`, `62efbadb4be9efcc42777e12a4ba498daa8a0d73`, `e6299e0b561e7e47b635acf7d4f58ce5eb418619`, `41bced4ec33a7cb5e4ff638754552fb586f233fb`, `0fbd6924eaea4c70b9ad8bcce49d89cbdf157760`, `d025eba8d48557dbce948a7f661dae2a40d2313b`, and `7087f50e65f4254036069bcd67216c3063d2fdcf`.

## Release-candidate container smoke-test investigation (2026-12-31)

The Rust quality, workspace tests, PostgreSQL migration/RLS integration, dependency audits, Git history scan, and frontend build all passed on commit `16a2431f7b9e5fcc1f3ad145da602f99572b18d4`. The release-candidate workflow built the portal image successfully and verified its non-root user, image revision, and SIGTERM metadata, but the hardened Alpine/musl container exited with status 139 before the liveness probe. The available container logs were empty, so the precise root cause is not established. As a bounded runtime-resource mitigation, commit `f3381eae70fae27fc168e06d8a77cabef807abde` switches the portal Tokio entry point to the current-thread runtime. This is a hypothesis-driven mitigation, not a verified fix; the release smoke test must pass on the new exact SHA before the container can be considered release-ready.

## Evidence-list Rust test signature correction (2026-12-31)

The fresh PR #61 merge-ref Rust quality job exposed two compile errors in `portal-rust/src/bff.rs`: the evidence-list validator had been simplified to accept only the response payload, while two positive-path tests still passed obsolete tenant and engagement arguments. Updated those test calls to match the current validator signature in commit `8e6188f9b9004003b8e035502112603ff584b136`. This is a test-call correction, not a production behavior change. The corrected commit requires a fresh Rust workspace and full PR CI run; no pass is claimed until those workflows finish on the exact head.

## Evidence-list validation tests and rustfmt correction (2026-12-31)

Commit `413a126f35902bfbcd4381f936fe626f3cec2280` added negative-path tests for malformed control UUIDs, invalid upload/creation timestamps, oversized filenames, negative byte sizes, and lists above the 200-record bound. The subsequent Rust workspace CI run failed at `cargo fmt --all -- --check`, before Clippy, tests, or compilation, because four test assignments were split across lines contrary to rustfmt output. The exact diff was retrieved from the failed job log. Commit `916de648f7551bfecc425071ebd307f6bc069b4f` applies the rustfmt-required single-line assignments. A fresh CI result for this correction must be observed before treating the Rust quality gate as passed.

The latest observed independent checks remained green for the secret-history scan, documentation/defensive validation, existing portal frontend build, npm dependency audit, and PostgreSQL migration/RLS validation. Rust tests/build and Rust dependency advisory audit were still pending or running in the inspected runs. Earlier workflow attempts were cancelled when newer commits superseded them; cancelled jobs are not passes.

No production release is authorized. PR #61 remains Draft pending exact-head CI, full portal feature parity, security review, and explicit release approval.

## Single-request portal identity resolution (2026-12-31)

The protected portal previously called `GET /api/v1/me` in middleware to validate the session and called it again in page handlers to fetch the same identity. This added an avoidable upstream request to protected page loads. The Rust BFF now exposes `portal_session_identity`, which performs one bounded, content-type-checked identity request and distinguishes unauthorized/revoked sessions (`None`) from upstream/contract failures (`Err`). The middleware stores the validated identity in request extensions; overview, section, engagement, findings, controls, and evidence handlers reuse that request-scoped value. Tenant-specific data calls continue forwarding the original session cookie and retain membership/role checks; no process-wide identity cache or cross-request session state was introduced.

Commits:
- `25992a9a4df294b2612871d2ca61195fe6a0abbb` — unify session and identity validation in the BFF.
- `9c9ce8fc56ef30c8d4dd7af463b5c63f0567f2ab` — reuse request-scoped identity across protected handlers.
- `52933067e022e8a4402f67c3a220afbd68e26969` — add a regression test asserting a protected root-page request performs exactly one `/api/v1/me` upstream call.

This change has been committed but is not yet verified by exact-head CI. The test must pass with formatting, Clippy warnings denied, all workspace tests/build, PostgreSQL/RLS integration, dependency audits, and release-candidate checks before this control is marked VERIFIED. PR #61 remains Draft; no merge or Production release is authorized.

### Compile correction for request-scoped identity middleware (2026-12-31)

The first Rust workspace run after the request-extension change reached compilation and failed because the middleware request binding was not mutable before calling `extensions_mut()`. The compiler identified the exact fix. Commit `e09410e4397384171d0c3a94b06a74d6d1423d5a` adds `mut` to that binding. This is a compile-time correction; no passing CI result is claimed for the corrected head because the GitHub Actions connector did not return a workflow run for that exact commit at the time of inspection. The prior run's Clippy/test steps are not evidence for the corrected commit.

## Evidence reconciliation — 2027-01-01

This addendum supersedes older progress statements above where they conflict with the exact-head evidence below. Historical notes are retained for auditability; do not use them as the current status.

### Exact source-head CI evidence

The Rust source and release-candidate workflow completed on PR source head `f72040fb053d639625b3a6f8ceb183fb0ae988bb`:

- Rust workspace quality and security: success (format, Clippy with warnings denied, tests, build, dependency audit).
- PostgreSQL migration validation: success, including restricted-role OIDC transaction and portal-session integration coverage.
- Dependency and supply-chain checks: success for Rust and transitional portal npm dependencies.
- Full Git-history secret scan: success.
- Repository quality: success, including tenant RLS integration and defensive artifact validation.
- Release-candidate packaging: success; all 18 job steps completed, including hardened API and portal container builds, non-root portal runtime checks, portal smoke tests, bundle assembly, checksum verification, and artifact upload.

Release workflow run: `53106249207`. Artifact: `global-line-assessment-rust-release-d243858dce4b966289502d8036f3869c8b74f2b9` (ID `18387838343`). SHA-256: `6488b9a30aff30f084feb8052ff477d9ad3e862b152e142958116d2453bafe67`. The workflow built merge ref `d243858dce4b966289502d8036f3869c8b74f2b9`; this is CI's test merge ref, not a merge of PR #61. The bundle records `deployment_status=not_deployed` and `production_release_authorized=false`.

A documentation-only update was subsequently committed to the PR branch as `846d85a69c9a3e41777632f4149911b99e052f62`. PR #61 remains open and Draft, unmerged. At the time of this addendum, the two Vercel status contexts for that documentation commit were successful; the Rust/PostgreSQL CI evidence above is for the exact source head `f72040f`, not a newly rerun suite on the documentation-only commit.

### Corrected implementation boundary

- The Rust API implements Entra Authorization Code + PKCE callback processing, one-time OIDC transaction consumption, ID-token validation, active local-account resolution, and opaque server-side session issuance. The Rust portal relays Entra start/callback/logout and API requests through its same-origin BFF.
- Root and portal section routes are protected by middleware that resolves the session through `/api/v1/me`; upstream identity-service failure is fail-closed. Logout uses a separate CSRF-protected relay and server-side revocation.
- Tenant-scoped read views exist for selected engagement, finding, control, and evidence-metadata workflows. This is not full feature parity.
- Outstanding portal/API work includes tenant switching, complete create/update/review/admin workflows, comprehensive role-negative and cross-tenant tests across every resource, browser E2E coverage, private evidence object storage and malware scanning, and immutable report archive/publication gates.
- Existing browser portal JavaScript/Vite assets and Node build remain. The TypeScript backend sources were removed from the migration branch, but complete JavaScript/Node/Vite removal is not verified and must not be claimed.
- No staging acceptance, independent security review, production deployment, or production release authorization is evidenced.

### Next execution order

1. Build the tenant-selection flow from server-resolved membership; reject client-supplied tenant IDs unless membership is revalidated for every request.
2. Complete the portal workflow parity matrix one workflow at a time, beginning with engagement create/list/select and then findings/remediation and control assessment/reviewer separation.
3. Add negative authorization tests for every route and nested resource using the restricted runtime database role, including cross-tenant read/write and role escalation attempts.
4. Implement private evidence storage, tenant-bound upload/download authorization, quarantine, and malware scanning before exposing content upload.
5. Complete report preview/download/review and immutable archive gates; keep publication disabled until integrity and separation-of-duties tests pass.
6. Add browser E2E and accessibility/RTL acceptance for login, callback, session expiry, logout, tenant switching, and business workflows.
7. Only after parity, review every remaining JS/TS/Node/Vite reference and prove a clean build without Node before retiring legacy frontend assets.

### Release decision — current status

NOT APPROVED FOR PRODUCTION. Keep PR #61 Draft and unmerged. Do not remove the transitional frontend or promote the release-candidate artifact without completed parity, staging, independent review, rollback evidence, and explicit authorization.

## Tenant engagement membership regression test (2027-01-01)

Commit `3b3fa746d30a7f0c7731fd5abbd9ab726b514678` adds an integration test for the Rust portal engagement-list route. It asserts that an authenticated user with an active membership receives the expected engagement content and navigation links, while a different valid tenant UUID returns `404`. This test covers the portal's membership gate; the API remains authoritative and independently rechecks tenant membership. Exact-head CI for this commit is pending, so the test is not yet marked VERIFIED.

## Exact-head release-candidate evidence — 2027-01-01

This addendum supersedes earlier pending/in-progress statements for source head `851ff330f034013da29a41943b135a25f6890e3e`.

All inspected pull-request workflows for this exact source head completed successfully:

- Repository quality (run `53141433589`): documentation and defensive artifact validation passed; Rust workspace build/lint/tests passed; PostgreSQL tenant RLS integration passed; transitional portal frontend build passed.
- Rust workspace quality and security (run `53141430835`): formatting, patch whitespace, Clippy with warnings denied, all workspace tests, all-target build, and Rust dependency audit passed.
- PostgreSQL migration validation (run `53141430812`): ordered migrations, schema/security assertions, restricted-role OIDC transaction functions, restricted-role portal-session functions, Rust OIDC repository integration, and portal-session lifecycle integration all passed.
- Dependency and supply-chain checks (run `53141430791`): Rust dependency audit and transitional portal npm dependency audit passed.
- Full Git-history secret scan (run `53141430824`): passed.
- Build release candidate (run `53141434019`): passed. Rust workspace and existing portal assets built; hardened API and portal containers built; portal non-root runtime verification and smoke test passed; release bundle assembled and uploaded.

The exact-head release artifact is `global-line-assessment-rust-release-402bb966178169a693ebd4440ad7612ce77ef4a2` (artifact ID `18403337314`), SHA-256 `36178ccbbe5863c2a0849a9966181193c31b6121ed19696814669405d25d4305`. Artifact metadata ties it to source head `851ff330f034013da29a41943b135a25f6890e3e`. This is a successfully built release candidate only; it is not a production deployment or release approval.

The PR remains open, Draft, and unmerged. The Rust backend migration is not full frontend parity: JavaScript/Vite/Node assets remain transitional, and tenant switching, full create/update/review/admin workflows, browser E2E acceptance, private evidence storage/scanning, immutable report archive, staging acceptance, and independent security review remain outstanding.

## Next engineering gate

Prioritize a server-validated tenant-selection flow and browser-level acceptance of session, tenant, and role boundaries. Do not remove the transitional frontend, merge PR #61, or deploy Production until feature parity, independent review, rollback evidence, and explicit authorization are complete.

## PR review and metadata audit — 2027-01-01

At source/documentation head `949b2ef0ade8f0ff4db431ec5da0ba1966bdfdcc`, the pull-request review audit returned no submitted reviews and no inline review threads. Both Vercel status contexts for this documentation commit report success. No independent human security approval is evidenced by the absence of review records; this is not a substitute for an independent review.

PR #61 remains open and Draft. The exact-source release candidate evidence above remains tied to source head `851ff330f034013da29a41943b135a25f6890e3e`; commit `949b2ef` changes this ledger only. No production deployment or release authorization is recorded.


## Membership lifecycle database contract gap — 2027-01-01

A targeted review of the Rust membership write path found an unresolved database-contract blocker. `backend-rust/src/routes/memberships.rs` calls:

- `membership_private.app_create_tenant_membership(uuid, uuid, text)`
- `membership_private.app_update_tenant_membership(uuid, uuid, text, text)`

The inspected migration set defines the base `memberships` table and row-level security in `001_initial_schema.sql`, engagement-assignment controls in `006_engagement_assignments.sql`, and portal/OIDC session functions in migrations 007–012. The inspected migration files and `database/deployment/production-runtime-grants.sql` do not define either `membership_private` function or grant the API runtime role execution on them. The deployment grants file instead grants direct SELECT/INSERT/UPDATE on `memberships`. The Rust handler also relies on a database-side atomic administrator guard, but no corresponding membership lifecycle function definition was found in the inspected SQL.

This is a **release-blocking verification gap**, not proof that the functions are absent from every possible deployment artifact. Before membership create/update can be treated as operational, reconcile the complete ordered migration set and deployed schema; add reviewed, versioned definitions for both functions (or replace the Rust calls with an equivalently safe transaction design); enforce tenant scope and administrator authority inside the database boundary; append audit events transactionally; preserve the last-active-administrator invariant under concurrent updates; and grant only the exact required EXECUTE privileges to a restricted runtime role. Add disposable-PostgreSQL integration tests for successful create/update, duplicate membership, non-admin denial, cross-tenant denial, invalid role/status, and concurrent last-admin protection.

No membership SQL or API code was changed in this audit because the complete migration contract and intended privilege model must be established first. No passing integration test is claimed for this gap. Keep PR #61 Draft and unmerged; do not deploy.


## Tenant membership lifecycle implementation — 2027-01-01

The membership write-path contract gap identified above has been addressed in source, but is **not yet CI-verified**.

Commits:
- `d8e012d4efe249cb5ea717a58ce12812ab709ddb` — add migration 013 with restricted `membership_executor` and two tenant-scoped `SECURITY DEFINER` lifecycle functions.
- `8595b53ba54430c12f62ce225ab40886a5b79a34` and `9d2979e481b0745aa7cc76b9fcd198cf2e816300` — tighten null/role checks, executor grants, and revoke direct API membership mutation privileges.
- `4471786e0b1c94db0bed610ff7def337dad37d13` — update production runtime grants so membership writes go through the lifecycle functions.
- `08371600fe611bcf9541f083790f859517357af8` and `130b55a37dccf8149fdbffa8490eeb389071c047` — add membership lifecycle SQL integration coverage and structural least-privilege assertions.
- `cd12d95890ff47ac6ede8870d643ec3e7e28795f` — wire the SQL integration test into PostgreSQL migration CI.
- `2ce616aeab8b718e4d93895bbb25c7f71f0cecd7` — map a missing membership SQLSTATE (`P0002`) to HTTP 404.
- `466f3a7e9c658f07e3fe32f41c216de7d67ca8e4` and `7d7b521bf34994ad63e45d49000ea81e890b4cb6` — align the CI test step and document the role boundary.

The new database functions:
- require transaction-local tenant and authenticated actor context to match;
- recheck that the tenant and actor account are active and that the actor is an active tenant administrator;
- validate target account state and exact role/status allowlists;
- serialize membership lifecycle changes using the same tenant-scoped advisory-lock key used by the Rust update handler;
- prevent demotion, suspension, or revocation of the final active tenant administrator;
- append membership audit events within the same transaction;
- are executable by `assessment_api_runtime` only, with direct INSERT/UPDATE/DELETE/TRUNCATE on `memberships` revoked from that runtime role.

The new SQL integration test exercises successful create/update, duplicate rejection, non-administrator denial, cross-tenant denial, invalid role rejection, and final-administrator protection while running under `SET ROLE assessment_api_runtime`. It is not a concurrency stress test. CI has not yet returned a result for the current branch head; no pass is claimed. The migration and test require PostgreSQL CI validation before the contract can be marked verified.

PR #61 remains Draft and unmerged. No production deployment or release authorization is recorded.
