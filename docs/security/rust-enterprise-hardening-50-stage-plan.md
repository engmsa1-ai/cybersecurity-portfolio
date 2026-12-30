# Rust Enterprise Hardening — 50-Stage Delivery Tracker

**Repository:** `engmsa1-ai/cybersecurity-portfolio`
**Branch:** `migration/remove-typescript-rust-backend`
**PR:** #61 — draft, open, not merged
**Release rule:** No merge, production deployment, or retirement of the existing application until mandatory gates are evidenced and explicitly approved.

## Latest engineering correction — 2026-12-31 (PR head 239ee5ce89707f7b245637c3a4321dd5044a5eba)

This section supersedes earlier statements below where they conflict.

- Source review confirms `AuthenticatedPrincipal` already supports browser-session authentication: it rejects duplicate or mixed session-cookie/Bearer credentials, validates the opaque session through the dedicated session pool, resolves the active local account to its immutable Entra issuer/subject pair, and constructs the same principal used by the existing API handlers.
- The global API middleware separately enforces exact Origin, double-submit CSRF, active session, and stored CSRF digest for mutating `/api/v1/*` requests carrying the session cookie. The API-side session-to-principal bridge is therefore implemented; it must not be duplicated or described as absent.
- The remaining integration blocker is the standalone `portal-rust` executable: it still renders a placeholder shell and does not yet invoke the API Entra start/callback/logout flow, call protected API routes, or render tenant-scoped operational data. Browser-to-portal-to-API end-to-end coverage remains required.
- Exact-head workflow snapshot: repository quality had PostgreSQL/RLS, documentation/defensive-artifact, and existing portal frontend-build jobs successful; Rust workspace validation was still in progress. PostgreSQL migration validation was successful. The full-history secret scan and existing portal npm audit were successful. Rust dependency audit was still in progress and release-candidate packaging was pending. These are not all-green release gates.
- PR #61 remains open, Draft, and unmerged. No Production deployment, merge, or legacy portal retirement was performed.

## Engineering update — 2026-12-31 (portal status accuracy)

- Commit: `3b15b8595cc453797cd2818aa633f086cd8f698d`.
- Updated `portal-rust/src/main.rs` so the Persian portal status correctly distinguishes the implemented API-side Entra/session authentication from the still-incomplete standalone portal-to-API integration. The prior wording incorrectly implied Entra/session support itself was wholly unimplemented.
- Added regression assertions to the existing portal rendering test for the corrected wording and to prevent the stale claim from returning.
- This is a documentation/UX accuracy correction in the portal source; it does not implement the missing portal login, API proxy, or tenant workflows.
- Exact-head CI lookup returned no workflow runs. Vercel status checks report build-rate-limit failures for both linked projects; these are infrastructure/account-capacity failures, not evidence of a Rust compile failure. Rust formatting, Clippy, and tests remain unverified on this commit.
- PR #61 remains open, Draft, and unmerged. No deployment, Production release, or legacy frontend removal was performed.

## Status semantics

- **Implemented:** code, migration, test, or workflow definition is committed.
- **Partial:** a foundation exists, but required integration or coverage is missing.
- **Pending:** no complete implementation is evidenced.
- **Verification pending:** CI is queued or has not yet completed. Implemented does not mean tested successfully.

Historical note: earlier revisions lacked `Cargo.lock` and failed the release-candidate lockfile gate. The current reviewed branch contains a non-empty Cargo lockfile. Exact-head CI status is tracked in the dated update sections below; a workflow definition or an in-progress run is not evidence of a passing check.

## Latest verified engineering update — 2026-12-31

This section supersedes older historical notes below where they describe the lockfile as absent or CI as not yet started.

- The reviewed branch now contains a non-empty, Cargo-generated `Cargo.lock` (Git blob `b47cc3d76deff7fa4d5608c8db3d6e050b033e11`). The release-candidate workflow accepted it and advanced beyond the lockfile gate on commit `800d66cb0f8fe235b88227ceee458885b4cd359b`.
- On that commit, documentation/defensive-artifact validation, PostgreSQL migration and tenant-RLS validation, and the existing portal frontend build completed successfully. Rust workspace tests, the PostgreSQL OIDC repository integration test, dependency audit, and release-candidate packaging were still running when inspected; no success is claimed for those in-progress jobs.
- The full Git-history secret scan completed successfully.
- CI hardening follow-up: the Rust workspace quality workflow's dependency-audit job previously regenerated the lockfile unconditionally. It now prefers `cargo metadata --locked` against the committed lockfile and only generates a temporary lockfile when none exists. Change committed as `00efee2c85293a503624ae713b178bca2f38ab2b`; exact-head workflow results are pending.
- PR #61 remains open, Draft, and unmerged. No Production release/deployment or legacy portal deletion is authorized or performed.
- The Rust portal remains a migration shell, not a feature-complete authenticated replacement. Session-cookie authentication and CSRF enforcement across the full portal/BFF, tenant-aware business workflows, parity, staging and rollback gates remain outstanding.

## Engineering batch update — 2026-12-31 (latest inspected head)

**Inspected PR head:** `7a8c85bdbb4befb4cf4b9d2e9d274d5ebc4c57d9`. This note supersedes earlier status statements below when they conflict.

### Verified source review
- The Rust API has Microsoft Entra authorization start/callback/logout routes, PKCE transaction persistence, ID-token verification, local active-account lookup, opaque server-side session creation, and cookie clearing on logout.
- Session cookies are Secure, HttpOnly, host-only; CSRF cookies are Secure and host-only. Session and CSRF token digests are stored server-side; session lifetime is capped at 12 hours.
- Mutating `/api/v1/*` requests that carry the session cookie are checked for one Cookie header, exact allowed Origin, one CSRF header, double-submit equality, active server-side session, and database-backed CSRF digest.
- The Rust portal binary (`portal-rust/src/main.rs`) is still a server-rendered placeholder shell. It does not yet invoke the API's Entra login flow, expose a browser BFF, or render operational tenant data.
- `AuthenticatedPrincipal` accepts either a validated browser session cookie or a verified Entra bearer token. For cookie sessions it validates the opaque server-side session, resolves the active local account to its immutable Entra issuer/subject pair, and constructs the same principal used by API handlers. The remaining blocker is wiring the standalone Rust portal to this API flow and proving the full browser-to-API lifecycle in integration tests.
- Existing API route-security tests assert unauthenticated requests are rejected and that cookie mutations fail closed when session infrastructure is absent. These tests do not establish full browser login-to-business-operation parity.
- No code change was made to bypass bearer authentication or weaken route guards. That would be unsafe without a reviewed BFF/session principal design.

### Exact-head CI snapshot
- Full Git-history secret scan: **success**.
- PostgreSQL migration validation: **success**.
- Repository quality: **in progress** at inspection.
- Rust workspace quality/security: **in progress** at inspection.
- Dependency and supply-chain checks: **in progress** at inspection.
- Release candidate: **pending** at inspection.
- In-progress and pending runs are not counted as passing.

### Next engineering gates
1. Specify the browser BFF trust boundary and session principal contract.
2. Add session-authenticated identity read endpoint with tenant-aware authorization.
3. Ensure every mutating BFF operation validates session, Origin, CSRF, and local account status.
4. Add integration tests for Entra callback → session cookie → identity read → authorized tenant operation → logout/replay rejection.
5. Wire the Rust portal UI to the BFF and Entra login/logout.
6. Demonstrate feature parity against the existing portal before retiring its JavaScript assets.
7. Re-run all CI on the exact final head, then perform staging, backup/rollback, and independent security review.

PR #61 remains Draft, open, and unmerged. No production release or deployment was performed.

## Engineering update — Entra callback header hardening

**Commit:** `8cd6682634c5ffb5746e29640787ce93bf47b917`

- Entra callback now requires exactly one Cookie header via the same strict helper used by logout. Missing, malformed, or duplicate Cookie headers fail closed with an unauthorized callback response.
- Extended the header-boundary unit test to verify one Cookie header is accepted and duplicate Cookie headers are rejected.
- The updated source was fetched again from the branch and both the strict lookup and duplicate-header regression test were confirmed present.
- No Rust compiler was available through the GitHub connector in this session. Exact-head workflow lookup returned no runs at the time of inspection; therefore formatting, Clippy, unit tests, integration tests, and release packaging for this commit remain **unverified**.
- No bearer-authentication bypass, route-guard weakening, merge, or Production deployment was made.

## 50-stage status

### Database and session hardening

1. **Implemented** — Reject CSRF digest lookups for inactive accounts; the SQL function checks the local account status.
1. **Implemented** — Strict canonical CSRF header token parser; exactly one header value is required. HTTP middleware integration remains stage 36.
1. **Implemented** — Database-enforced absolute session lifetime capped at 12 hours.
1. **Implemented** — Database-enforced activity timestamp boundary; `last_seen_at` must remain earlier than `expires_at`.
1. **Implemented** — Session controls and integration boundaries documented.
1. **Implemented** — Malformed session, CSRF, and revocation inputs fail closed before database access.
1. **Implemented** — Session lifetime bounds reject zero and values above 12 hours.
1. **Implemented** — Rust CI workflow defines formatting, Clippy, workspace tests/build, and dependency audit. Latest CI result is not yet verified.
1. **Implemented; CI pending** — Ordered migration workflow applies migrations to a disposable PostgreSQL database and runs structural smoke assertions.
1. **Pending** — Upgrade-path verification against a representative pre-session database snapshot.
1. **Implemented; CI pending** — Migration smoke tests assert required tables, validated constraints, RLS, policies, ownership, grants, function security, pinned search paths, and timestamp-boundary logic.
1. **Implemented; CI pending** — Dedicated NOLOGIN, non-superuser, NOBYPASSRLS portal executor/runtime roles.
1. **Implemented; CI pending** — Runtime receives EXECUTE on narrowly scoped lifecycle functions, not direct session-table privileges.
1. **Implemented; CI pending** — Structural privilege regression assertions cover direct table access, schema CREATE, role inheritance, SECURITY DEFINER ownership, and PUBLIC execution.
1. **Partial; CI pending** — PostgreSQL lifecycle test covers create, repeated validation, expiry, and single-session revoke. Account-wide revoke is not exposed or tested.
1. **Partial; CI pending** — Inactive-account session creation is tested; dedicated disabled-account validation and CSRF integration cases remain to be added.
1. **Pending** — Concurrent validation/revocation race tests.
1. **Pending** — Bounded cleanup and retention policy for expired/revoked sessions.
1. **Pending** — Idle timeout policy separate from the 12-hour absolute lifetime.
1. **Pending** — Safe session lifecycle metrics without tokens or unnecessary personal identifiers.

### Microsoft Entra ID authentication

1. **Implemented** — Server-side OIDC transaction model binds state, nonce, encrypted PKCE verifier, key ID, and expiry.
1. **Implemented** — PKCE S256 generation and validation.
1. **Implemented** — Deterministic and malformed PKCE/token validation tests.
1. **Implemented** — One-time state storage with atomic consume semantics.
1. **Implemented** — Nonce is bound to the transaction and checked during ID-token validation.
1. **Implemented** — PKCE verifier is protected with AEAD encryption and key IDs; keyring supports retained historical keys for rotation.
1. **Implemented** — Authorization URL builder validates tenant, registered redirect URI, state, nonce, and S256 challenge.
1. **Implemented** — Server-side authorization-code exchange uses bounded HTTPS transport and rejects unsafe redirect behavior.
1. **Implemented** — Signed ID-token validation checks trusted issuer/audience/tenant/time claims and nonce.
1. **Implemented** — Local identity resolution uses immutable issuer/subject identity mapping and requires an active account.
1. **Implemented** — Callback processing atomically consumes the transaction; replay, expiry, state mismatch, and nonce mismatch fail closed.
1. **Implemented** — Authentication errors return bounded generic responses; sensitive provider/token values are not returned to the browser.
1. **Pending** — End-to-end Entra verification against a non-production tenant and app registration.

### Portal and authorization integration

1. **Partial** — Entra login start/callback and a CSRF/origin-protected session logout endpoint exist. Full browser session lifecycle, global middleware, and portal integration remain incomplete.
1. **Implemented; integration pending** — Callback issues host-only Secure/HttpOnly session cookie and a separate CSRF token cookie, then clears OIDC transaction cookies. HTTPS deployment behavior still requires staging verification.
1. **Partial** — Global API middleware now enforces Origin, CSRF double-submit, active session validation, and stored CSRF digest on POST/PATCH/PUT/DELETE `/api/v1/` requests carrying the session cookie. Session-cookie authentication and complete portal/browser route integration remain pending.
1. **Partial** — Exact configured CORS origin/method allowlists and exact-Origin enforcement for cookie-session API mutations exist. Referer fallback policy and full browser/BFF integration remain pending.
1. **Partial** — The Entra logout endpoint validates the active server-side session, verifies the double-submit CSRF token, revokes the session, and clears session/CSRF cookies. Fixed-allowlist identity-provider logout and full portal lifecycle wiring remain pending.
1. **Partial** — API tenant handlers resolve and check membership/role. A Rust portal BFF must derive tenant context from the validated session and re-check membership for every request.
1. **Partial** — API handlers apply role and membership checks. Complete documented role matrix and per-role negative tests remain pending.
1. **Partial** — Unauthenticated route-denial tests cover tenant routes. Exhaustive cross-tenant isolation tests for every operation remain pending.
1. **Partial** — Tenant audit listing exists; complete write-event coverage and redaction review remain pending.

### Quality, operations, and release

1. **Pending** — Contract-by-contract API parity review against the existing OpenAPI and browser client.
1. **Pending** — Full Rust portal parity for memberships, engagements, findings, controls, evidence, remediation, reports, audit, and member administration.
1. **Partial** — Persian RTL server-rendered shell, semantic landmarks, and keyboard skip link exist. Full responsive, contrast, keyboard, and accessibility acceptance remains pending.
1. **Partial** — Defensive parser, route-denial, OIDC, SQL, and configuration tests exist. Full CSRF/session/tenant regression coverage and successful CI evidence remain pending.
1. **Partial** — Release workflow packages checksums, metadata, container images, and a portal SBOM. A reviewed Cargo.lock and Rust SBOM/provenance evidence are still required.
1. **Partial** — Runtime hardening and deployment notes exist. Secrets management, TLS, backup/restore, monitoring, alerting, and incident-response runbooks need operational sign-off.
1. **Pending** — Staging deployment, rollback rehearsal, and data recovery exercise.
1. **Pending** — Formal release gate: all mandatory CI and staging checks pass on the exact candidate SHA, parity/security evidence is reviewed, and explicit approval is recorded.

## Current engineering changes in this iteration

- Added repeated validation of a maximum-lifetime (43,200-second) PostgreSQL session to the session lifecycle integration test. This exercises the timestamp boundary more than once before revocation.
- Changed Entra login start to use the shared canonical OIDC state/nonce cookie builders instead of duplicating cookie formatting in the route. This centralizes token validation and cookie attributes.
- Added a canonical CSRF cookie builder and clearing helper, with token/lifetime boundary tests; Entra callback now uses the shared builder instead of inline cookie formatting.
- Added strict CSRF cookie parsing and constant-time double-submit comparison helpers. These are tested helpers only; they are not yet wired to request middleware and must not be treated as enforced protection until stage 36 is complete.
- Updated API CORS to allow the explicit `x-csrf-token` request header and expanded preflight tests to cover the allowed header plus rejection of unregistered origins, methods, and request headers. The CSRF cookie parser is included in the same exact-size/oversize boundary regression suite. CORS allowance does not replace server-side CSRF validation.

- Added `portal-rust/src/lib.rs` as the shared library target exporting the canonical session store and token modules. This makes the existing backend dependency explicit and prevents the portal executable from being the only crate target.
- Added global cookie-session CSRF middleware to the Rust API. For mutating `/api/v1/` requests carrying `__Host-gl_session`, it requires exactly one valid session Cookie header, one exact configured Origin, one matching CSRF header/cookie pair, a live server-side session, and a matching stored CSRF digest. Duplicate or malformed session-cookie headers fail closed. The `AuthenticatedPrincipal` extractor also accepts validated session cookies and maps the session's active local account to the same Entra principal contract as bearer authentication.
- Added regression tests for missing CSRF header, untrusted Origin, duplicate session-cookie headers, and fail-closed behavior when the session database pool is unavailable. Test definitions are committed; execution is still pending CI.
- Added POST /auth/entra/logout to the Rust API. It rejects missing/duplicate Origin, Cookie, or CSRF headers; requires an exact configured Origin; validates the opaque session; requires the CSRF header to match the host-only CSRF cookie; verifies the CSRF digest against the active server-side session; revokes the session; and expires both session and CSRF cookies.
- Added logout regression tests for duplicate/missing security-header rejection, cookie expiry, and fail-closed behavior when session infrastructure is not configured. These test definitions are committed; execution is still pending CI.
- This endpoint does not complete stage 36: all state-changing routes still need centralized session and CSRF enforcement. The portal shell remains a migration foundation, not a production-authenticated application.

## Verification and release blockers

- Verified CI on the code-bearing PR head `cf3d2315cfb7915029a00dcbf09956d585b4da8e`:
  - Rust workspace quality run `52833123834` passed formatting, patch-whitespace validation, Clippy with warnings denied, all workspace tests, and workspace build.
  - Rust test output: 265 passed, 0 failed, and 1 intentionally ignored across workspace test binaries; the separate PostgreSQL-backed OIDC repository integration test also passed.
  - Repository quality run `52833123785` passed documentation/defensive-artifact validation, PostgreSQL migration and tenant-RLS integration, Rust workspace tests, and the existing portal frontend build.
  - PostgreSQL migration validation run `52833123774` passed ordered migration application, schema/security assertions, restricted OIDC transaction functions, restricted session functions, and the Rust OIDC repository integration test.
  - Full Git-history secret scan run `52833123709` passed. Existing portal npm dependency audit passed.
- Dependency run `52833123794` completed successfully: both the Rust dependency advisory audit and existing portal npm dependency audit passed. The Rust workspace quality run `52833123834` also completed successfully.
- Release-candidate run `52833123726` failed closed because the reviewed `Cargo.lock` is not committed. The workflow did not build or package a release candidate. The repository already contains a manual refresh workflow: [Refresh Rust workspace lockfile](https://github.com/engmsa1-ai/cybersecurity-portfolio/actions/workflows/refresh-lockfiles.yml). This environment has no GitHub workflow-dispatch action, so the user must run that workflow on the migration branch; inspect and retain its generated commit before retrying release packaging. Do not fabricate or hand-author a lockfile.
- Vercel checks still report external `build-rate-limit` failures for both linked projects; these are platform capacity failures, not Rust test failures.
- PR #61 remains open and Draft, not merged. Core Rust, PostgreSQL, dependency, and secret-scan checks passed on code-bearing revision `cf3d2315cfb7915029a00dcbf09956d585b4da8e`. Two later commits only update this tracker; latest PR head is `64fb544c8d750267fe25413478e0b4235c8ffb0f`. The branch is 371 commits ahead and 6 behind `main`; inspect all six base-only commits before synchronization and do not merge blindly.
- Session-cookie authentication has since been added to `AuthenticatedPrincipal`: the canonical opaque session is validated against the session store, then mapped through the active local account to immutable Entra issuer/subject identity. The API mutation CSRF guard also uses exact cookie-name detection rather than substring matching; detection is byte-safe so malformed UTF-8 or oversized Cookie headers containing the exact session name still enter the fail-closed validation path. Full tenant-aware portal/BFF feature parity and end-to-end staging verification remain incomplete; keep the legacy portal until contract parity and staging verification are complete.
- No Production release or deployment is authorized or performed.

## Engineering iteration — verified CI recovery

- Fixed the production preflight placeholder validator so `your-client-id` is rejected as a placeholder; this resolves the failing `self_tests_pass` case without weakening validation.
- Completed the pinned `rustfmt` changes reported by CI in Entra authentication, membership-directory, report, scope-item, and membership HTTP test sources. The new exact-head Rust quality workflow confirms `cargo fmt --all -- --check` passes.
- Fixed the moved OIDC verifier by cloning it into `AppState` before constructing the browser token-exchange client, and fixed Clippy's `collapsible_if` warning without lint suppression.
- Corrected PostgreSQL smoke-test dollar-quote termination and verified the subsequent full PostgreSQL migration workflow passes.
- Normalized the hardening tracker Markdown; documentation validation now passes.
- Relevant commits in this iteration include `f35422b2e41a7fa0ee61122f69ad4a4cf00a199a`, `af37657ceb67261a0f56e4149c264f10d57c97d8`, `63e7eaa0a6333259d505b8c7f9c457b5f81fea6b`, `7a353d273506f2fee764aa7f92a6261716f37b58`, `7bf91c3a5f994c6f02d81fa00b3597f25683aad8`, `755f8a09a1acdd3b4befd3493b85443c7115fa19`, `c57a1f3ca9b2de0ed939a27b87b0f6a05f13240d`, `8c5c61650180f28f12913db7e2600bbb04635628`, and `cf3d2315cfb7915029a00dcbf09956d585b4da8e`.

## Engineering iteration — exact session-cookie boundary hardening

- Replaced substring-based session-cookie detection in the global API CSRF guard with exact cookie-pair-name detection. Cookie values and lookalike names such as `__Host-gl_session_extra` no longer trigger the session-cookie path.
- Detection operates on raw header bytes and deliberately does not apply the token parser's size limit: a malformed UTF-8 value or oversized header that contains the exact session-cookie name still enters the guarded path and is rejected by the canonical parser, rather than bypassing CSRF enforcement. Valid UTF-8 cookie-name segments use Unicode whitespace normalization consistent with the canonical parser; malformed byte sequences fall back to ASCII-only trimming.
- Added regression tests for exact names, valueless and whitespace-mutated names, lookalike names, embedded name text in another cookie's value, invalid UTF-8 values, and oversized headers.
- Commits: `bd09b986a38c416bf72bcdc40ab408eea3ec9da9`, `acfea3bd48f818e18ef26040117fae45ea3502b9`, `5c85188cb51db1618d5b3da8dcd40066bfff3e3f`, `02a0948ca3292b5ec73f1839cc2aa8ffdef212e2`, `35a5e46586ef180bb659c2caf449d9fca0c4d27b`, and `e361e446e1c2e0a0d5e7a9901be277bf9b04832a`. The first two were superseded by the byte-safe refinement; the latest parser commit includes Unicode-whitespace boundary coverage.
- CI has not yet been observed on this exact head. The GitHub connector returned no workflow runs for the latest commit under either `pull_request` or `push`; the only current commit statuses are external Vercel build-rate-limit failures. Do not infer test success from the earlier passing runs.
- The release-candidate failure was inspected: it is an intentional fail-closed gate because `Cargo.lock` is absent; no compiler or packaging failure was reached.

## Engineering iteration — tenant authorization race and cookie-auth regressions

- Tenant membership authorization now takes PostgreSQL `FOR SHARE` locks on both the active membership and tenant rows before installing `app.tenant_id`. Concurrent suspension, revocation, role changes, or tenant-state changes must wait for the scoped transaction to finish, preventing authorization decisions from racing those state transitions.
- `TenantScopedTransaction` is marked `must_use` so callers receive a compiler warning if they discard a transaction whose tenant identity and RLS context must be explicitly committed or rolled back.
- Added tests proving malformed tenant selectors are rejected before database access and database outages remain distinguishable from an absent membership (fail closed, without misreporting an infrastructure error as a 403/404).
- Added session-cookie extractor regressions for invalid UTF-8 values, oversized headers, valueless exact-name cookies, and lookalike cookie names.
- Commits: `fd59334ea1d0db75f32d502dd1c31a14f6187384` (tenant membership row locks and tests) and `10b0cc7aba000c4b182922753384388b1e82720d` (cookie authentication regressions).
- These changes have not yet been verified by a new exact-head CI run or a live PostgreSQL concurrency test. The earlier missing reviewed `Cargo.lock` release gate remains unresolved.

## Engineering iteration — active identity revocation race

- Extended the tenant-scoped authorization transaction to take a PostgreSQL `FOR SHARE` lock on the active `app_users` identity row before resolving active tenant membership. Account disablement now conflicts with the authorization lock and cannot race past the active-account check while a scoped transaction is being established.
- Together with the existing membership and tenant row locks, the transaction now serializes authorization against account disablement, membership suspension/revocation/role changes, and tenant suspension/closure. Locks are released with the scoped transaction commit or rollback.
- Change: `a7f595918672a95ae4f540e4b3ffc9fe1507ff0a`.
- Exact-head CI is pending. The latest PostgreSQL migration validation passed before this final Rust-only change; the exact-head Rust tests and dependency checks were still running at last inspection. The release-candidate workflow remains blocked at its reviewed-lockfile gate because `Cargo.lock` is not committed.

## Engineering iteration — assignment grant race closure

- Replaced `FOR KEY SHARE` with `FOR SHARE` when an engagement manager resolves the target active membership before granting an engagement assignment. The weaker key-share lock does not conflict with ordinary updates to non-key membership fields such as role and status; the stronger share lock serializes the grant with membership role changes, suspension, and revocation.
- The tenant authorization path now locks the active user, membership, and tenant records; assignment grants also lock the target membership using a mode that conflicts with role/status updates. This closes a time-of-check/time-of-use gap at the assignment boundary.
- Change: `ed343243501a084d4279ca9f1d12c5b1de115ee9`.
- Exact-head CI is pending; no test success is claimed for this commit yet.

## Engineering iteration — reviewer assignment lifecycle locking

- During control-assessment creation, the reviewer lookup now takes PostgreSQL `FOR SHARE OF m, ea` locks over both the active reviewer membership and its active engagement assignment. This prevents concurrent role/status changes or assignment revocation from invalidating the reviewer between validation and assessment creation.
- The lock is transaction-scoped and released with the same transaction that creates the assessment. It complements tenant/user locks and the target-membership lock added in the prior iteration.
- Change: `e54efef1bdf948567316151f33bdc70fd178a202`.
- Exact-head CI is pending; no test success is claimed for this change.

## Engineering iteration — fail-closed handling of valueless session cookies

- Exact-head CI at the prior revision exposed a regression in `malformed_session_cookie_name_cannot_be_used_as_a_bearer_fallback`: a valueless `__Host-gl_session` cookie pair was not recognized as an attempted browser-session credential.
- Replaced the duplicated cookie-name detector in `backend-rust/src/auth/entra.rs` with the shared `has_session_cookie_name` parser from `portal-rust`. The shared helper recognizes exact cookie names even when the value is missing, while avoiding lookalike names and names embedded in another cookie's value.
- This keeps malformed browser-session credentials on the fail-closed path instead of treating them as absent and allowing bearer-authentication fallback.
- Commit: `bc623c08e2dc563102bb023a049f1804ed15ed31`.
- The fix is committed; exact-head Rust tests and full CI verification are pending. Do not mark the regression resolved until the failing test and complete Rust workspace suite pass on this exact commit.
- The immediately preceding CI also found a Markdown spacing failure at line 152; corrected without changing the historical tracker content in commit `5ae3fe80e2ddbf089a2f443009171c620e7c449a`. The documentation workflow must be rerun to verify the correction.

## Engineering iteration — exact-head CI evidence refresh

- Reviewed the current pull-request head `52176a7422b603ecb8a6d02a0de4fac46722d8ed` and its Actions runs.
- Repository quality run `52840199909` completed successfully: documentation and defensive-artifact validation passed; PostgreSQL migration and tenant-RLS integration passed; Rust workspace formatting, Clippy, unit/integration tests, and build passed; existing portal frontend build validation passed.
- PostgreSQL migration validation run `52840199836` completed successfully, including ordered migrations, schema/security assertions, restricted runtime-role checks, and the Rust OIDC repository integration test.
- Full Git-history secret scan run `52840200029` completed successfully.
- Existing portal npm dependency audit passed in dependency run `52840199917`. Rust dependency advisory audit in that run was still in progress at review time. The separate Rust workspace quality run `52840199841` was also still running its Rust tests/build and dependency audit; no final result is claimed for that run.
- Release-candidate run `52840200008` failed closed at the reviewed-lockfile gate because `Cargo.lock` is not committed. No build, packaging, or deployment steps ran.
- The manual lockfile workflow was inspected. It is restricted to non-main branches, verifies reproducibility and manifest integrity, runs locked metadata/check builds, and commits the generated lockfile. This connector does not expose a workflow-dispatch action, so the workflow has not been started from this session.
- PR #61 remains open, Draft, and unmerged. No Production deployment or release was performed.
