# Rust Enterprise Hardening — 50-Stage Delivery Tracker

**Repository:** `engmsa1-ai/cybersecurity-portfolio`  
**Branch:** `migration/remove-typescript-rust-backend`  
**PR:** #61 — draft, open, not merged  
**Release rule:** No merge, production deployment, or retirement of the existing application until mandatory gates are evidenced and explicitly approved.

## Status semantics

- **Implemented:** code, migration, test, or workflow definition is committed.
- **Partial:** a foundation exists, but required integration or coverage is missing.
- **Pending:** no complete implementation is evidenced.
- **Verification pending:** CI is queued or has not yet completed. Implemented does not mean tested successfully.

At the latest reviewed revision, `Cargo.lock` is not committed. The release-candidate workflow intentionally fails closed until a reviewed lockfile is generated and committed. CI for the latest commit is queued; no passing result is claimed.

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
- Added global cookie-session CSRF middleware to the Rust API. For mutating `/api/v1/` requests carrying `__Host-gl_session`, it requires exactly one valid session Cookie header, one exact configured Origin, one matching CSRF header/cookie pair, a live server-side session, and a matching stored CSRF digest. Duplicate or malformed session-cookie headers fail closed. Bearer-only requests without the session cookie retain their existing auth path. This does not yet make session cookies an accepted authentication mechanism; handlers still require the Entra bearer principal.
- Added regression tests for missing CSRF header, untrusted Origin, duplicate session-cookie headers, and fail-closed behavior when the session database pool is unavailable. Test definitions are committed; execution is still pending CI.
- Added POST /auth/entra/logout to the Rust API. It rejects missing/duplicate Origin, Cookie, or CSRF headers; requires an exact configured Origin; validates the opaque session; requires the CSRF header to match the host-only CSRF cookie; verifies the CSRF digest against the active server-side session; revokes the session; and expires both session and CSRF cookies.
- Added logout regression tests for duplicate/missing security-header rejection, cookie expiry, and fail-closed behavior when session infrastructure is not configured. These test definitions are committed; execution is still pending CI.
- This endpoint does not complete stage 36: all state-changing routes still need centralized session and CSRF enforcement. The portal shell remains a migration foundation, not a production-authenticated application.

## Verification and release blockers

- Static source audit: 51 engineering assertions plus one PR-governance assertion were checked against the branch; all 52 passed. These are source-presence/structure checks, not execution of Rust or PostgreSQL tests.
- Verified GitHub Actions evidence for the pre-formatting PR revision `ced1849c6174dc9eecf9cef083fcb8952a9e663d` (run set `528303...`): full Git-history secret scan passed (`52830378589`); Rust dependency audit and existing portal npm audit passed (`52830378603`); PostgreSQL migrations, schema/security assertions, restricted OIDC/session function tests, and tenant RLS integration passed, but the final Rust OIDC repository integration compile failed because `oidc` was moved into `AppState` before its tenant/client identifiers were used (`52830378721`); Rust quality stopped at formatting (`52830378538`), while the separate repository-quality job reached Clippy and failed on `clippy::collapsible_if` plus the same moved-value error (`52830378757`); Markdown lint failed on ordered-list prefixes MD029 and multiple blank lines MD012 (`52830378757`). Frontend build validation passed. Release candidate run `52830383031` stopped because no reviewed `Cargo.lock` was committed. After these results, formatting edits were applied across 37 Rust source/test files based on 478 formatter diff blocks; the moved OIDC value is now cloned when constructing `AppState`, the nested font-path condition is collapsed, and the Markdown list prefixes/blank lines were normalized. These source corrections have not yet been re-tested on the current PR head. No current-head Rust format, Clippy, test, build, or PostgreSQL integration pass is claimed.
- `Cargo.lock` is absent. The manual refresh workflow is defined, but this environment has no GitHub workflow-dispatch action; do not fabricate a lockfile or claim that workflow ran. The dependency-audit workflow generated a temporary lockfile in CI and both Rust/npm audits passed, but the release workflow requires the reviewed lockfile to be committed.
- The branch is more than 300 commits ahead and 6 commits behind `main`; inspect the six base-only commits before any synchronization. Inspect the six base-only commits before any synchronization; do not merge blindly.
- The Rust portal remains an incomplete migration foundation. API mutation middleware now validates a supplied browser session and CSRF token, and the API has a protected logout endpoint; however, API handlers still require the existing bearer principal, the portal does not yet authenticate requests from the session cookie, and full feature parity is not complete.
- Keep the existing portal and production application unchanged until all mandatory stages are complete.

## Engineering iteration — 2026-12-31

- Inspected the actual Rust CI job logs instead of relying on queued status summaries. Confirmed the Rust quality job stops at formatting; test and build steps never start. The required remediation is to run the pinned Rust formatter over the entire workspace and commit the resulting formatting changes before interpreting later CI results.
- Inspected PostgreSQL migration validation logs. Ordered migrations all apply, but the smoke-test DO block had an unterminated dollar-quoted body. Corrected the final terminator from `$;` to `$$;` in commit `70a0c32acefd23486729957099a194a551d7b4e8` and re-fetched the file to verify the exact `$$;` ending. This is a source correction only until the migration workflow reruns successfully.
- Confirmed release packaging is intentionally blocked by the absent reviewed `Cargo.lock`; did not fabricate or hand-author a dependency lockfile. The secret scan passed on the inspected head; the npm dependency audit passed, while the Rust dependency audit was still running.
- Session-cookie authentication is still not wired into `AuthenticatedPrincipal`. Do not treat the existing CSRF middleware as cookie authentication. Before enabling it, implement explicit bearer-versus-cookie credential exclusivity, active local-account identity resolution from the session's user ID, and fail-closed handling, then add route-level tests and obtain green CI evidence.


## Engineering iteration — follow-up CI remediation

- Inspected the actual CI logs for run set `528303...`. The PostgreSQL workflow applied all migrations and passed structural security assertions, OIDC transaction function tests, session function tests, and tenant RLS integration; its final Rust OIDC repository test was blocked by a compile-time moved-value error in `backend-rust/src/main.rs`.
- Fixed the moved `OidcVerifier` value by cloning it into `AppState` before using its tenant/client identifiers to construct the Entra token-exchange client. This preserves the verifier for both API authentication and the browser code-exchange configuration.
- Fixed Clippy's `collapsible_if` warning in production preflight without suppressing the lint or weakening the PDF font-path validation.
- Normalized ordered-list prefixes and repeated blank lines in this tracker to address MD029/MD012 findings.
- Applied pinned `rustfmt`-reported layout changes across 37 Rust files (478 diff blocks extracted from the CI formatter output), then manually completed several redacted log hunks. Because GitHub connector commits did not launch new PR/push workflow runs in this session, the latest formatting and code changes remain unverified by a fresh CI execution. Treat formatter completion as pending until `cargo fmt --all -- --check` passes on the exact head SHA.
- Latest PR head at this update: `952f98454f934cb6dbc35928c6ad324b3b49b26f`; PR #61 remains open and Draft, not merged. Branch divergence is 361 commits ahead and 6 behind `main`; do not synchronize blindly. Vercel checks still report external `build-rate-limit` failures. No production release is authorized or performed.
