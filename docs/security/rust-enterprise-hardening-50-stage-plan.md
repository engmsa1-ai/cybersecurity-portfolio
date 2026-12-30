# Rust Enterprise Hardening — 50-Stage Delivery Plan

**Repository:** `engmsa1-ai/cybersecurity-portfolio`  
**Branch:** `migration/remove-typescript-rust-backend`  
**Release rule:** No merge, production deployment, or retirement of the existing application until the applicable gates are evidenced and explicitly approved.

A stage is marked **implemented** only when its code/configuration is committed. That does not imply its tests or CI have passed. Integration, staging, and operational stages remain pending until independently verified.

## Implemented in the repository

- **1.** **Reject CSRF checks for inactive users** — the CSRF lookup joins `app_users` and requires `status = 'active'`.
- **2.** **Strict CSRF header token parser** — added canonical opaque-token parsing for `x-csrf-token`; not yet wired to HTTP middleware.
- **3.** **Database-enforced absolute session lifetime** — migration 008 caps sessions at 12 hours.
- **4.** **Database-enforced activity timestamp boundary** — migration 008 requires `last_seen_at < expires_at`.
- **5.** **Session-control documentation** — portal README describes the controls and their integration boundary.
- **6.** **Malformed-session fail-closed tests** — tests exercise malformed session/CSRF/revocation inputs without requiring a live database.
- **7.** **Session lifetime boundary tests** — tests ensure zero and over-limit lifetimes are rejected before database access.
- **8.** **Rust CI gate definition** — added a GitHub Actions workflow for formatting, Clippy, workspace tests/build, and Rust dependency audit. The workflow has not yet been observed passing.

## Remaining stages

### Database and session hardening

- **9.** **Validate migration ordering** — verify migrations 001–008 apply in order on an empty PostgreSQL database.
- **10.** **Upgrade-path verification** — apply migrations to a representative pre-session schema and confirm no data loss.
- **11.** **Migration integrity checks** — verify constraints, indexes, ownership, and policy definitions after migration.
- **12.** **Dedicated portal DB role** — provision a non-owner runtime role with no `BYPASSRLS` capability.
- **13.** **Least-privilege grants** — grant only the required portal session SELECT/INSERT/UPDATE operations.
- **14.** **Privilege regression tests** — prove the runtime role cannot alter schema, read unrelated tables, or bypass row security.
- **15.** **Session lifecycle integration tests** — exercise create, validate, expiry, single revoke, and all-session revoke against PostgreSQL.
- **16.** **Inactive-account integration tests** — prove disabled users cannot create, validate, or CSRF-authorize sessions.
- **17.** **Concurrent revocation tests** — test racing validation and revocation operations.
- **18.** **Session cleanup policy** — add bounded, indexed cleanup for expired/revoked rows with retention requirements.
- **19.** **Session activity policy** — define and test idle timeout separately from the absolute 12-hour cap.
- **20.** **Session observability** — add safe metrics for issue, validation, expiry, and revocation without logging tokens or sensitive identifiers.

### Microsoft Entra ID authentication

- **21.** **OIDC transaction model** — define transaction ID, state, nonce, PKCE verifier, redirect URI, tenant, and expiry.
- **22.** **PKCE S256 implementation** — add verifier/challenge generation and strict validation.
- **23.** **PKCE test vectors** — add deterministic positive, negative, and malformed-input tests.
- **24.** **One-time state storage** — persist short-lived state with atomic consume semantics.
- **25.** **Nonce replay protection** — bind nonce to the login transaction and consume it once.
- **26.** **Verifier protection at rest** — choose and document a key-management/encryption mechanism before storing PKCE verifier material.
- **27.** **Authorization URL builder** — enforce tenant-specific authority, registered redirect URI, response mode, scopes, state, nonce, and S256 challenge.
- **28.** **Authorization code exchange** — implement bounded-time HTTPS-only exchange with redirects disabled.
- **29.** **ID-token validation integration** — validate signature, issuer, audience, tenant, timestamps, and nonce against the selected transaction.
- **30.** **Account linking rules** — map immutable issuer/subject claims to existing local users; never trust email as the sole identity key.
- **31.** **Callback replay defenses** — reject duplicate, expired, mismatched, and already-consumed authorization transactions.
- **32.** **Authentication error handling** — return safe user-facing errors and avoid leaking provider responses or tokens.
- **33.** **Entra staging verification** — execute the complete flow against a non-production Entra application and document evidence.

### Portal and authorization integration

- **34.** **Login/logout HTTP routes** — connect the verified OIDC flow to portal endpoints.
- **35.** **Session cookie delivery** — set and clear the host-only Secure, HttpOnly, SameSite cookie only over HTTPS.
- **36.** **CSRF middleware** — enforce the CSRF header on every state-changing browser request; exempt only explicitly justified non-browser endpoints.
- **37.** **Origin and method checks** — validate browser Origin/Referer policy as defense in depth.
- **38.** **Logout revocation** — revoke the server-side session before expiring the cookie; handle provider logout separately.
- **39.** **Tenant-context derivation** — derive tenant scope from authorized memberships, never directly from an untrusted request header.
- **40.** **Role authorization matrix** — encode and test tenant-administrator, manager, assessor, reviewer, and viewer permissions.
- **41.** **Cross-tenant isolation tests** — prove every tenant-scoped API denies foreign tenant identifiers.
- **42.** **Audit event coverage** — record authentication, authorization, membership, and privileged actions without secrets or unnecessary personal data.

### Quality, operations, and release

- **43.** **API contract parity** — compare Rust endpoints and response contracts against the existing application.
- **44.** **Portal workflow parity** — verify engagement, scope, assessment, evidence, finding, remediation, and report workflows.
- **45.** **Accessibility and RTL verification** — test keyboard navigation, labels, contrast, responsive behavior, and Persian RTL layout.
- **46.** **Security regression suite** — test malformed input, abuse limits, replay, CSRF, cookie handling, authorization, and dependency advisories.
- **47.** **Supply-chain provenance** — generate and retain SBOMs, lockfiles, checksums, and build provenance for release candidates.
- **48.** **Operational readiness** — document secrets, TLS, database backup/restore, monitoring, alerting, and incident response.
- **49.** **Staging and rollback rehearsal** — execute deployment, smoke tests, rollback, and data recovery without touching production.
- **50.** **Formal release gate** — require all mandatory checks to pass, review migration and feature parity evidence, obtain explicit approval, and only then consider merge/deployment.

## Evidence policy

- Commit created ≠ tests passed.
- Workflow configured ≠ workflow passed.
- A pending, missing, skipped, or rate-limited CI check is not a pass.
- No raw session tokens, CSRF tokens, authorization codes, access tokens, refresh tokens, or client secrets may be committed or logged.
- Keep the existing production application unchanged until stages 9–50 and the formal release gate are complete.
