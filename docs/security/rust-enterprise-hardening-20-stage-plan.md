# Rust Enterprise Security Hardening — 20-Stage Execution Plan

**Scope:** Rust API, Rust portal, PostgreSQL, Microsoft Entra ID integration, and the migration gate.  
**Release policy:** No production release, no PR merge, and no removal of the existing application until the required checks pass.

## Completed in this development batch

- **1.** **CSRF account-state enforcement** — CSRF digest lookup now joins `app_users` and rejects inactive accounts.
- **2.** **Strict CSRF header parsing** — added a canonical opaque-token parser for the `x-csrf-token` header; this is a parsing primitive, not yet route enforcement.
- **3.** **Database session lifetime guard** — migration 008 adds a database-level 12-hour absolute lifetime constraint.
- **4.** **Database activity-time guard** — migration 008 requires `last_seen_at < expires_at`.
- **5.** **Migration documentation** — portal README now records the new controls and explicitly identifies the remaining integration gap.

## Remaining execution stages

- **6.** **Migration-chain validation** — run all migrations against an empty PostgreSQL database and an upgrade fixture; verify rollback and repeatability expectations.
- **7.** **Database role design** — define a dedicated portal runtime role with only required SELECT/INSERT/UPDATE privileges; do not grant broad schema or table ownership.
- **8.** **Session-store integration tests** — test create, active/inactive user, expiry, revocation, CSRF success/failure, and concurrent revocation against PostgreSQL.
- **9.** **OIDC transaction design** — specify one-time state, nonce, PKCE verifier, redirect URI, issuer, tenant, and strict transaction expiry.
- **10.** **PKCE primitives** — implement S256 challenge generation and strict verifier validation with deterministic unit tests.
- **11.** **OIDC transaction persistence** — store one-time authorization transactions with replay protection and bounded lifetime; protect the verifier at rest using a reviewed key-management design.
- **12.** **Authorization-code exchange** — implement HTTPS-only, redirect-disabled, bounded-time token exchange against the tenant-specific Microsoft endpoint.
- **13.** **ID-token validation** — validate signature, issuer, audience, authorized party where applicable, nonce, timestamps, and tenant binding before local account resolution.
- **14.** **Login callback hardening** — reject missing, duplicate, expired, replayed, or mismatched state/nonce/PKCE transactions.
- **15.** **Session issuance integration** — create a local session only after successful identity validation and active local account mapping.
- **16.** **Cookie and CSRF delivery** — set the host-only Secure/HttpOnly session cookie; deliver CSRF separately and enforce it on every state-changing browser route.
- **17.** **Logout and revocation** — revoke the current server-side session, expire cookies, and handle provider logout without treating front-channel logout as authoritative.
- **18.** **Tenant and role authorization** — apply tenant context and role checks consistently to every portal API operation; test cross-tenant denial.
- **19.** **Security and reliability verification** — add abuse, replay, concurrency, timeout, malformed-input, dependency, secret-scan, and accessibility tests; review logs for token/PII leakage.
- **20.** **Release-readiness gate** — verify Rust build/test, migration compatibility, Entra staging flow, feature parity, backup/restore, operational runbooks, and rollback plan; only then request human approval to merge or deploy.

## Acceptance rules

- A stage is complete only when its code or operational artifact exists and its relevant test evidence is recorded.
- A successful commit is not proof of a successful build or test.
- A CI run that is pending, absent, skipped, or blocked is not a pass.
- Do not put access tokens, refresh tokens, raw session tokens, client secrets, or authorization codes in logs or repository files.
- Keep the current production application untouched until the migration gate is satisfied.
