# Rust API foundation

This directory contains the additive Rust implementation of the Global Line assessment API.

## Implemented

- Axum/Tokio HTTP server with graceful shutdown.
- PostgreSQL connection pool.
- Liveness and database-readiness endpoints.
- Structured HTTP tracing.
- Microsoft Entra v2 delegated-token verification:
  - tenant-specific issuer and JWKS endpoint derived from the configured tenant GUID;
  - RS256-only signature validation and key-id selection;
  - issuer, audience, expiry, not-before, subject, tenant, version, approved SPA, and delegated scope checks;
  - ten-minute JWKS cache, HTTPS-only retrieval, and redirects disabled;
  - strict single Bearer-header parsing; rejected credentials are not logged.
- Authenticated GET /api/v1/me:
  - maps verified issuer/subject to one active local account;
  - returns active memberships in active tenants.
- Authenticated GET /api/v1/tenants:
  - returns only active tenant memberships belonging to the authenticated account.
- Authenticated GET /api/v1/tenants/{tenant_id}/engagements:
  - treats the tenant ID as a selector, never as authorization;
  - verifies the caller's active local account, membership, and active tenant before querying;
  - sets app.user_id and app.tenant_id transaction-locally on the same SQLx transaction;
  - denies client_viewer engagement discovery, matching the existing TypeScript route;
  - relies on PostgreSQL row-level security to restrict non-administrator members to assigned engagements;
  - returns the existing TypeScript list shape and the same newest-first 100-row limit.

## Local development

Requirements: Rust 1.85 or newer and a reachable PostgreSQL instance with the reviewed migrations applied.

Set environment variables:

    export DATABASE_URL='postgresql://USER:PASSWORD@127.0.0.1:5432/DATABASE'
    export API_BIND_ADDRESS='127.0.0.1'
    export API_PORT='8080'
    export ENTRA_TENANT_ID='00000000-0000-0000-0000-000000000000'
    export ENTRA_SPA_CLIENT_ID='00000000-0000-0000-0000-000000000000'
    export OIDC_AUDIENCE='00000000-0000-0000-0000-000000000000'
    export OIDC_ISSUER='https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0'

Then run:

    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace --all-targets
    cargo check --workspace --all-targets
    cargo run -p global-line-assessment-api

The default bind address is loopback-only. Do not commit real credentials or tokens.

## Security boundaries

- The existing TypeScript backend remains authoritative until Rust parity and security tests pass.
- The database runtime role must not own protected tables or have BYPASSRLS.
- app.user_id and app.tenant_id are transaction-local; tenant context is installed only after active membership is verified.
- Non-administrator engagement visibility is additionally constrained by engagement-assignment RLS policies.
- Do not route customer traffic to this service until PostgreSQL RLS integration tests and API contract parity pass.
- Evidence upload and report publication remain disabled until their security dependencies are implemented.

## Remaining gates

1. Add Rust integration tests against a disposable PostgreSQL database for active/inactive membership, assigned/unassigned engagements, tenant isolation, and cross-tenant denial.
2. Add deterministic signed-token tests for key rotation, unknown key IDs, issuer/audience, expiry, and malformed credentials.
3. Add OpenAPI linting and contract tests to CI.
4. Complete parity reviews for remaining business routes before exposing them.
