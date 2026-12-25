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
  - returns a non-null displayName consistent with the OpenAPI UserSummary contract;
  - sets transaction-local app.user_id before querying memberships;
  - returns only active memberships in active tenants.
- Membership-verified tenant transaction helper (library layer; not yet wired to business routes):
  - treats a requested tenant ID only as a selector, never as proof of authorization;
  - verifies an active local account, active membership, and active tenant before setting app.tenant_id;
  - sets app.user_id and app.tenant_id transaction-locally on the same SQLx transaction;
  - returns the active membership role and ID for subsequent server-side authorization;\n  - maps only the five database-approved roles and fails closed for unknown values;\n  - provides separate checks for engagement management, assessment, and review permissions.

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
    cargo check --workspace
    cargo test --workspace
    cargo run -p global-line-assessment-api

The default bind address is loopback-only. Do not commit real credentials or tokens.

## Security boundaries

- No other business route is exposed by the Rust service yet.
- Existing TypeScript routes remain authoritative.
- The database runtime role must not own protected tables or have BYPASSRLS.
- app.user_id is set transaction-locally before membership queries; app.tenant_id is set only after an active membership is verified in the same transaction.
- Do not route customer traffic to this service until PostgreSQL RLS integration tests and API contract parity pass.

## Remaining identity and migration gates

1. Wire the tenant transaction helper and role checks into every tenant-owned business query; the API contract requires tenant identity to be resolved from authenticated membership.
2. Add Rust integration tests against a disposable PostgreSQL database for active/inactive membership, tenant isolation, and cross-tenant denial.
3. Add deterministic signed-token tests for key rotation, unknown key IDs, issuer/audience, expiry, and malformed credentials.
4. Compare every migrated route with api/openapi-v1.yaml before exposing it.

Evidence upload and report publication remain disabled until their security dependencies are implemented.
