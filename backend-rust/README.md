# Rust API foundation

This directory contains the additive Rust implementation of the Global Line assessment API.

## Implemented

- Axum/Tokio HTTP server with graceful shutdown.
- PostgreSQL connection pool.
- Liveness and database-readiness endpoints.
- Structured HTTP tracing.
- Microsoft Entra v2 delegated-token verifier and Axum request extractor:
  - tenant-specific issuer and JWKS endpoint derived from the configured tenant GUID;
  - RS256-only signature validation and key-id selection;
  - issuer, audience, expiry, not-before, subject, tenant, version, approved SPA, and delegated scope checks;
  - ten-minute JWKS cache, HTTPS-only retrieval, and redirects disabled;
  - strict single Bearer-header parsing; rejected credentials are not logged.

## Local development

Requirements: Rust 1.85 or newer and a reachable PostgreSQL instance.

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

## Important boundary

The verifier and extractor are initialized at startup but are not yet used by business handlers. No business route is exposed by the Rust service. Existing TypeScript routes remain authoritative. Do not route customer traffic to this service.

## Remaining identity gates

1. Resolve verified issuer/subject to an active internal user and tenant membership from PostgreSQL.
2. Set transaction-scoped tenant/user context safely for every tenant-owned query.
3. Add integration tests for real PostgreSQL RLS and cross-tenant denial.
4. Add deterministic signed-token tests for key rotation, unknown key IDs, issuer/audience, expiry, and malformed credentials.
5. Compare every migrated route with api/openapi-v1.yaml before exposing it.

Evidence upload and report publication remain disabled until their security dependencies are implemented.
