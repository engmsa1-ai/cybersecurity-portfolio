# Canonical Rust API

This directory contains the sole backend implementation for the Global Line assessment platform. All legacy TypeScript backend source under `/backend/src` has been removed; Rust/Axum is the only supported backend runtime. The static portal remains a separate frontend.

## Implemented

- Axum/Tokio HTTP server with graceful shutdown.
- PostgreSQL connection pool.
- Liveness and database-readiness endpoints.
- Structured HTTP tracing with authorization credentials excluded from request logging.
- Runtime controls aligned with the legacy Fastify API: exact-origin CORS, 100 requests per client IP per minute, a 1 MB request-body limit, and a 15-second request timeout.
- Security response headers and a structured JSON 404 response.
- Runtime configuration accepts `API_BIND_ADDRESS` / `API_PORT`; `CORS_ORIGIN` is mandatory and must be one explicit HTTP(S) origin.
- Microsoft Entra v2 delegated-token verification:
  - tenant-specific issuer and JWKS endpoint derived from the configured tenant GUID;
  - RS256-only signature validation and key-id selection;
  - issuer, audience, expiry, not-before, subject, tenant, version, approved SPA, and delegated scope checks;
  - ten-minute JWKS cache, HTTPS-only retrieval, and redirects disabled;
  - strict single Bearer-header parsing; rejected credentials are not logged.
- Authenticated identity and tenant membership endpoints.
- Tenant-scoped engagement discovery with active account, membership, and tenant checks; transaction-local PostgreSQL tenant context; and RLS-backed assignment restrictions.
- Rust route modules for assignments, audit, control assessments, engagements, evidence, findings, identity, membership directory, memberships, remediation, reports, scope items, and tenants.

## Local development

Requirements: Rust 1.89 or newer and a reachable PostgreSQL instance with reviewed migrations applied.

Copy the repository-root `.env.example` to `.env`, replace development placeholders, or export the same variables in your shell.

Set environment variables:

    export DATABASE_URL='postgresql://USER:PASSWORD@127.0.0.1:5432/DATABASE'
    export API_BIND_ADDRESS='127.0.0.1'
    export API_PORT='8080'
    export CORS_ORIGIN='http://localhost:5173'
    export LOG_LEVEL='info'
    export ENTRA_TENANT_ID='00000000-0000-0000-0000-000000000000'
    export ENTRA_SPA_CLIENT_ID='00000000-0000-0000-0000-000000000000'
    export OIDC_AUDIENCE='00000000-0000-0000-0000-000000000000'
    export OIDC_ISSUER='https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0'
    export OIDC_JWKS_URL='https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/discovery/v2.0/keys'

Then run:

    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    cargo test --workspace --all-targets
    cargo check --workspace --all-targets
    cargo run -p global-line-assessment-api

The default bind address is loopback-only. Do not commit real credentials or tokens.

For a production environment-shape check, inject real values through an approved secret manager, set `NODE_ENV=production`, `API_BIND_ADDRESS=0.0.0.0`, and a verified-TLS PostgreSQL URL, then run:

    cargo run -p global-line-assessment-api -- --preflight

The preflight validates configuration shape only; it does not connect to PostgreSQL or prove staging/production readiness.

## Security boundaries and remaining release gates

Rust is the only backend runtime. All 21 legacy TypeScript backend source files, backend npm manifests and lockfile, TypeScript compiler configuration, Node backend container files, and backend TypeScript tests have been removed. Do not restore Node/Fastify or TypeScript as backend dependencies.

The migration is not yet certified for production. Evidence upload/download authorization, report publication, and Persian/Dari PDF shaping require further verification or implementation. The current PDF renderer does not establish verified Persian/RTL shaping; non-ASCII PDF output remains fail-closed.

Before production use, require:

1. Differential request/response tests for every route and every role/assignment combination against the documented API contract.
2. Rust integration tests against a disposable PostgreSQL database for active/inactive membership, assigned/unassigned engagements, tenant isolation, and cross-tenant denial.
3. Deterministic signed-token tests for key rotation, unknown key IDs, issuer/audience, expiry, and malformed credentials.
4. OpenAPI linting and contract tests in CI.
5. Verified report PDF font embedding, Persian shaping, right-to-left layout, pagination, and output integrity.
6. End-to-end frontend integration and staging validation.

The portal's JavaScript/Node build toolchain is intentionally retained because it builds the browser UI. No TypeScript source files or TypeScript compiler configuration remain in the portal; the frontend toolchain is not part of the backend runtime.
