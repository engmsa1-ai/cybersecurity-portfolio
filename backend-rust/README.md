# Canonical Rust API

This directory contains the sole backend implementation for the Global Line assessment platform. Rust/Axum is the only supported backend runtime. The static browser portal remains a separate frontend.

## Implemented

- Axum/Tokio HTTP server with graceful shutdown.
- PostgreSQL connection pool.
- Liveness and database-readiness endpoints.
- Structured HTTP tracing with authorization credentials excluded from request logging.
- Runtime controls: exact-origin CORS, 100 requests per client IP per minute, a 1 MB request-body limit, and a 15-second request timeout.
- Security response headers and a structured JSON 404 response.
- Runtime configuration accepts `API_BIND_ADDRESS` / `API_PORT`; `CORS_ORIGIN` is mandatory and must be one explicit HTTP(S) origin.
- Strict Entra authorization-code callback query and browser-cookie binding parser in the API auth layer; parser validation is not yet a completed callback/session exchange.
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

Requirements: Rust 1.94 or newer and a reachable PostgreSQL instance with reviewed migrations applied.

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
    cargo test --workspace

The PostgreSQL integration tests require a disposable database with the reviewed migrations applied. Never point tests at production data.

## Configuration

See the root `.env.example` and the deployment readiness document. Do not commit real credentials or private keys.

## Security and release status

The Rust API is the only backend implementation. A successful compile or unit-test run does not certify production readiness. Tenant isolation, signed-token validation, evidence storage and scanning, report archiving, Persian/RTL PDF rendering, staging integration, backups, monitoring, and rollback evidence remain release gates. Production deployment is not authorized by this document.
