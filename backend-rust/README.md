# Rust API migration target

This directory contains the Rust implementation being validated as the canonical Global Line assessment API. The legacy TypeScript backend remains in the repository until every parity and release gate passes.

## Implemented

- Axum/Tokio HTTP server with graceful shutdown.
- PostgreSQL connection pool.
- Liveness and database-readiness endpoints.
- Structured HTTP tracing with authorization credentials excluded from request logging.
- Runtime controls aligned with the legacy Fastify API: exact-origin CORS, 100 requests per client IP per minute, a 1 MB request-body limit, and a 15-second request timeout.
- Security response headers and a structured JSON 404 response.
- Runtime configuration accepts the Rust-native `API_BIND_ADDRESS` / `API_PORT` variables and the legacy `HOST` / `PORT` aliases; `CORS_ORIGIN` is mandatory and must be one explicit HTTP(S) origin.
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

Requirements: Rust 1.89 or newer and a reachable PostgreSQL instance with the reviewed migrations applied.

Copy the repository-root `.env.example` to `.env`, replace the development placeholders, or export the same variables in your shell.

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

For a production environment-shape check, inject the real values through the approved secret manager, set `NODE_ENV=production`, `HOST=0.0.0.0`, and a verified-TLS PostgreSQL URL, then run:

    cargo run -p global-line-assessment-api -- --preflight

The preflight validates configuration shape only; it does not connect to PostgreSQL or prove staging/production readiness.

## Security boundaries

- The existing TypeScript backend remains authoritative until every route, authorization rule, response contract, error behavior, and operational control has passed parity and security tests.
- The database runtime role must not own protected tables or have BYPASSRLS.
- app.user_id and app.tenant_id are transaction-local; tenant context is installed only after active membership is verified.
- Non-administrator engagement visibility is additionally constrained by engagement-assignment RLS policies.
- Do not route customer traffic to this service until PostgreSQL RLS integration tests and API contract parity pass.
- Evidence upload and report publication remain disabled until their security dependencies are implemented.
- `PDF_FONT_PATH` is rejected by the Rust runtime for now: the current built-in PDF renderer does not support the legacy custom-font setting or verified Persian/RTL shaping. The API fails closed for non-ASCII PDF content; this remains a migration blocker for Unicode PDF parity.

## Remaining gates

1. Complete differential request/response tests for every legacy Fastify route and every role/assignment combination.
2. Add Rust integration tests against a disposable PostgreSQL database for active/inactive membership, assigned/unassigned engagements, tenant isolation, and cross-tenant denial.
3. Add deterministic signed-token tests for key rotation, unknown key IDs, issuer/audience, expiry, and malformed credentials.
4. Add OpenAPI linting and contract tests to CI.
5. Verify report PDF font embedding, Persian shaping, right-to-left layout, pagination, and output integrity.
6. Replace the TypeScript backend in deployment and CI only after the above gates pass; keep the static portal's TypeScript build.
