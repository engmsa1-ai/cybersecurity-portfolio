# Rust backend migration plan

**Status:** In progress — additive foundation only  
**Source of truth:** `api/openapi-v1.yaml`  
**Compatibility rule:** Existing TypeScript API remains operational until each Rust capability passes parity and security acceptance.

## Architecture decision

- Frontend: retain TypeScript and Vite.
- API/backend: migrate incrementally to Rust using Axum and Tokio.
- Database: retain PostgreSQL, existing migrations, constraints, and row-level security.
- Contract: preserve existing OpenAPI paths, methods, status codes, request/response shapes, and error semantics unless a separately reviewed contract change is approved.

## Implemented foundation

- Rust workspace and API crate.
- Axum server with graceful shutdown.
- PostgreSQL pool with bounded connections and acquisition timeout.
- Liveness and database-readiness endpoints.
- Structured HTTP tracing.
- CI workflow for formatting, Clippy, tests, and compilation.

## Migration sequence

1. **Foundation and parity inventory**
   - Inventory every current route, middleware, schema, and database transaction.
   - Map TypeScript behavior to the OpenAPI contract.
   - Identify authorization, tenant-context, and audit requirements per operation.
   - Acceptance: reviewed route-by-route migration matrix and passing Rust CI.

2. **Identity and authorization**
   - Implement OIDC/JWT validation using issuer, audience, allowed algorithms, signature, expiry, and required claims.
   - Cache and rotate trusted JWKS safely.
   - Resolve user and tenant membership server-side; never accept a client tenant identifier as proof of authorization.
   - Acceptance: invalid-token, expired-token, wrong-issuer, wrong-audience, revoked-membership, and cross-tenant negative tests.

3. **Database and tenant isolation**
   - Reuse reviewed PostgreSQL migrations; do not silently weaken constraints or RLS.
   - Establish transaction-scoped user and tenant context using parameterized SQL.
   - Ensure connection-pool reuse cannot leak request context.
   - Acceptance: integration tests against PostgreSQL for every tenant-owned table and cross-tenant operation.

4. **Core domain APIs**
   - Port tenants, memberships, engagements, assessments, findings, and remediation workflows.
   - Preserve response compatibility and role allowlists.
   - Acceptance: contract tests against the existing OpenAPI document and authorization matrix.

5. **Evidence and reporting**
   - Keep evidence binaries out of the relational database.
   - Require private object storage, content/size validation, malware scanning, digest verification, retention controls, and short-lived authorized downloads.
   - Keep report publication disabled until immutable artifact storage, approval, and audit are implemented.
   - Acceptance: storage security tests, audit verification, and report integrity tests.

6. **Controlled cutover**
   - Run staging parity and load tests.
   - Compare API behavior and database effects.
   - Use a reversible routing switch with monitoring and rollback.
   - Retire TypeScript routes only after independent acceptance and explicit approval.

## Non-negotiable release gates

- No production traffic is routed to the Rust service during this foundation stage.
- No existing TypeScript backend or database migration is deleted or replaced.
- No tenant-owned route is exposed before authentication and object-level authorization are implemented.
- Liveness does not imply readiness; readiness requires a successful database query.
- CI success is necessary but does not prove live identity integration, tenant isolation, evidence scanning, or production readiness.
- Production deployment and destructive changes require separate explicit authorization.
