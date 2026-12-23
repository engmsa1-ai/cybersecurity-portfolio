# Backend service foundation

**Status:** Initial code scaffold only. It is not deployed, has not been dependency-installed or runtime-tested, and is not production-ready.

## Stack

- Node.js 22+
- TypeScript with strict compiler checks
- Fastify HTTP server
- PostgreSQL connection pool
- OIDC JWT verification using a configured remote JWKS endpoint
- Helmet security headers and request rate limiting

## Implemented scaffold

- Liveness and database-readiness endpoints
- OIDC bearer-token verification (issuer, audience, signature, expiry)
- Current-user and active-membership lookup at `GET /api/v1/me`
- Tenant-scoped engagement listing and creation at `/api/v1/tenants/{tenantId}/engagements`
- Tenant-scoped finding listing and creation under an engagement
- Remediation-action listing and creation under a finding
- Server-side membership check, transaction-local RLS context, role gate for creation, and audit-event insertion
- Request authorization-header redaction in logs
- Bounded request body and request timeout
- Generic error responses

## Important prerequisites

1. Apply only a reviewed database migration in an isolated disposable PostgreSQL environment.
2. Provision an OIDC provider and confirm issuer, audience, JWKS URI, key rotation, and token claims.
3. Provision the user and membership lifecycle; this scaffold deliberately does not auto-provision users.
4. Add server-side tenant selection from a verified active membership, transaction-local RLS context, and per-object authorization before adding tenant-owned CRUD routes.
5. Configure CORS with an explicit allowlist and CSRF protection if browser cookie sessions are adopted. This bearer-token scaffold does not enable cookie authentication.
6. Add structured audit-event writes, request correlation, observability, and secrets-manager integration.
7. Add integration tests for invalid tokens, revoked memberships, tenant isolation, and database outages.

## Local development

Copy `.env.example` to a private environment file and replace every placeholder using a secrets manager or local untracked secret file. Never commit credentials or real customer data.

Install dependencies with the approved package manager, run `npm run typecheck`, then `npm run build`. No install or runtime test has been performed as part of this repository commit.

## Security limitations

- Only initial read/create routes exist for engagements, findings, and remediation actions; update/delete workflows are not implemented.
- No tenant context is trusted from the client; tenant context resolution is not implemented yet.
- No automatic account provisioning.
- No evidence upload or download endpoints.
- No report generation or release workflow.
- No audit-event persistence yet.
- No deployment configuration, production secret store, or operational monitoring.
- The database connection pool uses TLS verification in production mode; certificate and provider-specific connection requirements must be reviewed.
