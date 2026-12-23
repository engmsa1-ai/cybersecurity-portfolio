## Container packaging

A multi-stage Node 22 Alpine Dockerfile is provided. The runtime image runs as the unprivileged `node` user, exposes only the API port, and has a liveness health check. CI builds the image without publishing it. The `.env.example` file contains placeholders only; production must use a managed secret store, a verified PostgreSQL TLS connection, a real OIDC issuer, and an exact trusted CORS origin. No image is deployed or pushed by this repository workflow.

# Backend service foundation

**Status:** Initial code scaffold; CI-validated, not deployed, and not production-ready.

The current GitHub Actions checks install dependencies, run strict TypeScript type-checking, build the backend, build the container image, and exercise the PostgreSQL migration/RLS smoke test. These are automated build and isolated integration checks; they do not establish that a production service is deployed or that every authorization path has been independently security-tested.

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
- Engagement assignment listing, creation, and revocation at `/api/v1/tenants/{tenantId}/engagements/{engagementId}/assignments`; tenant administrators may grant all supported roles, while engagement managers may grant assessor/client-viewer only; database RLS and append-only triggers enforce assignment scope and audit lifecycle events
- Tenant-scoped finding listing and creation under an engagement
- Remediation-action listing and creation under a finding
- Assessment report records with draft, review, approval, and publication transitions
- Authorized HTML report preview with output escaping, no-store cache policy, and published-only client-viewer access
- Tenant administrator member listing and role/status management, including last-active-administrator protection
- Tenant-scoped audit-event reading for tenant administrators and reviewers
- Control assessment listing/creation, in-scope asset validation, and independent reviewer decision (self-review blocked)
- Evidence metadata registration and tenant-scoped metadata reads, with a quarantine-first lifecycle model
- Reviewer separation-of-duties check: report creator cannot approve their own report
- Server-side membership checks, transaction-local RLS context, role gates for creation, and audit-event insertion
- Explicit single-origin CORS policy and unauthenticated liveness/readiness probes
- Request authorization-header redaction in logs
- Bounded request body and request timeout
- Generic error responses

## Important prerequisites

1. Apply only a reviewed database migration in an isolated disposable PostgreSQL environment.
2. Provision an OIDC provider and confirm issuer, audience, JWKS URI, key rotation, and token claims.
3. Provision the user and membership lifecycle; this scaffold deliberately does not auto-provision users.
4. Review every route's server-side tenant membership resolution, transaction-local RLS context, and per-object authorization before adding tenant-owned CRUD routes.
5. Configure CORS with an explicit allowlist and CSRF protection if browser cookie sessions are adopted. This bearer-token scaffold does not enable cookie authentication.
6. Add structured audit-event writes, request correlation, observability, and secrets-manager integration.
7. Add integration tests for invalid tokens, revoked memberships, tenant isolation, and database outages.

## Local development

Copy `.env.example` to a private environment file and replace every placeholder using a secrets manager or local untracked secret file. Never commit credentials or real customer data.

The repository CI installs the pinned direct dependency versions and runs `npm run typecheck` and `npm run build`. No local install or database-backed runtime test has been performed.

## Security limitations

- Only initial read/create routes exist for engagements, findings, and remediation actions; update/delete workflows are not implemented. Assignment list/create/revoke routes are scaffolded but require dedicated API-level negative tests and OIDC-backed staging verification.
- Tenant context is resolved in each current tenant-owned route using active membership checks; this requires dedicated negative integration tests before production.
- No automatic account provisioning or invitation delivery; member administration applies to already-provisioned accounts.
- No evidence file upload/download or object-storage integration. Evidence metadata registration is available, but the API deliberately issues no upload URL while private storage and malware scanning are unconfigured.
- Report lifecycle records are implemented; PDF rendering and report artifact storage are not implemented.
- Report workflow state transitions are implemented, but no PDF generation, content snapshot, or client delivery channel exists.
- Audit-event persistence is implemented for selected create, membership, and report lifecycle actions; denied/failed actions and read events are not comprehensively audited. A tenant-scoped audit read endpoint is available to administrators and reviewers.
- No deployment configuration, production secret store, or operational monitoring.
- The database connection pool uses TLS verification in production mode; certificate and provider-specific connection requirements must be reviewed.
