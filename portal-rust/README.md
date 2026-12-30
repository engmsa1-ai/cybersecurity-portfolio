# Global Line Rust-native Portal (migration foundation)

This crate is the server-rendered Rust replacement foundation for the former browser application.

## Runtime
- Rust 2024 / Axum.
- HTML rendered on the server; styles are served as CSS.
- No Node.js, npm, Vite, browser JavaScript, or WebAssembly runtime.
- Default bind: 127.0.0.1:8080. Configure with PORTAL_BIND_ADDRESS and PORTAL_PORT.
- Startup rejects invalid IP addresses, malformed/zero ports, and unsupported NODE_ENV values. In `production`, the bind address must be `0.0.0.0` for container networking.
- SIGINT and SIGTERM trigger graceful HTTP server shutdown; runtime logs include the bind address and port only, never credential values.
- `Dockerfile` builds a static musl executable and runs it from `scratch` as UID/GID `10001:10001`; the image exposes port `8080` and includes the CA bundle for future outbound TLS use. Build it from the repository root after the workspace lockfile is generated: `docker build --pull -f portal-rust/Dockerfile -t global-line-assessment-portal .`.
- The release-candidate workflow builds this image, verifies its non-root runtime identity, starts it, checks `/health/live`, and smoke-tests the RTL page and baseline security headers before packaging it.
- Both Rust service images carry OCI source/revision labels and an explicit `SIGTERM` stop signal. CI verifies the portal image revision equals the checked-out commit, checks CSS response headers, and confirms unknown portal routes return HTTP 404.
- Rust quality and dependency-audit workflows prefer a committed `Cargo.lock` and validate it with `cargo metadata --locked`; they retain a clearly marked temporary-generation fallback only while the repository lockfile is absent. Release-candidate packaging fails closed until a reviewed lockfile is committed.
- The manual lockfile refresh workflow may write only to a non-`main` branch, verifies a clean checkout, proves manifest files were not changed by resolution, checks regeneration stability, and validates non-empty Cargo metadata before committing.
- The repository `.dockerignore` excludes local environment files, private key/certificate files, Git metadata, and build/dependency caches from Docker build contexts.
- CI runs the portal container with a read-only root filesystem, no Linux capabilities, `no-new-privileges`, and bounded PID/memory/CPU resources.

## Current scope
The crate currently provides the RTL navigation shell, section routes, security headers, a liveness endpoint, opaque token primitives, and a PostgreSQL session lifecycle store. The session store supports issuing, validating, CSRF digest verification, and revoking an individual session; raw session/CSRF tokens are never persisted. Migration `011_portal_session_atomic_access.sql` restricts runtime database access to four narrowly scoped `SECURITY DEFINER` functions and denies direct table access. Account-wide revocation is intentionally not exposed to the portal runtime. Deployment provisioning must explicitly grant the application database login role membership in `portal_session_runtime`; the migration deliberately does not guess or grant access to an unknown login role. CSRF request values can be parsed through the strict `x-csrf-token` header helper, but route-level enforcement is not yet wired. PostgreSQL migration `008_portal_session_policy_constraints.sql` independently enforces the 12-hour maximum session lifetime and requires activity timestamps to precede expiry. The strict callback-query and browser-cookie parser has been moved into the canonical API auth layer; the actual HTTP callback, token exchange, identity-to-session issuance, and logout wiring remain incomplete. Tenant-aware API proxying and the existing portal's business workflows are also not implemented.

## Migration gate
Do not remove the existing portal until the Rust portal has equivalent Entra ID Authorization Code + PKCE handling, server-side session storage and CSRF protection, tenant/role enforcement, API-backed workflows, evidence/report behavior, accessibility checks, and passing integration/security tests. No production deployment is configured by this crate.
