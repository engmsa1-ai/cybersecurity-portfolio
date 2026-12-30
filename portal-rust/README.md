# Global Line Rust-native Portal (migration foundation)

This crate is the server-rendered Rust replacement foundation for the former browser application.

## Runtime
- Rust 2024 / Axum.
- HTML rendered on the server; styles are served as CSS.
- No Node.js, npm, Vite, browser JavaScript, or WebAssembly runtime.
- Default bind: 127.0.0.1:8080. Configure with PORTAL_BIND_ADDRESS and PORTAL_PORT.

## Current scope
The crate currently provides the RTL navigation shell, section routes, security headers, a liveness endpoint, opaque token primitives, and a PostgreSQL session lifecycle store. The session store supports issue, validate, CSRF digest verification, single-session revocation, and account-wide revocation; raw session/CSRF tokens are never persisted. CSRF request values can be parsed through the strict `x-csrf-token` header helper, but route-level enforcement is not yet wired. PostgreSQL migration `008_portal_session_policy_constraints.sql` independently enforces the 12-hour maximum session lifetime and requires activity timestamps to precede expiry. It is not yet wired into HTTP login/logout handlers or an Entra ID Authorization Code + PKCE flow. Tenant-aware API proxying and the existing portal's business workflows are also not implemented.

## Migration gate
Do not remove the existing portal until the Rust portal has equivalent Entra ID Authorization Code + PKCE handling, server-side session storage and CSRF protection, tenant/role enforcement, API-backed workflows, evidence/report behavior, accessibility checks, and passing integration/security tests. No production deployment is configured by this crate.
