# Rust API foundation

This directory contains the first, additive Rust implementation of the Global Line assessment API.

## Current scope

- Axum/Tokio HTTP server.
- PostgreSQL connection pool.
- Liveness endpoint: `GET /health/live`.
- Readiness endpoint: `GET /health/ready` (performs a database query).
- Graceful shutdown and structured request tracing.

The existing TypeScript API remains in place. No production routes, tenant authorization, OIDC validation, evidence storage, or report publication have been migrated yet. Do not route customer traffic to this service.

## Local development

Requirements: Rust 1.85 or newer and a reachable PostgreSQL instance.

Set environment variables:

```sh
export DATABASE_URL='postgresql://USER:PASSWORD@127.0.0.1:5432/DATABASE'
export API_BIND_ADDRESS='127.0.0.1'
export API_PORT='8080'
```

Then run:

```sh
cargo fmt --all -- --check
cargo check --workspace
cargo test --workspace
cargo run -p global-line-assessment-api
```

The default bind address is loopback-only. Set an explicit bind address only in a controlled environment with appropriate network controls.

## Security gates before feature migration

1. Define and test OIDC/JWT validation against the existing OpenAPI contract and identity provider configuration.
2. Resolve tenant context exclusively from authenticated server-side membership.
3. Enforce object-level authorization in handlers and retain PostgreSQL RLS as defense in depth.
4. Add cross-tenant negative tests before exposing tenant-owned routes.
5. Integrate private evidence storage, malware scanning, retention, and audit before accepting files.
6. Keep report publication disabled until immutable artifact storage and approval workflows exist.

The OpenAPI document remains the API contract. Existing TypeScript behavior must be characterized before each route is ported.
