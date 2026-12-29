# Retired TypeScript backend reference

**Runtime status: retired.** The API runtime is implemented in Rust/Axum under `/backend-rust`.

The legacy TypeScript source under `/backend/src` is retained temporarily for historical review only. It is not built, started, packaged, deployed, or tested by the project workflows.

## Runtime and build

- Rust is the only backend implementation used by CI release-candidate packaging.
- Build and package the API from the repository root with `backend-rust/Dockerfile`.
- The executable is `global-line-assessment-api`.
- PostgreSQL migrations, tenant RLS checks, Rust unit/integration tests, RustSec auditing, and release artifact checks run through the Rust workflows.
- The static portal under `/portal` remains a separate frontend. Its JavaScript/TypeScript tooling and dependencies are intentionally retained because they build the browser UI, not the backend.

## Migration boundary

The legacy backend TypeScript dependency manifests, lockfile, compiler configuration, and TypeScript test suite have been removed. Do not restore Node/Fastify as a backend runtime.

This does not by itself certify complete behavioral parity or authorize production deployment. Continue to require Rust API contract, Entra authentication, tenant isolation, evidence, report, and Persian/Dari PDF validation before production use.
