# Legacy TypeScript compatibility suite

**Runtime status: retired.** This directory is not a deployable API service. The production-facing backend implementation is the Rust/Axum workspace in `/backend-rust`.

## Scope

This directory is retained temporarily as a migration oracle:
- TypeScript/Zod request-contract fixtures used to compare legacy validation behavior.
- Legacy auth-policy and evidence-contract tests used as compatibility references.
- TypeScript type-checking to keep the reference fixtures executable during the migration.

Node.js is required only to run these compatibility checks. It is not required to build, start, package, or operate the API runtime.

## Commands

```sh
npm ci --ignore-scripts --no-fund
npm run typecheck
npm test
```

## Runtime and deployment

- Do not use a Node.js or Fastify server from this directory.
- Do not build or deploy a container from this directory.
- Build and package the API from the repository root with `backend-rust/Dockerfile`.
- The Rust executable is `global-line-assessment-api`; its startup configuration and preflight validation are implemented in Rust.
- The static portal remains a separate frontend package under `/portal`; its TypeScript/JavaScript build tooling is not a backend runtime dependency.

## Removal gate

Do not delete this compatibility suite until Rust-vs-TypeScript differential tests cover request schemas, HTTP status/body/error contracts, authorization behavior, Entra token/JWKS behavior, evidence handling, report behavior, and tenant isolation. Passing these reference tests alone does not establish complete migration parity.

No production deployment is performed by this repository workflow.
