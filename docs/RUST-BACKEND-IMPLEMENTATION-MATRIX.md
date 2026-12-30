# Rust Backend Implementation and Release Matrix

## Scope

The canonical server-side API is implemented in `backend-rust/`. The browser portal in `portal/` remains JavaScript and is built with Node.js and Vite; it is a separate frontend and is not part of the Rust backend.

This document tracks Rust implementation coverage and release evidence. A route existing in the codebase does not, by itself, prove behavioral or security correctness.

## Runtime and infrastructure

| Capability | Rust implementation | Verification required |
|---|---|---|
| HTTP server and graceful shutdown | `backend-rust/src/main.rs` | Startup, shutdown, bind and signal tests |
| Application routing and middleware | `backend-rust/src/lib.rs` | CORS, rate limit, body limit, timeout and security-header tests |
| Configuration and production preflight | `backend-rust/src/config.rs` and `backend-rust/src/auth/entra.rs` | Missing, malformed and production configuration tests |
| PostgreSQL connection pool | `backend-rust/src/db.rs` | Connection lifecycle and failure handling |
| Microsoft Entra identity validation | `backend-rust/src/auth/entra.rs` | Signature, issuer, audience, expiry and key-rotation tests |
| Authenticated principal extraction | Axum authentication extractors | Missing, malformed and invalid credential tests |
| Assignment and membership authorization | Route policies and database lifecycle functions | Role matrix and last-administrator protection |

## Route coverage

| Capability | Rust route module |
|---|---|
| Identity | `routes/identity.rs` |
| Membership directory and membership lifecycle | `routes/membership_directory.rs`, `routes/memberships.rs` |
| Engagements | `routes/engagements.rs` |
| Assignments | `routes/assignments.rs` |
| Findings | `routes/findings.rs` |
| Remediation | `routes/remediation.rs` |
| Reports | `routes/reports.rs` |
| Audit | `routes/audit.rs` |
| Control assessments | `routes/control_assessments.rs` |
| Evidence | `routes/evidence.rs` |
| Tenant and scope operations | `routes/tenants.rs`, `routes/scope_items.rs` |

## Release acceptance gates

1. Complete HTTP contract tests for every route, including response bodies, status codes, validation, pagination, filtering and error envelopes.
2. Complete tenant-isolation and role integration tests using PostgreSQL row-level security and the least-privilege runtime role.
3. Complete signed-token tests for malformed credentials, issuer, audience, approved SPA, delegated scope, expiry, not-before and signing-key rotation.
4. Validate evidence upload/download authorization, metadata validation and retention behavior.
5. Complete report-rendering validation, including Persian/RTL shaping, fonts, pagination and output integrity.
6. Validate frontend integration against the Rust API and Microsoft Entra sign-in.
7. Require all CI checks and staging security validation to pass before release approval.

## Release policy

The Rust API is the sole backend implementation. The JavaScript portal remains a frontend build target. A successful build alone does not certify production readiness. Do not merge the release candidate or deploy to production until the required CI, integration, authorization and staging gates have passed and release approval has been explicitly granted.
