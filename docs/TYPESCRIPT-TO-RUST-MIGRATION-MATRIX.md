# TypeScript to Rust Backend Migration Matrix

## Scope

The migration target is the server-side API in `backend/`. The static browser portal in `portal/` remains TypeScript by design; it is not part of the backend rewrite.

The Rust implementation is the intended canonical API, but the TypeScript backend must remain available as a temporary behavioral reference until all parity and security gates are accepted. This matrix records source-to-target coverage; a matching file does not, by itself, prove semantic parity.

## Runtime and infrastructure mapping

| Legacy TypeScript source | Rust target | Current evidence / notes |
|---|---|---|
| `backend/src/server.ts` | `backend-rust/src/main.rs` | Tokio server, graceful shutdown, bind configuration |
| `backend/src/app.ts` | `backend-rust/src/lib.rs` | Route table, CORS, rate limit, body limit, timeout, response headers |
| `backend/src/config.ts` | `backend-rust/src/config.rs`, `auth/entra.rs` | Environment parsing, Entra issuer/JWKS checks, production preflight |
| `backend/src/db.ts` | `backend-rust/src/db.rs` | SQLx PostgreSQL pool |
| `backend/src/auth/oidc.ts` | `backend-rust/src/auth/entra.rs` | RS256 OIDC verification and tenant-specific JWKS |
| `backend/src/auth/entra-claims.ts` | `backend-rust/src/auth/entra.rs` | Entra claim validation |
| `backend/src/auth/auth-plugin.ts` | `backend-rust/src/auth/entra.rs` | Axum authenticated-principal extractor |
| `backend/src/auth/assignment-policy.ts` | `backend-rust/src/routes/assignments.rs` | Assignment-role authorization tests |
| `backend/src/auth/membership-policy.ts` | `backend-rust/src/routes/memberships.rs`, database lifecycle functions | Membership update and last-admin protection |

## Route mapping

| Legacy route module | Rust route module |
|---|---|
| `routes/me.ts` | `identity.rs`, `routes/identity.rs` |
| `routes/members.ts` | `routes/membership_directory.rs`, `routes/memberships.rs` |
| `routes/engagements.ts` | `routes/engagements.rs` |
| `routes/assignments.ts` | `routes/assignments.rs` |
| `routes/findings.ts` | `routes/findings.rs` |
| `routes/remediation.ts` | `routes/remediation.rs` |
| `routes/reports.ts` | `routes/reports.rs` |
| `routes/audit.ts` | `routes/audit.rs` |
| `routes/control-assessments.ts` | `routes/control_assessments.rs` |
| `routes/evidence.ts` | `routes/evidence.rs` |
| `schemas/requests.ts` | Serde request structs in route modules and `request_deserialization.rs` |
| `security/evidence-filename.ts` | Filename and metadata validation in `routes/evidence.rs` |

## Remaining acceptance gates

1. Run differential HTTP tests against both implementations for every route, including success bodies, status codes, validation failures, pagination, filtering, and error envelopes.
2. Complete the tenant/role/assignment integration matrix using PostgreSQL RLS and the least-privilege runtime role.
3. Complete token parity tests for malformed credentials, issuer/audience, approved SPA, delegated scope, expiry, not-before, and JWKS rotation.
4. Complete report rendering parity. The Rust renderer currently rejects non-ASCII PDF content and does not support the legacy `PDF_FONT_PATH`; Persian/RTL PDF support remains open.
5. Validate Rust production preflight and deployment environment behavior in CI and staging.
6. Remove the TypeScript backend runtime, tests, npm lockfile, and backend-specific CI jobs only after the above evidence is reviewed. Keep the portal's TypeScript toolchain.

## Retirement rule

Do not delete the legacy backend merely because the Rust route table contains corresponding paths. Retire it only after differential tests demonstrate compatible behavior and the exact Rust release candidate passes the complete CI and staging authorization gates. No production deployment is implied by this document.
