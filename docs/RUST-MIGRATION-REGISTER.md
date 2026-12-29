# Rust API Implementation and Release Register

**Repository:** `engmsa1-ai/cybersecurity-portfolio`  
**Backend runtime:** Rust/Axum  
**Browser portal:** JavaScript, HTML, CSS, Vite  
**Release posture:** Draft candidate; production deployment is not authorized.

## Architecture register

| Area | Canonical implementation | Outstanding evidence |
|---|---|---|
| HTTP runtime | `backend-rust/src/main.rs`, `lib.rs`, `config.rs` | Startup, graceful shutdown, configuration failure, readiness and load controls |
| Database | `backend-rust/src/db.rs`, `tenant_context.rs` | Tenant context reset, pool reuse, least-privilege grants and RLS integration |
| Entra/OIDC | `backend-rust/src/auth/entra.rs` | Live issuer, audience, scope, expiry, tenant and signing-key rotation tests |
| Identity and memberships | `routes/identity.rs`, `routes/membership_directory.rs`, `routes/memberships.rs` | PostgreSQL-backed lifecycle and last-active-administrator tests |
| Engagements and assignments | `routes/engagements.rs`, `routes/assignments.rs` | Authenticated route/DB integration and role delegation matrix |
| Findings and remediation | `routes/findings.rs`, `routes/remediation.rs` | Lifecycle transition matrix and authenticated PostgreSQL parity |
| Control assessments | `routes/control_assessments.rs` | Separation-of-duties and review-transition tests |
| Evidence | `routes/evidence.rs` | Private object storage, transfer authorization, checksum, quarantine, scanner and retention |
| Reports | `routes/reports.rs` | Immutable archive, integrity, publication lifecycle and Unicode-safe PDF output |
| Audit | `routes/audit.rs` | Append-only enforcement, completeness, retention and pagination |
| Browser portal | `portal/` | Live API integration, Entra sign-in and end-to-end role/tenant tests |

## Recent engineering notes

- Report DTOs preserve the required database JSON field naming and separate create/list projections.
- Client viewers must only see published reports.
- Report publication remains fail-closed until immutable archive infrastructure is available.
- Evidence registration records metadata only; no file transfer is represented as complete until storage and scanning are integrated.
- Tenant membership changes protect the final active tenant administrator.
- Rust CI, database integration, dependency audit, and portal build results must be checked against the exact current commit.

## Release gates

1. Complete route-by-route HTTP contract and authorization tests.
2. Prove tenant isolation with PostgreSQL RLS and the least-privilege runtime role.
3. Complete signed-token and key-rotation integration tests.
4. Implement and validate secure evidence transfer and malware scanning.
5. Implement immutable report archiving and Persian/RTL rendering.
6. Validate the browser portal against the Rust API in isolated staging.
7. Complete backup/restore, observability, incident response, and rollback rehearsal.
8. Require all CI checks to pass for the exact release commit and obtain explicit release approval.

No production traffic cutover or deployment is implied by this register.
