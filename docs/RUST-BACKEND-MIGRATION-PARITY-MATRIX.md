# Rust Backend Migration: Contract Parity Matrix

**Status:** In progress. This document is a verification ledger, not a claim of complete parity.

The TypeScript backend remains the reference implementation until every contract below has
an equivalent Rust test and the differential/API, database-isolation, and release gates pass.
The TypeScript frontend is not in scope for removal.

## Contract inventory

| Legacy TypeScript suite | Contract that must be preserved | Rust implementation area | Required Rust verification |
|---|---|---|---|
| `backend/test/assignment-policy.test.ts` | Tenant-admin and engagement-manager delegation boundaries; deny all other roles | `backend-rust/src/routes/assignments.rs`, tenant-role policy | Table-driven role matrix, including unknown roles and every target role |
| `backend/test/entra-claims.test.ts` | Entra v2 tenant, SPA client, delegated scope, and required claims | `backend-rust/src/auth/entra.rs` | Valid token plus wrong tenant/version/client, app-only token, missing scope/claims |
| `backend/test/evidence-contract.test.ts` | Strict metadata schema, media-type allowlist, size bounds, defaults, offset-aware retention | `backend-rust/src/routes/evidence.rs` | Valid/invalid metadata, unknown fields, null-vs-omitted, media-type case handling |
| `backend/test/evidence-filename.test.ts` | Unicode filenames, no path/control characters, 255 Unicode code-point limit | `backend-rust/src/routes/evidence.rs` and evidence filename validation | Unicode boundary cases, separators, control characters, whitespace-only names |
| `backend/test/membership-policy.test.ts` | Never remove the final active tenant administrator | `backend-rust/src/routes/memberships.rs`, membership policy | Demotion, suspension, revocation, remaining-admin and already-inactive cases |
| `backend/test/report-rejection-contract.test.ts` | Rejection reason trimming, length bounds, strict fields | `backend-rust/src/routes/reports.rs` | Minimum/maximum boundaries, whitespace, unknown fields, null handling |
| `backend/test/request-contracts.test.ts` | Finding/remediation create and patch validation; strict fields; date-only values; reject explicit null | `backend-rust/src/routes/findings.rs`, `backend-rust/src/routes/remediation.rs` | Create/PATCH parity, date calendar validation, enum/range/UUID and null cases |

## Release gates

- [ ] Every legacy suite above has a Rust equivalent with equivalent assertions.
- [ ] Differential tests compare TypeScript and Rust status codes, response shapes, validation behavior, and error behavior for the same fixtures.
- [ ] Tenant isolation and database row-level security are tested against PostgreSQL, including cross-tenant IDs and role escalation attempts.
- [ ] Entra token verification is tested with signed fixtures and key-rotation/failure cases.
- [ ] Evidence upload/download authorization, filename rules, media types, size limits, and retention behavior are verified end-to-end.
- [ ] Report generation and rejection behavior are verified, including Persian/Dari Unicode and right-to-left PDF rendering.
- [ ] The current Rust branch passes formatting, Clippy with warnings denied, unit/integration tests, dependency/security scans, and release-candidate workflow.
- [ ] TypeScript backend entrypoints, dependencies, scripts, and runtime references are removed only after the above gates pass.
- [ ] Frontend TypeScript remains supported; backend removal must not delete frontend code.

## Current known blockers

- The Rust HTTP runtime work is tracked in PR #58. Its latest CI run must finish successfully before this slice is considered green.
- Persian/Dari shaping and right-to-left PDF output have not yet been proven equivalent.
- A green Rust build alone does not establish API or database authorization parity.

## Change control

Keep migration PRs draft/stacked until evidence is attached for the relevant gates. Do not merge
to `main` or deploy to production as part of this migration without explicit approval.
