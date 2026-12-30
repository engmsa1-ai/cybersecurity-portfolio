# Rust Enterprise Hardening — Status Snapshot (2026-12-31)

Repository: `engmsa1-ai/cybersecurity-portfolio`  
Branch: `migration/remove-typescript-rust-backend`  
Pull request: #61 — open, Draft, not merged  
Reviewed head: `2a3360ef60f2e65b91995b8a0418dcbe4a543889`

## Latest review correction — PR head 4ccddaa78e7c11a63751e3ba982dc3ce525ec692

- Verified in `backend-rust/src/auth/entra.rs`: `AuthenticatedPrincipal` already accepts a single opaque session cookie, validates it with the dedicated portal session pool, resolves the active local account to its Entra issuer/subject pair, and constructs the shared API principal. Duplicate Cookie headers and mixed cookie/Bearer credentials fail closed.
- Verified in `backend-rust/src/lib.rs`: mutating API requests carrying the session cookie are additionally protected by exact-Origin and database-backed double-submit CSRF checks.
- Correction to earlier snapshots: API-side session-to-principal authentication is implemented. The remaining gap is the standalone `portal-rust` application, which is still a placeholder shell and is not yet wired to the API's Entra routes, protected API requests, or operational tenant workflows.
- The 50-stage plan was corrected in commit `4ccddaa78e7c11a63751e3ba982dc3ce525ec692` to reflect this verified architecture.
- PR #61 remains open, Draft, and unmerged. A workflow lookup for this exact documentation-only head returned no runs at inspection; no all-green CI claim is made for this SHA.

## Newly verified facts

- `Cargo.lock` is present on the migration branch. Its Git blob is `b47cc3d76deff7fa4d5608c8db3d6e050b033e11`; it begins with Cargo's generated-file header and lockfile format version 4.
- The repository root workspace contains `backend-rust` and `portal-rust`, with workspace-level `unsafe_code = "forbid"`.
- Both Rust crates declare edition 2024 and Rust 1.94. The repository pins Rust 1.94.1 in `rust-toolchain.toml`.
- The release-candidate workflow now has a reviewed-lockfile gate and runs locked metadata, production preflight, public configuration validation, formatting, Clippy, tests, release build, transitional portal asset checks, hardened container builds, and container smoke tests. A workflow definition is not evidence that these steps passed.
- The Rust portal is still a server-rendered Persian RTL shell. Its own source explicitly states that it does not yet implement authenticated portal workflows. The migration gate documents missing session-cookie authentication on page requests, full CSRF/session middleware integration, tenant-aware BFF, and business feature parity.
- The existing browser portal still has an npm manifest with `oidc-client-ts` and Vite. These must not be removed until the Rust portal passes the documented parity and staging gates.
- The PR changes 114 files. Nineteen TypeScript/JavaScript source files remain in the legacy `backend/src` tree plus `portal/config.js`; their continued presence is a migration-retirement item, not proof that TypeScript is still the canonical runtime. Confirm references and build/deployment usage before deleting them.

## CI state on the reviewed head

GitHub returned six pull-request workflow runs for the reviewed head: Rust workspace quality/security, PostgreSQL migration validation, release candidate, full-history secret scan, dependency/supply-chain checks, and repository quality. All were marked completed with conclusion `action_required`; the workflow-jobs endpoint returned no jobs for the release-candidate and Rust-quality runs. Therefore this snapshot does not claim that any of these exact-head workflows passed.

The lockfile refresh workflow was added to `main` in commit `a7fa4470e76dfa87da38538f3e103ca8d276dca9`, restricted to the migration branch. The lockfile is now present on the branch, but the available connector does not expose workflow dispatch, so the exact provenance of the lockfile commit and the refresh workflow's run cannot be confirmed here.

## Next engineering gates

1. Obtain a completed, inspectable exact-head Rust quality run: fmt, Clippy with warnings denied, all tests, and workspace build.
2. Obtain completed PostgreSQL migration/RLS and dependency-audit results on the same head.
3. Run and inspect the release-candidate workflow now that `Cargo.lock` is present; verify every packaging and container smoke-test step.
4. Complete session-cookie authentication and CSRF enforcement for all protected portal and API routes; test logout, expiry, replay, concurrency, and multi-instance behavior.
5. Implement tenant-aware Rust BFF and feature parity for memberships, engagements, findings, controls, evidence metadata, remediation, reports, audit, assignments, and member administration.
6. Compare API contracts against the existing OpenAPI/browser client and add cross-tenant and role-negative tests.
7. Complete non-production Entra tenant verification, accessibility/RTL acceptance, staging deployment, rollback, backup/restore, monitoring, and operational sign-off.
8. Retire legacy TypeScript/JavaScript sources only after dependency/reference analysis and parity acceptance.

## Release controls

No merge, Production deployment, release publication, or legacy portal deletion is authorized or performed by this snapshot. All release gates must pass on the exact candidate SHA and receive explicit approval.


## Engineering update — portal migration checklist correction

- Commit: `e478ddaf45fe55d0481d2b8b09c9cdbd87cb3c4c`.
- Corrected the remaining stale checklist item in `portal-rust/src/main.rs`: Entra ID and secure session support exist in the Rust API; the standalone portal's connection to the login flow and operational API remains incomplete.
- Added regression assertions so the stale statement cannot silently return in the overview page.
- No login simulation, token exposure, API proxy, or production behavior was introduced.
- CI has not yet been observed for this exact commit. No merge, deployment, Production release, or legacy frontend removal was performed.
