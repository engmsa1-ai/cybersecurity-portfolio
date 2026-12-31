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

## Engineering continuation — verified CI and migration boundary (2026-12-31)

**Inspected candidate commit:** `b42da9dc590344034519953ef769c3f79d35e252` (PR #61 head at this inspection).

### Confirmed workflow evidence

The exact candidate has six pull-request workflow runs. At inspection:

- Full Git history secret scan: completed successfully.
- Repository quality: PostgreSQL migration/RLS job completed successfully; existing portal frontend build completed successfully; documentation and defensive-artifact validation completed successfully. The Rust workspace job had completed formatting and Clippy with warnings denied, while test/build steps were still running.
- PostgreSQL migration validation: all ordered migrations, schema/security assertions, restricted-role OIDC functions, and restricted-role portal-session functions had passed; Rust PostgreSQL integration tests were still running.
- Dependency and supply-chain checks: the existing portal npm dependency audit completed successfully; Rust dependency audit was still running.
- Rust workspace quality/security: formatting and Clippy had passed; unit/integration tests and workspace build had not yet reported a final result.
- Release candidate: toolchain, transitional portal setup, and reviewed lockfile resolution had passed; packaging and container checks were still running.

These are point-in-time job observations, not a final all-green result. Re-check every workflow against the final head before any release decision.

### Migration retirement audit

PR #61 removes the legacy `backend/` TypeScript service source, tests, compiler configuration, npm manifest, and lockfile from the proposed branch. The browser-based `portal/` client remains intentionally: its package still declares `oidc-client-ts` and Vite, and its login/business workflows are the parity baseline until the Rust portal is complete. The PR therefore advances the backend TypeScript retirement but does not complete JavaScript/Node/Vite removal or the end-user portal migration. Do not delete the browser client, its lockfile, or its build scripts until reference analysis, feature-parity tests, operational cutover, and rollback acceptance are complete.

### Newly fixed Rust test mismatch

- `portal-rust/src/bff.rs`: two positive-path evidence-list tests were still calling the validator with obsolete tenant/engagement arguments after its signature had been simplified to a single payload argument.
- Corrected both test invocations to match the current validator signature in commit `8e6188f9b9004003b8e035502112603ff584b136`.
- Recorded the correction in the engineering ledger in commit `b42da9dc590344034519953ef769c3f79d35e252`.
- This is a test-call correction only. It does not implement new session, CSRF, tenant BFF, or portal workflow behavior.

### Next acceptance sequence

1. Re-check the exact-head Rust unit/integration tests and workspace build.
2. Re-check restricted-role PostgreSQL session lifecycle integration tests.
3. Re-check Rust dependency advisory audit and the full release-candidate container/package checks.
4. Continue portal session middleware, CSRF enforcement, logout, tenant-aware BFF, and feature-parity implementation as separate tested changes.
5. Keep PR #61 Draft and unmerged; no production deployment or legacy TypeScript retirement until all gates are evidenced and explicitly approved.
