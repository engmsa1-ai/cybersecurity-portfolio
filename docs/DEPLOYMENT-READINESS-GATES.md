# Deployment Readiness and Release Gates

## Verified migration state

The canonical API implementation is the Rust/Axum workspace in `backend-rust/`. The Rust-native server-rendered portal candidate is in `portal-rust/`. The migration branch is `migration/remove-typescript-rust-backend`, and PR #61 remains open as Draft; it has not been merged or deployed.

The existing browser portal under `portal/` and legacy `backend/` TypeScript sources are still present in the migration diff. The release-candidate workflow builds the existing portal assets as a transitional compatibility check. Therefore, do not describe the repository as having completed removal of every TypeScript/JavaScript source or all Node/Vite dependencies. Retire those sources only after dependency/reference analysis, feature parity, and staging acceptance.

The Rust portal provides a Persian RTL server-rendered shell, security headers, liveness endpoint, and a bounded same-origin BFF transport for Entra and API routes. The root and section routes are protected by middleware that resolves the opaque session cookie through the API before rendering; the logout route has a separate CSRF-protected relay. Some tenant-scoped read views exist for engagements, findings, controls, and evidence metadata, but the navigation sections remain presentation shells and full create/review/admin workflows, tenant switching, and browser end-to-end parity are incomplete. Do not expose this candidate as a production customer portal.

## Exact-head CI evidence

For each candidate, inspect GitHub Actions against the exact PR head SHA. A workflow definition is not evidence of a passing run, and a passing Rust build is not proof of complete feature parity or production security.

At the 2027-01-01 review, PR #61 head `f72040fb053d639625b3a6f8ceb183fb0ae988bb` had the following pull-request checks completed successfully:
- Rust workspace quality and security, including formatting, Clippy with warnings denied, workspace tests, and build.
- PostgreSQL migration validation, including restricted-role OIDC and portal-session lifecycle integration tests.
- Dependency and supply-chain checks for Rust and the transitional portal npm dependency tree.
- Full-history secret scan across reachable refs.
- Repository quality, including tenant RLS and defensive artifact validation.
- Release-candidate packaging: all 18 job steps succeeded, including Rust workspace build, transitional portal asset build, hardened API and portal container builds, non-root portal runtime verification, portal smoke tests, bundle assembly, checksum verification, and artifact upload.

The release workflow run is `53106249207`. It uploaded artifact `global-line-assessment-rust-release-d243858dce4b966289502d8036f3869c8b74f2b9` (artifact ID `18387838343`), with SHA-256 digest `6488b9a30aff30f084feb8052ff477d9ad3e862b152e142958116d2453bafe67`. The workflow built the PR merge ref at merge commit `d243858dce4b966289502d8036f3869c8b74f2b9`; the PR source head remains `f72040fb053d639625b3a6f8ceb183fb0ae988bb`. The bundle metadata explicitly records `deployment_status=not_deployed` and `production_release_authorized=false`.

The successful package and security checks do not close portal feature-parity gates. The legacy browser portal assets remain in the bundle for transitional validation, and the Rust portal does not yet implement all existing workflows.

Re-check the exact head and workflow job conclusions before making any later status claim.

## Mandatory release gates

| Gate | Required evidence | Current state |
|---|---|---|
| Identity provider | Non-production Entra app registration, exact redirect URIs, issuer/audience/JWKS validation, MFA and recovery policy | Code path implemented; real tenant validation pending |
| Browser authentication | Session validation on every protected page, login/logout, expiry, revocation, CSRF, replay and concurrency tests | API session/CSRF path exists; portal page middleware and full browser E2E remain incomplete |
| Tenant isolation | Cross-tenant read/write tests for every tenant table under a non-owner runtime role | Initial RLS and integration checks exist; full authorization matrix required |
| API parity | Contract comparison and role-negative tests for all required workflows | Rust routes exist; complete parity and contract acceptance pending |
| Rust portal workflows | Authenticated tenant-aware views for engagements, findings, controls, evidence, reports, audit, assignments and members | RTL shell/BFF foundation only; business views pending |
| Evidence storage | Private object store, scoped upload/download, quarantine, malware scanning, retention and deletion | Metadata only; no file transfer |
| Reports | Immutable snapshot, private archive, integrity verification, PDF shaping for Persian, approval and publication controls | On-demand PDF export; publication intentionally disabled |
| Application security | API integration tests, rate-limit and CSRF review, dependency/container scanning, independent penetration test | CI checks exist; independent review pending |
| Operations | Monitoring, alerting, incident response, log retention, backup restore and disaster recovery | Not configured |
| Legal and privacy | Customer authorization, data-processing terms, retention schedule and jurisdiction review | Not completed |
| Deployment | Approved host, DNS, TLS, secret management, staging, rollback and operator access | Not deployed |

## Production configuration requirements

- Use a managed secret store. Never commit `.env` files, credentials, tokens, customer evidence or real assessment records.
- Use a managed PostgreSQL database with certificate verification and a dedicated runtime role that does not own tables and does not have `BYPASSRLS`.
- Apply migrations with a separate migration identity; do not run migrations as the application runtime role.
- Configure the exact Entra tenant, issuer, audience, JWKS and redirect URI from the approved app registration. Require MFA and define account recovery.
- Set the exact HTTPS portal origin; do not use wildcard CORS.
- Restrict database and object-store network access. Terminate TLS at a trusted ingress.
- Enable backups, point-in-time recovery where supported, restore drills, monitoring and incident escalation before onboarding customers.

## Release procedure

1. Review all pending source and migration changes.
2. Confirm Rust formatting, Clippy with warnings denied, all workspace tests, release build, PostgreSQL/RLS validation, dependency audit and full-history secret scan on the exact candidate SHA.
3. Complete release-candidate container builds, non-root checks, hardened runtime smoke tests, SBOM generation, and checksum verification.
4. Complete browser-session middleware and end-to-end Entra/PKCE/CSRF tests in a non-production tenant.
5. Complete tenant and role-negative tests for every route and workflow, including direct URL access and cross-tenant denial.
6. Complete Rust portal feature parity, RTL/accessibility checks, and API contract comparisons.
7. Validate private evidence storage and malware scanning before enabling upload.
8. Validate immutable report snapshots, approval separation, PDF output and private archive integrity before enabling publication.
9. Deploy to isolated staging with synthetic data; run backup/restore, monitoring, incident response and rollback drills.
10. Obtain independent security review and written release authorization.
11. Promote only the exact tested artifact digest after explicit approval.

## Explicit non-goals of repository CI

CI does not create cloud resources, configure an identity provider, issue production credentials, upload customer files, publish a container image, or deploy the service. Passing CI is not a security certification and does not replace independent review.

## Evidence and publication controls

Evidence registration is metadata-only until private object storage, scoped transfer authorization, quarantine and malware scanning are operational. Do not represent metadata registration as file upload or a clean malware scan.

PDF exports are generated on demand and are not yet immutable archived report artifacts. A Unicode font alone does not guarantee correct Persian/RTL shaping; validate glyph coverage, shaping, pagination and visual output with representative test strings. Report publication must remain disabled until immutable snapshot generation, private archive storage and integrity verification are implemented and tested.

## Migration retirement rule

Keep the existing browser portal and legacy sources until the Rust portal passes the authentication, session, tenant authorization, API parity, evidence/report, accessibility, end-to-end and staging gates above. Remove TypeScript/JavaScript sources only after repository-wide dependency and reference analysis proves they are no longer required by CI, build, deployment, or user workflows.

No merge, production deployment, release publication, or legacy portal deletion is authorized by this document.
