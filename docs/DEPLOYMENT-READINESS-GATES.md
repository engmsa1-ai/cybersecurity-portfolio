# Deployment Readiness and Release Gates

## Verified migration state

The canonical API implementation is the Rust/Axum workspace in `backend-rust/`. The Rust-native server-rendered portal candidate is in `portal-rust/`. The migration branch is `migration/remove-typescript-rust-backend`, and PR #61 remains open as Draft; it has not been merged or deployed.

The existing browser portal under `portal/` and legacy `backend/` TypeScript sources are still present in the migration diff. The release-candidate workflow builds the existing portal assets as a transitional compatibility check. Therefore, do not describe the repository as having completed removal of every TypeScript/JavaScript source or all Node/Vite dependencies. Retire those sources only after dependency/reference analysis, feature parity, and staging acceptance.

The Rust portal currently provides a Persian RTL server-rendered shell, security headers, liveness endpoint, and a bounded same-origin BFF transport for Entra and API routes. The API implements Entra authorization-code/PKCE callback handling, opaque server-side sessions, API-side cookie principal resolution, and CSRF enforcement for mutating API requests carrying the session cookie. The portal's rendered home and section pages are not yet protected by session middleware and remain a shell rather than authenticated business workflows. Do not expose this candidate as a production customer portal.

## Exact-head CI evidence

For each candidate, inspect GitHub Actions against the exact PR head SHA. A workflow definition is not evidence of a passing run, and a passing Rust build is not proof of complete feature parity or production security.

At the time of the 2026-12-31 engineering review, PR head `63beb457e84e025ff21b63729002fd7242cc1e25` had these pull-request runs:
- Rust workspace quality and security: completed successfully.
- PostgreSQL migration validation: completed successfully.
- Dependency and supply-chain checks: completed successfully.
- Full-history secret scan: completed successfully.
- Repository quality: completed successfully.
- Release-candidate packaging: in progress. Rust preflight, Rust public-config validation, formatting, Clippy, Rust tests, workspace release build, and transitional browser-portal asset build had completed successfully; API container build was running. Portal container build, non-root verification, smoke test, and artifact packaging had not yet run.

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
