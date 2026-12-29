# Deployment Readiness and Release Gates

## Current delivery state

The repository contains a Rust/Axum API migration target, PostgreSQL schema migrations, tenant row-level-security checks, a static TypeScript portal, and a non-root Rust container build. CI compiles and tests the Rust API, validates PostgreSQL migrations/RLS, and builds the Rust API and portal preview. The legacy TypeScript/Fastify backend remains a temporary parity reference. This is a deployable foundation, not a production service: no hosting account, database instance, OIDC tenant, private evidence bucket, malware scanner, domain, TLS endpoint, or production secrets are configured here.

## Automated production environment preflight

Before starting the Rust API in a production container, run `global-line-assessment-api --preflight` (or `cargo run -p global-line-assessment-api -- --preflight` in a Rust build environment) with environment variables injected by the approved secret manager. The check requires production mode, container binding, a PostgreSQL URL with `sslmode=verify-full`, HTTPS OIDC issuer/JWKS endpoints, an HTTPS portal origin, and non-placeholder values. It does not print credentials. The Rust preflight validates the production environment shape at startup and in `--preflight` mode. Its unit tests cover verified database TLS, remote database hosts, container binding, and HTTPS portal origin.

This is a configuration-shape gate only. It does not connect to PostgreSQL, verify the OIDC discovery/JWKS endpoint, confirm MFA, apply migrations, validate tenant permissions, or prove the application is safe for production. Those checks remain mandatory in staging.

## Mandatory release gates

| Gate | Required evidence | Current state |
|---|---|---|
| Identity provider | OIDC issuer, audience, JWKS, MFA policy, account recovery and logout design | Not configured |
| Database | Managed PostgreSQL, TLS verification, least-privilege runtime role, backups and tested restore | CI database only |
| Tenant isolation | Cross-tenant read/write tests for every tenant table using a non-owner runtime role | Initial RLS smoke test; broader test matrix required |
| Evidence storage | Private bucket, encryption, scoped short-lived upload/download, quarantine, malware scan, retention and deletion | Metadata only; no file transfer |
| Reports | Immutable report snapshot, PDF artifact storage, signature/integrity and release authorization | On-demand PDF export; publication disabled until immutable private archive is configured |
| Application security | API integration tests, rate-limit review, CSRF/CORS review, dependency and container scanning, external penetration test | Build and static checks; no independent test |
| Operations | Monitoring, alerting, incident response, log retention, backup restore, disaster recovery | Not configured |
| Legal and privacy | Customer authorization, data-processing terms, retention schedule, jurisdiction and privacy review | Not completed |
| Deployment | Approved host, DNS, TLS, secrets, rollback and operator access | Not deployed |

## Production configuration requirements

- Use a managed secret store. Never commit .env files, credentials, tokens, customer evidence or real assessment records.
- Configure DATABASE_URL with certificate verification and a dedicated runtime database role. The runtime role must not own tables and must not have BYPASSRLS.
- Set the exact OIDC issuer, audience and JWKS URL from the selected identity provider. Require MFA and define secure account recovery.
- Set CORS_ORIGIN to the exact HTTPS portal origin; do not use wildcards.
- Terminate TLS at a trusted ingress or load balancer. Restrict database and object-store network access.
- Enable backups, point-in-time recovery where supported, restore drills, security monitoring and incident escalation before onboarding customers.
- Run migrations with a dedicated migration identity. Do not run migrations as the application runtime role.

## Release procedure

1. Review all pending changes and migration diffs.
2. Run all repository CI jobs, including Rust formatting, Clippy, unit/integration tests, portal typecheck/build, Rust container build, PostgreSQL migrations and RLS tests. Retain the legacy TypeScript contract suite until the Rust differential parity gate is accepted.
3. Deploy to a separate staging environment with synthetic data.
4. Run authenticated API tests for every role and cross-tenant denial scenarios.
5. Validate evidence quarantine and malware scanning before enabling any upload capability.
6. Validate report snapshot immutability, approval separation, PDF rendering and client access.
7. Perform backup restore and rollback drills.
8. Obtain independent security review and written deployment authorization.
9. Promote the exact tested image digest to production, monitor, and keep a rollback path.

## Explicit non-goals of the current repository workflow

CI does not create cloud resources, configure an identity provider, issue production credentials, upload customer files, publish a container image, or deploy the service. Passing CI is not a security certification or a substitute for an authorized independent assessment.

## PDF report export gate

The API now supports an authenticated on-demand PDF export for reports. The file is generated in memory and returned as an attachment; it is not stored, digitally signed, or immutable. Client viewers are restricted to published reports. PDF generation is audited.

The default PDFKit font is suitable for basic Latin text. For Persian and other Unicode scripts, the operator must provide a properly licensed TTF/OTF font through the server-only `PDF_FONT_PATH` environment variable. Mount the font into the container through a controlled read-only path; do not commit proprietary font files to the public repository. Validate glyph coverage, RTL shaping, pagination, and visual output with representative test strings before release. A Unicode font file alone does not guarantee correct complex-script shaping in PDFKit; if shaping is inadequate, use a renderer with tested RTL/complex-script support before treating the PDF as customer-ready.

## Publication is intentionally disabled

The API now rejects report publication with `503 REPORT_ARCHIVE_NOT_CONFIGURED` until immutable report snapshot generation and private archive storage are implemented and tested. The portal reflects this gate and does not offer a publish action. This prevents a mutable live preview from being represented as a final published artifact. The report approval workflow remains available, but approval is not publication.

## Database publication integrity

Migration `003_report_artifact_integrity.sql` adds report artifact digest, size, media type, storage timestamp, and publication provenance fields. A database CHECK constraint rejects `published` status unless the complete PDF artifact metadata is present. This is a defense-in-depth integrity gate, not a storage implementation; object existence, immutability, retention lock, and hash verification still require a private storage integration and independent tests.

## Evidence scan integrity

Migration `004_evidence_scan_integrity.sql` adds database constraints that prevent evidence from entering the `available` state unless a clean scan result and upload completion timestamp are present. Malicious results must remain quarantined or rejected. CI includes a negative test for attempting to mark unscanned evidence available. This is a database safety gate only; there is still no file upload, malware scanning engine, quarantine service, or private object store.

The same migration creates a non-login `evidence_scanner` database role and a trigger that blocks application-role changes to upload/scan lifecycle fields. The scanner must use a separate, tightly controlled database identity and tenant-scoped context; the API runtime must not be granted membership in this role. CI verifies that the runtime cannot mark evidence available and that the scanner role can release a clean synthetic record. This is not a malware scanning engine or file transfer implementation.

## Release-candidate artifact pipeline

The `.github/workflows/release-candidate.yml` workflow is the repository's packaging path. It runs on pull requests, manual dispatch, and version tags (`v*`), uses clean npm installs and generates lockfiles for the candidate run, runs high-severity dependency audits, builds the backend and portal, builds the backend container image, and uploads a short-lived artifact with the source commit, workflow metadata, CycloneDX SBOMs, and SHA-256 checksums.

Before staging or production use:
1. Download the artifact from the exact successful workflow run and verify every entry against `SHA256SUMS`.
2. Promote the generated backend and portal lockfiles into the reviewed source baseline, then change CI to `npm ci` so later builds consume committed lockfiles rather than regenerating them.
3. Replace all public OIDC/API placeholders in `portal/config.js` with the approved issuer, audience, client ID, and HTTPS API origin; re-run the portal configuration check.
4. Confirm the recorded source commit matches the approved release tag and reviewed source.
5. Inspect the container image and its base-image/dependency contents with an approved vulnerability scanner.
6. Deploy only to an isolated staging environment with synthetic data; run the full identity, role, tenant-isolation, evidence, report, backup, and rollback tests.
7. Promote only the exact tested artifact digest after written release approval.

This pipeline packages a candidate; it does not publish an image to a registry or deploy the service. The Dockerfile currently references a moving `node:22-alpine` base tag, so the image is not fully reproducible until the base image is pinned by digest and updated through a reviewed process.
