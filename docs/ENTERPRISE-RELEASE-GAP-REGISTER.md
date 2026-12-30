# Enterprise Release Gap Register

**Assessment date:** 2026-12-30  
**Repository:** `engmsa1-ai/cybersecurity-portfolio`  
**Backend:** Rust/Axum  
**Release decision:** **NO-GO** — the repository is not an operational Enterprise release.

This register distinguishes source-code observations from external environment prerequisites. A passing CI run is not evidence that a live integration or production control is operational.

## Confirmed release blockers

| ID | Area | Observed state | Required release evidence | Priority |
|---|---|---|---|---|
| ENT-001 | Identity / Entra | Portal public config contains placeholders; sign-in remains unavailable until real tenant, SPA, API, scope, and HTTPS API URL are supplied. | Successful interactive sign-in, token audience/scope validation, expired/revoked session tests, and negative cross-tenant tests in isolated staging. | P0 |
| ENT-002 | Tenant onboarding | No complete tenant bootstrap / first-admin provisioning workflow is exposed by the inspected API routes. | Audited, idempotent tenant creation and first-admin onboarding with verified authorization and recovery controls. | P0 |
| ENT-003 | User lifecycle | Membership API supports listing and role/status patching, but invitation, acceptance, and identity lifecycle provisioning are incomplete. | Invite, accept, expire, revoke, suspend, reactivate and audit flows tested end-to-end. | P0 |
| ENT-004 | Engagement assignment UX | Portal exposes assignment list/create/revoke for tenant administrators. Manager-scoped eligible-member selection and complete onboarding remain outstanding. | Manager-scoped eligible member discovery, least-privilege role selection, assignment/revocation visibility, authorization-denial and RLS tests. | P1 |
| ENT-005 | Evidence storage | Evidence endpoint registers metadata only and returns `upload.available=false`; no file is stored and no upload URL is issued. | Private object storage, short-lived scoped upload/download, checksum verification, size/type enforcement, quarantine and retention tests. | P0 |
| ENT-006 | Malware scanning | Database constraints and scanner role guard lifecycle changes, but no scanner worker/provider integration is present. | Isolated scanner service, authenticated queue processing, clean/malicious/timeout/error test fixtures and proof that unscanned evidence is never downloadable. | P0 |
| ENT-007 | Report artifact lifecycle | Preview and PDF are generated on demand; output is not signed, immutable or archived. Publication remains constrained by artifact metadata checks. | Snapshot renderer, private immutable archive, SHA-256 verification, signing/key custody, retention and restore tests, and publication workflow tests. | P0 |
| ENT-008 | PDF localization | PDF output does not yet provide verified Persian/RTL font shaping. | Licensed Unicode font deployment and visual regression tests for Persian/English output, page breaks and metadata. | P1 |
| ENT-009 | Authorization coverage | API uses route checks plus PostgreSQL RLS; current smoke tests are not proof of every route/role/tenant combination. | Automated matrix covering every route, role, membership state, assignment state, cross-tenant identifier, and pooled-connection context reset. | P0 |
| ENT-010 | Runtime database provisioning | A runtime grants baseline exists, but no real isolated staging login/database is verified by this audit. | Provisioned non-owner, non-superuser, non-BYPASSRLS runtime identity; effective grants audit; TLS verification; backup/restore rehearsal. | P0 |
| ENT-011 | Operational observability | Health endpoints exist; live operational alerting, incident routing, retention, backup monitoring and recovery evidence are not established by repository CI. | Staging telemetry, redaction tests, alert delivery, audit retention, restore drill and incident runbook exercise. | P1 |
| ENT-012 | Release packaging | CI builds application artifacts, but this audit has not established a reproducible, environment-configured release with verified infrastructure dependencies. | Versioned release artifact, SBOM, dependency/provenance attestations, install/upgrade/rollback rehearsal and acceptance sign-off. | P0 |

## Confirmed code-level observations

- `portal/public/config.js` contains placeholder tenant/application identifiers and an example API host; this cannot support live sign-in.
- `backend-rust/src/routes/evidence.rs` registers metadata only and does not issue upload URLs.
- `backend-rust/src/routes/reports.rs` generates preview/PDF output on demand; immutable signing and archiving are not yet complete.
- PostgreSQL migrations enforce evidence lifecycle constraints and report publication metadata requirements.
- Rust assignment and membership routes provide tenant-scoped operations; manager-scoped member discovery and invitation workflows remain outstanding.
- `backend-rust/src/lib.rs` exposes health/readiness endpoints and registers the current API routes. This does not establish live environment readiness.

## Work sequence and exit criteria

1. **P0 identity and tenant bootstrap:** establish secure first-admin onboarding, tenant provisioning, membership lifecycle and live Entra integration.
2. **P0 authorization:** expand route/role/tenant/assignment tests, prove RLS using the exact non-owner runtime role, and verify pooled transaction context isolation.
3. **P0 evidence pipeline:** private object storage, upload authorization, quarantine, malware scanner worker, checksum, retention and safe download.
4. **P0 report lifecycle:** immutable snapshot generation, private archive, signing, verification and gated publication.
5. **P1 user workflows:** assignment management UX, complete member lifecycle UX, operational audit visibility and localization.
6. **P0 release operations:** staging deployment rehearsal, backups/restores, observability, SBOM/provenance, upgrade/rollback, independent acceptance.

## Verification policy

A gap may be marked complete only when implementation exists, automated tests cover positive and negative paths, external integrations are tested in isolated staging, and the exact commit plus workflow evidence is recorded. No unresolved P0 blocker may remain.

Synthetic fixtures, placeholder configuration, successful compilation, or a CI-only database container do not prove live service integration.

## Release decision

**NO-GO.** Keep the candidate unmerged and production deployment blocked until all P0 items are closed with evidence and an independent staging acceptance run.
