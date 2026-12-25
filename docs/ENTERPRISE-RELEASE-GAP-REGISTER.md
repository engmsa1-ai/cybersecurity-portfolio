# Enterprise Release Gap Register

**Assessment date:** 2026-12-25  
**Repository:** `engmsa1-ai/cybersecurity-portfolio`  
**Audited branch:** `hardening/portal-release-gates`  
**Baseline:** `489980f6eb422231cee7e5e846028650b543cc19`  
**Release decision:** **NO-GO** — the repository is not an operational Enterprise release.

This register distinguishes source-code observations from external environment prerequisites. A passing CI run is not evidence that a live integration or production control is operational.

## Confirmed release blockers

| ID | Area | Observed state | Required release evidence | Priority |
|---|---|---|---|---|
| ENT-001 | Identity / Entra | Portal public config contains replacement values; `configured()` disables sign-in until real tenant, SPA, API, scope, and HTTPS API URL are supplied. | Successful interactive sign-in, token audience/scope validation, expired/revoked session tests, and negative cross-tenant tests in isolated staging. | P0 |
| ENT-002 | Tenant onboarding | No complete tenant bootstrap / first-admin provisioning workflow is exposed by the inspected API routes. | Audited, idempotent tenant creation and first-admin onboarding with verified authorization and recovery controls. | P0 |
| ENT-003 | User lifecycle | Membership API supports listing and role/status patching, but the inspected routes do not implement invitation, acceptance, or identity lifecycle provisioning. | Invite, accept, expire, revoke, suspend, reactivate and audit flows tested end-to-end. | P0 |
| ENT-004 | Engagement assignment UX | Portal now exposes assignment list/create/revoke for tenant administrators. It intentionally does not yet provide manager-scoped eligible-member selection or a complete invitation-to-assignment workflow. | Manager-scoped eligible member discovery, least-privilege role selection, assignment/revocation visibility, authorization-denial and RLS tests. | P1 |
| ENT-005 | Evidence storage | Evidence endpoint explicitly registers metadata only and returns `upload.available=false`; no file is stored and no upload URL is issued. | Private object storage, short-lived scoped upload/download, checksum verification, size/type enforcement, quarantine and retention tests. | P0 |
| ENT-006 | Malware scanning | Database constraints and scanner role guard lifecycle changes, but no scanner worker/provider integration is present in the inspected application. | Isolated scanner service, authenticated queue processing, clean/malicious/timeout/error test fixtures and proof that unscanned evidence is never downloadable. | P0 |
| ENT-007 | Report artifact lifecycle | Preview and PDF are generated on demand; source explicitly states that output is not signed, immutable or archived. Publication is constrained by artifact metadata checks. | Snapshot renderer, private immutable archive, SHA-256 verification, signing/key custody, retention and restore tests, and publication workflow tests. | P0 |
| ENT-008 | PDF localization | PDF code falls back to Helvetica and replaces non-ASCII characters when no licensed font path is configured. | Licensed Unicode font deployment and visual regression tests for Persian/English output, page breaks and metadata. | P1 |
| ENT-009 | Authorization coverage | API uses route checks plus PostgreSQL RLS; current smoke tests are not proof of every route/role/tenant combination. | Automated matrix covering every route, role, membership state, assignment state, cross-tenant identifier, and pooled-connection context reset. | P0 |
| ENT-010 | Runtime database provisioning | A runtime grants baseline exists, but it is a SQL template and no real isolated staging login/database is verified by this audit. | Provisioned non-owner, non-superuser, non-BYPASSRLS runtime identity; effective grants audit; TLS verification; backup/restore rehearsal. | P0 |
| ENT-011 | Operational observability | Health endpoints exist; live operational alerting, incident routing, retention, backup monitoring and recovery evidence are not established by repository CI. | Staging telemetry, redaction tests, alert delivery, audit retention, restore drill and incident runbook exercise. | P1 |
| ENT-012 | Release packaging | CI builds the application artifacts, but this audit has not established a reproducible, environment-configured, deployable release with verified infrastructure dependencies. | Versioned release artifact, SBOM, dependency/provenance attestations, install/upgrade/rollback rehearsal and acceptance sign-off. | P0 |

## Confirmed code-level observations

- `portal/public/config.js` contains placeholder tenant/application identifiers and an invalid example API host. This is safe as a template, but cannot support live sign-in.
- `backend/src/routes/evidence.ts` creates a quarantine metadata key and explicitly reports that no upload is available.
- `backend/src/routes/reports.ts` generates preview/PDF output from current database rows. The PDF notice states it is not digitally signed or archived.
- `database/migrations/003_report_artifact_integrity.sql` prevents `published` status unless artifact provenance fields are populated.
- `database/migrations/004_evidence_scan_integrity.sql` constrains evidence lifecycle state and creates a restricted scanner role, but the migration itself says no upload/scanner integration is enabled.
- `backend/src/routes/assignments.ts` provides assignment list/create/revoke APIs. Portal now exposes a tenant-administrator assignment workspace; manager-scoped member discovery and complete onboarding remain outstanding.
- `backend/src/routes/members.ts` serializes membership mutations per tenant and revalidates the acting administrator after acquiring the tenant lock, preventing a stale administrator request from mutating memberships after a concurrent demotion/suspension.
- `backend/src/routes/members.ts` provides member listing and role/status updates; no invitation/acceptance endpoints were found in the inspected route inventory.
- `backend/src/app.ts` exposes liveness/readiness endpoints and registers the current API routes. This does not establish live environment readiness.

## Work sequence and exit criteria

1. **P0 identity and tenant bootstrap:** establish secure first-admin onboarding, tenant provisioning, membership lifecycle and live Entra integration.
2. **P0 authorization:** expand route/role/tenant/assignment tests, prove RLS using the exact non-owner runtime role, and verify pooled transaction context isolation.
3. **P0 evidence pipeline:** private object storage, upload authorization, quarantine, malware scanner worker, checksum, retention and safe download.
4. **P0 report lifecycle:** immutable snapshot generation, private archive, signing, verification and gated publication.
5. **P1 user workflows:** assignment management UX, complete member lifecycle UX, operational audit visibility and localization.
6. **P0 release operations:** staging deployment rehearsal, backups/restores, observability, SBOM/provenance, upgrade/rollback, independent acceptance.

## Verification policy

A gap may be marked complete only when:
- the implementation exists in the repository or a verified connected environment;
- automated tests cover positive and negative paths;
- integration tests run against isolated staging services where external services are involved;
- the resulting commit SHA and workflow run IDs are recorded;
- no unresolved P0 release blocker remains.

Do not treat synthetic fixtures, placeholder configuration, a successful TypeScript build, or a successful CI-only database container as proof of live service integration.


## Latest repository verification evidence

The following GitHub Actions runs completed successfully for branch `hardening/portal-release-gates` at commit `4e03d3cc65b5b29b4cd6e2580322a193c822f378`:

| Workflow | Run ID | Result |
|---|---:|---|
| Full Git history secret scan | 51827136349 | Success |
| Portal configuration and build gate | 51827136299 | Success |
| Repository quality (TypeScript, frontend, PostgreSQL migration/RLS, documentation) | 51827136248 | Success |
| Release candidate build/package | 51827136213 | Success |

These results verify the repository checks and disposable CI database tests only. They do **not** close external-infrastructure or live-staging blockers listed above; the release decision therefore remains **NO-GO**. Re-run the full workflow set after any subsequent source change before treating this evidence as current.

## Current release decision

**NO-GO.** Keep the PR unmerged and Production deployment blocked until all P0 items are closed with evidence and an independent staging acceptance run.
