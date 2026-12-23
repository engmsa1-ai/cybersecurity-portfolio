# Security Review: Access Control and Data Boundaries

**Review type:** Static code and migration review  
**Reviewed baseline:** `main` at the time of review  
**Date:** 2026-12-23  
**Status:** Preliminary; requires owner decisions and live integration tests  
**Scope:** OIDC token verification, tenant membership checks, role gates, PostgreSQL RLS, evidence metadata, reports, and audit events.

This document records code-level observations, not a penetration-test result or a certification. No production environment, credentials, customer data, or external systems were accessed. Findings below should be closed with code changes and automated tests before a production release.

## Executive assessment

The code has useful foundations: access tokens are verified against configured issuer, audience, JWKS and an explicit algorithm allowlist; tenant-scoped operations establish transaction-local user and tenant context; tenant tables use forced row-level security; report publication fails closed until immutable storage is configured; and evidence metadata cannot be marked available without a clean scan state.

The remaining concern is whether the current role model exposes more tenant information than intended, and whether production database privileges preserve audit integrity. These are release gates, not assumptions to waive.

## Findings

### GL-SEC-01 — Tenant-wide read access needs an explicit role policy

**Priority:** High — policy decision and test required  
**Status:** Partially remediated on the review branch; engagement assignment enforcement remains open.

The initial review found several read endpoints authorized any active tenant membership, then returned tenant data without a role-specific read filter. The review branch now denies `client_viewer` access to engagement discovery, findings, control-assessment details, evidence metadata, and remediation details until the schema can represent explicit engagement assignments. Client-viewer report listings are filtered to published reports; existing report preview/PDF handlers independently reject unpublished reports. A static CI invariant now checks these deny-by-default guards and audit read-role restrictions.

The role/permission matrix already exists as a proposed policy baseline, but the application does not yet implement engagement assignment records. This is deliberately conservative: it prevents over-disclosure but does not yet deliver the full client-viewer workflow. Examples include:

- `GET /tenants/:tenantId/engagements`
- `GET /tenants/:tenantId/engagements/:engagementId/findings`
- `GET /tenants/:tenantId/engagements/:engagementId/control-assessments`
- `GET /tenants/:tenantId/engagements/:engagementId/evidence`
- `GET /tenants/:tenantId/findings/:findingId/remediation-actions`
- `GET /tenants/:tenantId/engagements/:engagementId/reports`

The report preview and PDF routes separately hide non-published reports from `client_viewer`, but the report list still returns report identifiers, versions, and workflow statuses to every active tenant member.

**Impact:** If `client_viewer` represents an external customer contact, or if some tenant members should only see assigned engagements, they may learn metadata or assessment content beyond their intended business need. This is a role-policy ambiguity confirmed by the current route code; whether it is a defect depends on the intended customer-access model.

**Required remediation:**
1. Approve a role-to-resource/action matrix, including whether client viewers may read findings, evidence metadata, control assessments, remediation actions, and report workflow metadata.
2. Enforce the matrix in API routes (and engagement-level assignment checks if required), not only in the portal.
3. Add negative tests for every role against every read and write route. Include two tenants and at least two engagements in one tenant.
4. Ensure unpublished report metadata is not returned to client viewers unless explicitly approved.

### GL-SEC-02 — Production database grants and audit-event immutability are not yet demonstrated

**Priority:** High — production configuration gate  
**Status:** Open

The disposable RLS smoke test grants its `app_runtime` test role broad `SELECT, INSERT, UPDATE, DELETE` privileges on all tables. The migration comments correctly state that the production runtime role must not own tables or have `BYPASSRLS`, but the repository does not yet provide a production grant manifest proving least privilege. The audit table has tenant RLS, but no database-level append-only protection is defined in the reviewed migrations.

**Impact:** RLS limits rows by tenant; it does not by itself prevent a database role with table-level UPDATE/DELETE rights from modifying or deleting that tenant's audit rows. If the production runtime identity receives broad DML rights, application-level route restrictions are not a sufficient audit-integrity control.

**Required remediation:**
1. Add a reviewed production grants migration or deployment script with separate migration, API runtime, and audit-writer identities.
2. Give the API runtime no UPDATE/DELETE rights on `audit_events`; use a narrowly scoped append-only writer mechanism.
3. Add a database trigger or equivalent control rejecting UPDATE/DELETE on audit events, with a documented break-glass procedure.
4. Test privileges using the actual non-owner production-equivalent roles. Verify runtime cannot read across tenants, alter audit history, or bypass RLS.

### GL-SEC-03 — Audit pagination cursor is not unique

**Priority:** Medium — correctness and audit completeness  
**Status:** Code, API contract, and same-timestamp database regression test added on the review branch; CI verification pending.

The original endpoint ordered by `occurred_at DESC, id DESC`, but filtered only by timestamp. This could skip events sharing a timestamp at a page boundary. The review branch now requires the timestamp and numeric event ID together, applies a matching composite comparison, and returns both values for the next page. The OpenAPI contract has been updated to match.

**Verification:** The PostgreSQL RLS smoke test now seeds two audit events with the same timestamp and exercises the composite tuple cursor to ensure the next page still contains the second event. CI must pass before this fix is considered closed.

### GL-SEC-04 — Evidence scanner role exists, but operational integration is absent

**Priority:** High — evidence workflow release gate  
**Status:** Open

The migration creates `evidence_scanner` as `NOLOGIN` and grants it narrowly scoped lifecycle updates. The API intentionally registers metadata only and reports `storage_not_configured`; it does not issue upload URLs or store binary objects. No worker identity, role-assumption mechanism, private object-storage adapter, quarantine process, or scanner callback is included in the reviewed application code.

**Impact:** The database constraints are useful safeguards, but they do not establish that files are stored privately, scanned, correlated to the correct tenant, or made available only after a trusted clean result.

**Required remediation:**
1. Select an approved private object-storage service and define encryption, key ownership, retention, deletion, and access logging.
2. Implement a quarantine-first upload flow with size/type validation, content inspection, malware scanning, and safe failure states.
3. Bind a dedicated worker identity to the database scanner role using a secret-managed, least-privilege mechanism; do not grant scanner privileges to the public API.
4. Add integration tests for clean, malicious, timeout, scanner-error, duplicate, and cross-tenant cases. Until then, keep binary upload disabled.

### GL-SEC-05 — OIDC production trust configuration still requires deployment verification

**Priority:** High — production identity gate  
**Status:** Open

The token verifier checks issuer, audience, JWKS signature, and allows only RS256/ES256. However, the repository contains configuration placeholders and no real identity-provider tenant/client registration, production redirect configuration, MFA policy evidence, or live issuer/JWKS rotation test.

**Impact:** Correct verifier code cannot establish a secure production trust relationship without the actual provider configuration and end-to-end validation.

**Required remediation:**
1. Configure a dedicated API audience and exact issuer/JWKS endpoints from the approved identity provider.
2. Enforce MFA and appropriate conditional-access policy at the identity provider.
3. Test wrong issuer, wrong audience, expired token, invalid signature, key rotation, disabled user, revoked membership, and unavailable JWKS.
4. Keep all secrets and provider credentials in the deployment secret manager; never commit them or paste them into chat.

## Required regression matrix

| Area | Positive test | Negative test |
|---|---|---|
| OIDC | Valid token for configured API audience | Wrong issuer/audience, expired token, invalid signature |
| Tenant isolation | Member accesses own tenant | Cross-tenant reads and writes are denied |
| Role policy | Each role performs approved actions | Client viewer cannot access restricted records |
| Engagement scope | Assigned/authorized engagement is visible | Unassigned engagement is denied if assignment is required |
| Audit integrity | Authorized actor appends an event | Runtime cannot update or delete an existing event |
| Audit pagination | Stable ordered traversal | Same-timestamp boundary returns no duplicates or gaps |
| Evidence lifecycle | Trusted clean scan permits availability | Missing, malicious, failed, or cross-tenant scan cannot publish evidence |
| Reports | Approved workflow can be previewed by permitted roles | Unpublished report remains hidden from client viewers |

## Release decision

**Do not declare production-ready** until GL-SEC-01 through GL-SEC-05 have either been remediated or explicitly accepted by the system owner with documented compensating controls, and the regression matrix passes in an isolated staging environment using production-equivalent identities and database roles.

The current metadata-only evidence behavior and disabled report publication are correct fail-closed defaults. Keep them disabled until the corresponding private storage, scanning, archive, and operational controls are implemented and independently reviewed.
