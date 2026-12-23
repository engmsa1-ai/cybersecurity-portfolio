# Enterprise Assessment Platform — API Contract Draft

**Status:** Proposed contract; no API is deployed.  
**Version prefix:** `/api/v1`  
**Format:** JSON over HTTPS.  
**Authentication:** OIDC-backed authenticated session or bearer token; final mechanism depends on the selected identity provider.

## Contract conventions

- All tenant-owned resources are scoped to the authenticated active tenant. A request body or query parameter containing `tenant_id` never grants tenant access.
- IDs are opaque UUIDs. Clients must not rely on sequential IDs.
- Responses use UTC timestamps in ISO 8601 format.
- Mutating requests require CSRF protection when cookie sessions are used, plus an idempotency key for operations that may be retried.
- Use pagination with bounded `limit` and opaque `cursor`; never return unbounded collections.
- Return generic authorization failures where revealing object existence could leak cross-tenant information.
- Every mutating operation emits an audit event.
- Errors must not expose stack traces, SQL, secrets, or internal storage paths.

## Standard error shape

```json
{
  "error": {
    "code": "FORBIDDEN",
    "message": "The requested operation is not permitted.",
    "request_id": "opaque-request-id"
  }
}
```

## Proposed endpoints

| Method | Path | Purpose | Minimum role |
|---|---|---|---|
| GET | `/me` | Current user and permitted tenant memberships | Authenticated |
| GET | `/tenants` | List tenants the user belongs to | Authenticated |
| POST | `/tenants` | Create tenant, subject to platform policy | Platform Administrator |
| GET | `/engagements` | List engagements in active tenant | Tenant member |
| POST | `/engagements` | Create engagement | Tenant Administrator / Engagement Manager |
| GET | `/engagements/{id}` | Read permitted engagement | Assigned member |
| PATCH | `/engagements/{id}` | Update permitted engagement metadata | Engagement Manager |
| POST | `/engagements/{id}/scope-items` | Add authorized scope item | Engagement Manager |
| GET | `/engagements/{id}/controls` | List control assessments | Assigned member |
| POST | `/engagements/{id}/controls` | Create control assessment | Assessor |
| PATCH | `/control-assessments/{id}` | Update assessment draft | Assigned Assessor |
| POST | `/control-assessments/{id}/submit` | Submit for review | Assessor |
| POST | `/control-assessments/{id}/review` | Approve or return assessment | Reviewer |
| POST | `/engagements/{id}/findings` | Record finding | Assessor |
| POST | `/findings/{id}/remediation-actions` | Create remediation action | Engagement Manager |
| POST | `/engagements/{id}/evidence-upload-intents` | Request short-lived upload authorization | Assigned Assessor |
| POST | `/evidence/{id}/review` | Record evidence review decision | Reviewer |
| POST | `/engagements/{id}/reports` | Generate draft report | Engagement Manager |
| POST | `/reports/{id}/release` | Release approved report | Engagement Manager with approval |
| GET | `/reports/{id}/download` | Download permitted released report | Authorized tenant member |
| GET | `/audit-events` | Query permitted audit events | Tenant Administrator / Auditor |

## Example: create engagement

Request:

```json
{
  "name": "Annual security controls review",
  "purpose": "Authorized defensive control assessment",
  "authorization_reference": "AUTH-REF-2026-001",
  "start_date": "2026-12-23",
  "end_date": "2027-01-31",
  "scope_summary": "Approved assets and business services only",
  "exclusions": ["Third-party systems without written authorization"]
}
```

The server obtains the tenant from the authenticated membership context and verifies that the caller can create engagements. The authorization reference is a customer-controlled record identifier, not proof by itself that permission is valid.

## Example: control assessment

```json
{
  "control_id": "IAM-01",
  "applicability": "Applicable",
  "implementation_status": "Partially implemented",
  "maturity_level": 2,
  "evidence_confidence": 1,
  "evidence_reference_ids": ["opaque-evidence-id"],
  "finding_summary": "Illustrative gap statement",
  "limitations": ["Evidence sample is incomplete"]
}
```

Allowed implementation statuses: `Not assessed`, `Not implemented`, `Partially implemented`, `Implemented`, `Not applicable`.

Maturity is an integer from 0 to 5. Evidence confidence is an integer from 0 to 3. The API must reject out-of-range values and prevent a client from marking evidence verified without an authorized reviewer decision.

## Mandatory authorization tests

- User from Tenant A cannot list, read, modify, export, or infer the existence of Tenant B records.
- Assessor cannot approve their own assessment if independent review is required by policy.
- Client Viewer cannot modify assessments, evidence, findings, or report state.
- Unassigned assessor cannot read engagement evidence.
- Expired or revoked memberships immediately lose access.
- Evidence download links expire and cannot be reused beyond their defined scope.
- Report export is audited and checks current permissions at download time.
- Tenant ID tampering in URL, body, headers, or query string does not bypass server-side tenant resolution.

## Open design decisions

1. Select OIDC identity provider and session model.
2. Select database and confirm row-level security strategy.
3. Select private object storage and malware scanning approach.
4. Define exact role/permission matrix and approval separation.
5. Define report templates, classification labels, and localization.
6. Define API schema tooling, versioning, and contract test framework.

No endpoint, credential, database, or deployment is created by this draft.
