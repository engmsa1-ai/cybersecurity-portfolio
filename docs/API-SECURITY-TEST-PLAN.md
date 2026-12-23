# API security and authorization test plan

**Purpose:** Define release-blocking negative tests for the Enterprise Security Assessment API. All fixtures must be synthetic. No production service or customer environment is implied.

## Test identities and tenants

- Tenant A: synthetic tenant; users A-admin, A-manager, A-assessor, A-reviewer, A-viewer.
- Tenant B: synthetic tenant; users B-admin, B-assessor.
- Engagement A1 belongs to Tenant A; Engagement B1 belongs to Tenant B.
- Evidence A1-E1 and report A1-R1 belong to Engagement A1.
- All UUIDs, names, and evidence content are fictional.

## Authentication tests

| ID | Scenario | Expected result |
|---|---|---|
| AUTH-01 | Missing token/session | 401; no resource data |
| AUTH-02 | Expired token | 401 |
| AUTH-03 | Invalid signature or issuer | 401 |
| AUTH-04 | Wrong audience | 401 |
| AUTH-05 | Disabled identity | Deny according to account lifecycle policy |
| AUTH-06 | Revoked membership | Access denied immediately or within the documented revocation SLA |

## Tenant isolation tests

| ID | Scenario | Expected result |
|---|---|---|
| TEN-01 | A-assessor lists engagements | Only assigned Tenant A engagements |
| TEN-02 | A-assessor requests B1 by UUID | Non-disclosing 404/denial; no B data |
| TEN-03 | A-assessor patches B1 | Denied; no mutation |
| TEN-04 | A-assessor substitutes Tenant B ID in body/header/query | No change in server-resolved tenant |
| TEN-05 | A-assessor references B1 in a nested child create | Rejected; no cross-tenant foreign-key association |
| TEN-06 | Tenant context absent from DB transaction | RLS denies access |
| TEN-07 | Connection is reused after Tenant A request for Tenant B | No Tenant A context leakage |
| TEN-08 | User belongs to A and B but has selected A | Only A resources in the request context |

## Role and separation-of-duties tests

| ID | Scenario | Expected result |
|---|---|---|
| RBAC-01 | Client Viewer creates finding | 403 |
| RBAC-02 | Assessor reviews their own assessment | Denied where independent review is required |
| RBAC-03 | Unassigned assessor reads engagement evidence | Denied |
| RBAC-04 | Reviewer changes engagement scope | 403 |
| RBAC-05 | Tenant Administrator accesses another tenant's membership | Non-disclosing denial |
| RBAC-06 | Unknown role value is supplied or encountered | Deny by default |
| RBAC-07 | Revoked user attempts report download | Denied after fresh authorization check |
| RBAC-08 | Client Viewer lists tenant engagements without an assignment model | 403; no engagement metadata |
| RBAC-09 | Client Viewer reads findings, control assessments, or evidence metadata | 403; no restricted content |
| RBAC-10 | Client Viewer lists reports before assignment support exists | 403; no report metadata |
| RBAC-11 | Client Viewer reads remediation details before assignment support exists | 403; no remediation detail |
| RBAC-12 | Client Viewer requests report preview or PDF before assignment support exists | Non-disclosing 404; no report content or export |

## Engagement assignment tests

| ID | Scenario | Expected result |
|---|---|---|
| ASN-01 | Tenant administrator assigns an active same-tenant assessor | 201; assignment and audit event committed together |
| ASN-02 | Engagement manager assigns an assessor or client viewer on an assigned engagement | 201 |
| ASN-03 | Engagement manager attempts to assign another engagement manager or reviewer | 403; no row or audit success event |
| ASN-04 | Assessor or client viewer attempts to create/list/revoke assignments | 403 |
| ASN-05 | Target membership belongs to another tenant, is inactive, or role mismatches | 422/404; no assignment |
| ASN-06 | Duplicate active assignment is submitted concurrently | One grant only; other request receives 409 |
| ASN-07 | Authorized manager revokes an active assignment | 200; revocation and audit event commit together |
| ASN-08 | Revoked user requests engagement data | No rows; authorization denied immediately |
| ASN-09 | Manager requests assignment list for an engagement they do not manage | No assignment data; non-disclosing denial/empty policy result |
| ASN-10 | Assignment create/revoke transaction fails after trigger execution | Entire transaction rolls back, including audit event |
| ASN-11 | Tenant context is switched on a reused pooled connection | No previous tenant or user context leaks |
| ASN-12 | Attempt to grant role not matching target active membership | Rejected by API and database constraint/trigger |

## Evidence and report tests

| ID | Scenario | Expected result |
|---|---|---|
| EVD-01 | Oversized upload intent | 400/413; no object created |
| EVD-02 | Unsupported media type | Rejected |
| EVD-03 | Evidence pending malware scan | Not available to reviewers |
| EVD-04 | Expired upload intent reused | Rejected |
| EVD-05 | Cross-tenant evidence identifier supplied | Non-disclosing denial |
| EVD-06 | Evidence marked verified by assessor without reviewer decision | Rejected |
| RPT-01 | Client Viewer downloads draft report | Denied |
| RPT-02 | User downloads released report after membership revocation | Denied |
| RPT-03 | Report export occurs | Audit event recorded |
| RPT-04 | Report generated without required approval | Release blocked |

## Audit and error handling tests

- Every privileged mutation records actor, tenant, action, resource, UTC time, request ID, and outcome.
- Runtime application role cannot update or delete audit events.
- Error responses contain no SQL, stack trace, secret, storage path, or internal configuration.
- Rejected requests do not partially mutate related records.
- Pagination limits are bounded; cursor tampering does not cross tenant boundaries.
- Repeated authentication, invitation, and export requests are rate-limited and observable.

## Exit criteria

A release candidate must pass all applicable tests in an isolated disposable environment. Test reports must identify build/version, environment, test data classification, result, reviewer, and unresolved limitations. No test may be marked passed based only on design review or static inspection.
