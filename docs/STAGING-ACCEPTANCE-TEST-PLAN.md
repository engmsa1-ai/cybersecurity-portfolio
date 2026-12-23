# Staging Acceptance Test Plan

**Project:** Global Line Enterprise Assessment Platform  
**Status:** Mandatory before any production release  
**Test data:** Synthetic records only  
**Execution boundary:** An environment owned by Global Line LTD or explicitly authorized in writing. Never run these checks against third-party systems.

## 1. Entry criteria

Do not begin acceptance testing until all of the following are true:

- A dedicated staging deployment exists on an approved host and uses HTTPS.
- The staging identity provider is configured with the exact issuer, audience, JWKS endpoint, redirect URIs, logout URIs, and enforced MFA policy.
- The staging database is isolated from production and uses TLS certificate verification.
- The API connects using a least-privilege runtime role that is not a table owner, superuser, or BYPASSRLS role.
- Synthetic tenants, users, engagements, findings, evidence metadata, and reports have been seeded.
- Logs and monitoring are enabled without recording bearer tokens, passwords, raw evidence, or unnecessary personal data.
- A tested rollback procedure and an operator contact are available.

If any entry criterion is missing, mark the run **BLOCKED** rather than substituting assumptions.

## 2. Test identities and tenant fixtures

Create at least two isolated synthetic tenants:

| Fixture | Tenant | User role | Expected access |
|---|---|---|---|
| A1 | Tenant A | tenant_administrator | Tenant A administration |
| A2 | Tenant A | engagement_manager | Manage assigned engagements |
| A3 | Tenant A | assessor | Assessment work within Tenant A |
| A4 | Tenant A | reviewer | Review and approve eligible work |
| A5 | Tenant A | client_viewer | Read published, permitted outputs only |
| B1 | Tenant B | tenant_administrator | Tenant B administration |
| X1 | None | no membership | No tenant data access |
| D1 | Tenant A | disabled/revoked membership | No active tenant access |

Use distinct synthetic OIDC subjects for each identity. Do not reuse real customer accounts or production tokens.

## 3. Authentication and session checks

| ID | Scenario | Expected result | Evidence to retain |
|---|---|---|---|
| AUTH-01 | No bearer token | 401; no protected data | HTTP status and redacted request ID |
| AUTH-02 | Malformed or expired token | 401; no protected data | HTTP status and redacted request ID |
| AUTH-03 | Wrong issuer | 401; token rejected | Test assertion |
| AUTH-04 | Wrong audience | 401; token rejected | Test assertion |
| AUTH-05 | Unsupported signing algorithm | 401; token rejected | Test assertion |
| AUTH-06 | Unknown subject | No tenant membership granted | API response and DB assertion |
| AUTH-07 | Disabled user | Access denied | API response |
| AUTH-08 | Revoked/suspended membership | Tenant access denied | API response |
| AUTH-09 | MFA policy | Identity provider requires configured MFA | IdP policy export or admin evidence |
| AUTH-10 | JWKS rotation | New valid key accepted; retired key rejected after cache policy | Controlled staging test record |

Do not record token values in test reports, screenshots, shell history, or CI logs.

## 4. Tenant isolation and authorization

Run each case as the specified identity and verify both API responses and database outcomes:

- Tenant A users cannot list, read, update, or delete Tenant B engagements, findings, controls, evidence references, remediation actions, reports, or audit events.
- Changing a tenant identifier in a URL does not grant access.
- A Tenant A user cannot attach a Tenant B control assessment or evidence reference to a Tenant A engagement.
- A client viewer cannot create or modify assessment records.
- An assessor cannot approve a report unless the role matrix explicitly permits it.
- A reviewer cannot alter source assessment evidence as a side effect of approval.
- A disabled user or revoked membership loses access on the next authenticated request according to the documented session policy.
- Database checks run under the actual application runtime role, not a superuser or migration owner.
- Every tenant-scoped table is covered by positive and negative read/write assertions.

**Pass condition:** Every cross-tenant attempt is denied, and no unauthorized row is returned or changed. Any unexpected success is a release blocker.

## 5. Assessment workflow

1. Create a synthetic engagement using an authorized manager.
2. Add an in-scope asset alias and a control assessment.
3. Record a synthetic finding with severity, impact, likelihood, and owner.
4. Create a remediation action and verify its status transitions.
5. Register evidence metadata with a permitted media type and size.
6. Confirm that metadata registration does not imply that a file was uploaded or scanned.
7. Confirm that unscanned evidence cannot enter the available state.
8. Submit a draft report for review.
9. Verify that the submitter cannot approve their own report if separation of duties is required by the configured policy.
10. Approve the report as an authorized reviewer.
11. Verify that approval does not publish the report.
12. Verify that report publication remains blocked until immutable private archive storage and artifact integrity checks are implemented.

Retain request IDs, response codes, synthetic record identifiers, and test timestamps. Do not retain sensitive request bodies.

## 6. Evidence lifecycle acceptance

The current repository does not implement binary upload, object storage, or a malware scanning engine. Therefore, staging acceptance must confirm safe failure behavior:

- Metadata registration returns an explicit storage-not-configured state.
- No upload URL or download URL is issued.
- No evidence is represented as scanned or available without the dedicated scanner lifecycle.
- The application runtime cannot change scanner-controlled lifecycle fields.
- The scanner identity is separate, non-interactive, least-privilege, and unavailable to the API process.
- Quarantined and rejected items are never exposed to client viewers.
- Retention and deletion behavior is documented before real customer evidence is accepted.

**Release blocker:** Do not enable customer evidence upload until private object storage, malware scanning, quarantine processing, hash verification, retention, and access logging have been implemented and independently tested.

## 7. Report and PDF acceptance

- Draft, in-review, approved, published, and withdrawn states follow the role matrix.
- A report version cannot be silently overwritten.
- Approval is auditable and records the reviewer identity and timestamp.
- Publication is denied unless an immutable artifact exists and its digest, size, media type, and storage provenance are verified.
- Client viewers can access only reports published to their tenant.
- PDF output is checked for page layout, text completeness, metadata leakage, and correct tenant branding.
- Persian/RTL output must be visually tested with representative synthetic content. A font file alone is not proof of correct shaping.
- Reports and generated PDFs contain no secrets, access tokens, or data from another tenant.

The present API export path is not an immutable report archive. Do not describe an on-demand PDF as a finalized, tamper-proof customer deliverable.

## 8. API and platform resilience

- Readiness endpoint returns unavailable when the database cannot be reached.
- Liveness endpoint remains independent of database readiness.
- Request body limits and request timeouts are enforced.
- Rate limits are verified for anonymous and authenticated traffic.
- CORS accepts only the configured HTTPS portal origin.
- Security headers are present.
- Errors are generic to clients and include a request ID; logs omit authorization headers and secrets.
- Database pool exhaustion and transient database failures fail safely.
- Container runs as a non-root user and has a functioning health check.
- Container image and dependencies are scanned using an approved scanner.
- No debug endpoint, test credential, or synthetic fixture is exposed in the public environment.

Use controlled load testing only against the staging service with prior authorization and an agreed traffic ceiling.

## 9. Operational recovery

- Restore the staging database from a backup into an isolated restore target.
- Verify row counts and application-level consistency using synthetic data.
- Exercise the documented rollback to the previous image digest.
- Confirm that a failed migration does not result in an unreviewed partial release.
- Verify monitoring alerts for API unavailability, database errors, elevated 5xx rates, and suspicious authorization denials.
- Confirm the incident contact and escalation path.

## 10. Exit criteria and sign-off

A release may proceed to a separate production authorization review only when:

- All mandatory test cases pass.
- No unresolved critical/high security finding remains.
- Tenant isolation has been independently reviewed.
- Evidence and report publication gates are implemented or remain explicitly disabled.
- Backup restore and rollback drills pass.
- Dependency and container scans have been reviewed.
- The exact artifact digest and source commit are recorded.
- Product owner, operations owner, and independent security reviewer sign off.

| Sign-off | Name | Decision | Date / evidence reference |
|---|---|---|---|
| Product owner |  | Pending |  |
| Operations owner |  | Pending |  |
| Independent security reviewer |  | Pending |  |

**Final status:** BLOCKED until all entry criteria, tests, and sign-offs are complete. A successful CI run alone does not satisfy this plan.
