# Enterprise Security Assessment Platform — Architecture Blueprint

**Status:** Design specification  
**Implementation status:** Not implemented; no production service exists.  
**Data classification:** Public design document. Never store client evidence, secrets, or personal data in this repository.

## 1. Product objective

Define a multi-organization platform for authorized defensive security assessments. The platform will manage customers, assessment engagements, scope, control reviews, evidence references, findings, remediation actions, approvals, and management reports.

The platform is not an automated penetration-testing tool. It is a governed assessment and reporting system. Any technical testing must be separately authorized, scoped, and performed by qualified personnel.

## 2. Logical architecture

| Layer | Responsibility | Minimum security requirements |
|---|---|---|
| Web client | Assessment workspace and dashboards | No secrets in browser code; server-side authorization is authoritative |
| API service | Business rules and workflow | Authentication, tenant context, schema validation, rate limits, audit events |
| Identity provider | User authentication | MFA, secure recovery, session revocation, strong account lifecycle |
| Authorization service | Role and tenant permissions | Deny by default; verify tenant membership and object access on every request |
| Relational database | Structured business records | Tenant-scoped relationships, least-privilege database role, encrypted backups |
| Evidence object store | Restricted evidence files | Private buckets, encryption, short-lived access, malware scanning, retention controls |
| Reporting service | PDF/CSV management reports | Permission checks, output escaping, watermark/classification, report audit |
| Audit pipeline | Security and business events | Append-only or tamper-evident storage, restricted access, retention policy |
| Monitoring | Application health and security signals | Alerting for authentication, authorization, export, and administrative events |

## 3. Tenant isolation model

- Each customer organization is a tenant. Users may belong to one or more tenants through explicit memberships.
- Every tenant-owned record carries a non-null `tenant_id`.
- The server derives the active tenant from an authenticated membership context; it never trusts a client-provided tenant identifier as proof of access.
- Every object lookup, update, export, and file download checks tenant membership and the user's role for that object.
- Database row-level security (RLS) is a defense-in-depth control, not a replacement for API authorization.
- Cross-tenant access tests are mandatory before release. A guessed identifier must never reveal another tenant's record.
- Support access is time-bound, approved, reason-coded, and audited. No standing unrestricted support role.

## 4. Role model

| Role | Typical permissions | Restrictions |
|---|---|---|
| Platform Administrator | Manage platform configuration and tenant lifecycle | No routine access to customer evidence; privileged actions audited |
| Tenant Administrator | Manage own tenant users, engagements, and settings | Cannot access another tenant |
| Engagement Manager | Create engagements, assign assessors, approve workflow transitions | Cannot bypass evidence review or audit controls |
| Assessor | Review assigned scope, controls, evidence references, and findings | Access limited to assigned engagements |
| Reviewer | Independently review findings and assessment conclusions | Separation from author for high-impact approvals |
| Client Viewer | View approved reports and remediation items for own tenant | Read-only; no draft or restricted evidence access unless explicitly granted |

Permissions must be action-based and checked server-side. UI visibility is not authorization.

## 5. Core entities and relationships

- Tenant 1—many Memberships
- User 1—many Memberships
- Tenant 1—many Engagements
- Engagement 1—many Scope Items
- Engagement 1—many Control Assessments
- Control Catalogue 1—many Control Assessments
- Control Assessment 1—many Evidence References
- Engagement 1—many Findings
- Finding 1—many Remediation Actions
- Engagement 1—many Reports
- User 1—many Audit Events

All tenant-owned relationships must enforce matching tenant and engagement ownership at the database and service layers.

## 6. Assessment workflow

1. Tenant administrator creates an engagement and records the business purpose.
2. Engagement manager documents written authorization, scope, exclusions, dates, and rules of engagement.
3. Manager assigns assessors and reviewer.
4. Assessor records control status, maturity, evidence references, limitations, and findings.
5. Reviewer challenges unsupported conclusions and approves or returns the work.
6. Manager approves the final report for release.
7. Client viewer accesses only the released report and authorized remediation items.
8. Remediation is tracked and revalidated in a separately recorded review.

A report must clearly distinguish assessed, not assessed, not applicable, and out-of-scope controls.

## 7. Evidence lifecycle

- Store evidence binaries in a private object store, not in the public Git repository or ordinary application logs.
- Store metadata and opaque object references in the relational database.
- Record source, collector, collection time, evidence type, sensitivity, integrity digest, review status, retention date, and limitations.
- Apply malware scanning and file-type/size validation before making an upload available to reviewers.
- Use short-lived download authorization and log each access/export.
- Redact personal data, credentials, tokens, and unrelated customer information.
- Enforce retention and verified deletion workflows, including backup lifecycle handling.
- Evidence integrity digests support tamper detection but do not prove that the evidence is truthful or complete.

## 8. Security baseline

- TLS for all network communication; encryption at rest for database, backups, and evidence storage.
- MFA for privileged and tenant-administrator roles; prefer phishing-resistant methods where supported.
- Secure, HTTP-only, same-site session cookies; CSRF protection for cookie-authenticated state changes.
- Passwords handled by a vetted identity provider or modern password hashing; never store plaintext credentials.
- Secrets held in a managed secret store; never commit secrets or place them in client-side bundles.
- Input validation, output encoding, parameterized queries, upload restrictions, and safe error responses.
- Rate limiting and abuse monitoring for login, export, invitation, and report endpoints.
- Dependency and secret scanning in CI; pinned actions and reviewed dependency updates.
- Backup restoration exercises, incident response procedures, and vulnerability disclosure process.
- Audit security-sensitive actions: login events, membership changes, role changes, scope changes, evidence access, approvals, exports, and deletion.

## 9. Privacy and data governance

Before onboarding a real customer, define data processing terms, data residency, subprocessors, retention, breach notification, access requests, and deletion obligations. Collect only data necessary for the engagement. Do not use customer evidence to train models unless the customer has separately and explicitly authorized that use.

## 10. Non-functional targets to define before implementation

| Area | Required decision |
|---|---|
| Availability | Service objective and maintenance window |
| Recovery | Approved RPO and RTO |
| Scale | Expected tenants, concurrent users, and evidence volume |
| Performance | API and report-generation response objectives |
| Accessibility | Keyboard navigation and WCAG target |
| Localization | English-first with planned Persian/Dari support if required |
| Deployment | Hosting region, network boundaries, backup region, and operations owner |
| Compliance | Applicable legal, contractual, and customer requirements |

Do not claim certification or compliance from this design alone.

## 11. Delivery phases and acceptance gates

### Phase A — Foundation
- Approve product requirements, data classification, threat model, and hosting constraints.
- Select identity provider, database, object store, and deployment model.
- Produce reviewed database migrations and API schemas.

**Gate:** Architecture and threat model reviewed; no customer data loaded.

### Phase B — Tenant and identity
- Implement tenant lifecycle, memberships, MFA, roles, and session management.
- Add server-side authorization and database tenant isolation.

**Gate:** Automated cross-tenant and role-negative tests pass.

### Phase C — Assessment workflow
- Implement engagements, scope, control assessments, findings, and remediation.
- Add independent review and approval workflow.

**Gate:** Workflow tests, audit coverage, and permission tests pass.

### Phase D — Evidence and reporting
- Implement restricted evidence storage, upload scanning, retention, and access logging.
- Generate approved PDF/CSV reports with classification labels.

**Gate:** Evidence access, export, retention, and deletion tests pass.

### Phase E — Operational readiness
- Add monitoring, alerting, backup restore, incident response, dependency scanning, and release controls.

**Gate:** Security review and recovery exercise completed before production onboarding.

## 12. Current limitations

This document is a blueprint only. It does not create a running backend, database, authentication system, evidence vault, or production security controls. The existing HTML dashboards are local demonstrations using synthetic data. Do not use them for real client assessments.
