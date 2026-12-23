# Enterprise Assessment Platform — Data Model Catalogue

**Status:** Logical model for design review; not a database migration.  
**Tenant boundary:** Every customer-owned entity is tenant-scoped.

| Entity | Key fields | Relationships and controls |
|---|---|---|
| Tenant | id, name, status, created_at | Root customer boundary |
| User | id, identity_subject, display_name, status | Identity subject unique to identity provider |
| Membership | id, tenant_id, user_id, role, status | Unique tenant/user membership; role is tenant-scoped |
| Engagement | id, tenant_id, name, purpose, authorization_ref, status, start_at, end_at | Belongs to one tenant; authorization record required before assessment activity |
| ScopeItem | id, tenant_id, engagement_id, asset_alias, scope_status, approved_by | Must reference an engagement in same tenant |
| ControlDefinition | id, framework, version, control_code, title, objective | Versioned catalogue; immutable once used by an engagement |
| ControlAssessment | id, tenant_id, engagement_id, control_definition_id, applicability, implementation_status, maturity, evidence_confidence, assessor_id, reviewer_id, review_status | Tenant and engagement must match; independent review rules |
| EvidenceReference | id, tenant_id, engagement_id, control_assessment_id, object_key, evidence_type, source_alias, collected_at, digest, sensitivity, review_status, retention_until | Metadata only; binary stored in private object storage |
| Finding | id, tenant_id, engagement_id, severity, title, description, risk_reference, status | Must link to authorized scope and supporting evidence where applicable |
| RemediationAction | id, tenant_id, finding_id, owner_alias, action, due_at, status, validation_note | Belongs to finding in same tenant |
| Report | id, tenant_id, engagement_id, version, classification, status, generated_at, released_by, object_key | Immutable released versions; access checked at download |
| AuditEvent | id, tenant_id, actor_id, action, object_type, object_id, request_id, occurred_at, metadata_redacted | Append-only/tamper-evident; avoid secrets and sensitive evidence payloads |

## Integrity constraints

- Use UUID primary keys and UTC timestamps.
- Apply foreign keys and uniqueness constraints, including composite tenant-aware references where appropriate.
- Prevent records from referencing parent objects belonging to another tenant.
- Use controlled enumerations for status fields.
- Maturity range: 0–5. Evidence confidence range: 0–3.
- Store evidence object keys as opaque references; never store raw evidence binaries in ordinary relational rows or logs.
- Released report versions are immutable. Corrections create a new version and audit event.
- Avoid cascading deletion for audit events and released-report history. Define explicit retention and legal-hold behavior.
- Keep user identity credentials in the identity provider, not in the assessment database.

## Indexing guidance

- Index tenant_id with frequently filtered columns such as engagement status and created_at.
- Index engagement_id on scope items, assessments, findings, evidence references, and reports.
- Index membership by (tenant_id, user_id) with a uniqueness constraint.
- Index audit events by (tenant_id, occurred_at) and request_id.
- Review query plans and tenant cardinality before finalizing indexes.

## Data lifecycle

1. Create tenant and memberships.
2. Create engagement and approved scope.
3. Create assessments and evidence metadata.
4. Review and approve findings.
5. Generate and release immutable report versions.
6. Track remediation and revalidation.
7. Apply retention, legal holds, and deletion workflow under contractual and legal policy.

This catalogue is a design aid. It does not prove tenant isolation or operational security; those require implementation and automated tests.
