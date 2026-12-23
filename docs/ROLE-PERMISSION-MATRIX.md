# Server-side role and permission matrix

**Status:** Proposed policy baseline. The API must enforce permissions independently of UI visibility.

Legend: **A** = allowed when assigned to the tenant/engagement; **O** = own-tenant administration; **P** = platform-level operation; **R** = read-only; **—** = denied by default.

| Capability | Platform Administrator | Tenant Administrator | Engagement Manager | Assessor | Reviewer | Client Viewer |
|---|---:|---:|---:|---:|---:|---:|
| Create/suspend tenant | P | — | — | — | — | — |
| Manage tenant memberships | P | O | — | — | — | — |
| Create engagement | P | O | A | — | — | — |
| Edit engagement scope | P | O | A | — | — | — |
| Read assigned engagement | P* | O | A | A | A | R** |
| Create/update control assessment | — | — | A* | A | — | — |
| Submit assessment for review | — | — | A* | A | — | — |
| Review/return assessment | — | — | — | — | A | — |
| Create finding | — | — | A* | A | — | — |
| Manage remediation actions | — | O | A | A* | R | R** |
| Add evidence reference/upload intent | — | — | A* | A | — | — |
| Review evidence | — | — | — | — | A | — |
| Generate draft report | — | — | A | — | — | — |
| Approve/release report | — | O* | A* | — | A* | — |
| Download released report | P* | R | A | A | A | R** |
| View audit events | P* | O | A* | A* | A* | — |

* Requires explicit assignment, a separately approved break-glass workflow, or additional policy conditions. Platform administrators receive no routine access to customer evidence. A user must not approve their own work where independent review is required.

** Client viewers may see only released reports and specifically authorized remediation summaries; never drafts or restricted evidence.

**Implementation status (database foundation):** Migration `006_engagement_assignments.sql` adds explicit, revocable membership-to-engagement assignments and PostgreSQL RLS helpers. Tenant administrators retain tenant-wide visibility; engagement managers, assessors, reviewers, and client viewers must have an active assignment. The CI RLS fixture verifies that an assessor cannot read or write a second engagement in the same tenant. The API now exposes assignment list/create/revoke endpoints and the database trigger records create/update/revoke events in the append-only audit stream. CI validation and OIDC-backed staging proof are still pending. Until those API workflows are complete and tested, client-viewer access to engagement discovery, findings, control assessments, evidence metadata, remediation details, report lists, report previews, and PDF exports remains denied by the API. Published-only report filtering remains mandatory.

## Mandatory enforcement rules

1. Resolve identity from a validated OIDC token/session; check issuer, audience, expiry, and signature.
2. Resolve active tenant membership server-side. A client-supplied tenant ID is not proof of access.
3. Check both role and engagement assignment on every object operation.
4. Deny by default. Unknown roles, missing membership, revoked membership, and ambiguous scope all deny.
5. Use non-disclosing not-found responses where object existence could reveal another tenant's data.
6. Enforce separation of duties for assessment review and report approval.
7. Re-check permissions at download/export time; do not rely only on permission at link creation.
8. Audit membership, role, scope, evidence, review, approval, export, and deletion events.
9. Do not implement a general-purpose support impersonation feature. Any emergency access must be time-limited, reason-coded, approved, and audited.
10. Treat this matrix as a baseline requiring product-owner and security review before implementation.

## Engagement assignment lifecycle

* Assignment records bind a tenant membership to one engagement and capture the assigned role, assigning membership, timestamp, and revocation timestamp.
* Active assignment uniqueness prevents duplicate active grants for the same membership and engagement; revoked records remain available for audit history.
* Database row-level security filters engagement-bound rows through `app_can_access_engagement` on every query and write, including cross-engagement access inside one tenant.
* Only a tenant administrator or an actively assigned engagement manager can manage assignments at the database policy layer. The API routes validate the target membership is active, tenant-local, and role-compatible. Tenant administrators may grant all supported engagement roles; engagement managers may grant only assessor/client-viewer assignments.
* The database trigger appends audit events for assignment creation, role change, and revocation in the same transaction. Assignment management must never be exposed to client viewers, assessors, or reviewers.
* Never treat the API scaffold as production proof; end-to-end API authorization tests, OIDC-backed staging, and independent review remain release gates.
