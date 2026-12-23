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

**Implementation gate:** The current schema/API does not yet model engagement-level user assignments. Therefore client-viewer access to engagement discovery, findings, control assessments, evidence metadata, remediation details, report lists, report previews, and PDF exports is denied by default. Do not relax these denials until an assignment table, assignment lifecycle, and negative cross-engagement tests are implemented. After assignment support is live, report visibility must remain limited to published reports.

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
