# Cloud Security Foundations — Project Pack

**Delivery state:** Reference architecture and review workflow prepared; no cloud account or resources provisioned.
**Scope:** Test tenant/account only, with explicit authorization and cost guardrails.

## 1. Objectives
- Apply identity-first access and least privilege.
- Reduce unintended public exposure.
- Review encryption, logging, backup, and resource lifecycle.
- Document findings and cleanup without exposing tenant data.

## 2. Reference architecture
| Layer | Recommended design principle | Evidence |
|---|---|---|
| Identity | MFA for privileged identities; separate admin role | Redacted identity policy |
| Authorization | Least-privilege role assignments; periodic review | Role inventory |
| Network | Private by default; explicit ingress/egress | Redacted network diagram |
| Data | Classification, encryption at rest/in transit | Provider configuration status |
| Logging | Centralized activity and security logs | Log configuration summary |
| Secrets | Managed secret store; rotation policy | Policy record, never secret values |
| Backup | Defined retention and restore procedure | Backup policy and sample restore |
| Cost | Budget alerts and resource ownership | Budget alert configuration |
| Governance | Tags, ownership, approved regions | Redacted resource inventory |

## 3. Safe implementation sequence
1. Use a dedicated test account or tenant; do not use production subscriptions.
2. Review provider pricing and free-tier limits before provisioning.
3. Set budget alerts and a small spending cap where available.
4. Enable MFA and create a least-privilege test role.
5. Create only the minimum resources needed for a learning demonstration.
6. Keep storage and services private by default.
7. Enable activity logging and verify log retention settings.
8. Review encryption and backup configuration.
9. Export a sanitized configuration summary.
10. Delete test resources and verify cleanup.

## 4. Configuration review checklist
| ID | Control | Desired state | Actual |
|---|---|---|---|
| CLD-01 | Privileged identity MFA | Enabled | Not run |
| CLD-02 | Excessive role assignments | None identified | Not run |
| CLD-03 | Public storage access | Disabled unless explicitly required | Not run |
| CLD-04 | Network ingress | Restricted to documented sources | Not run |
| CLD-05 | Encryption | Supported encryption enabled | Not run |
| CLD-06 | Activity logging | Enabled and retained | Not run |
| CLD-07 | Backup/restore | Policy defined and sample restore verified | Not run |
| CLD-08 | Budget alert | Configured before resource creation | Not run |
| CLD-09 | Cleanup | Test resources removed | Not run |

## 5. Sample findings format
- Finding ID: CLOUD-SAMPLE-001
- Status: Template only; no finding observed
- Control area: Identity / network / data / logging
- Evidence: Not collected
- Risk and impact: Pending review
- Remediation: Pending review
- Retest: Not run

## 6. Data handling
Never commit access keys, passwords, tenant IDs, subscription IDs, billing exports, public IPs tied to a real account, or unredacted resource names. Store secrets only in approved secret managers and never in this repository.

## 7. Completion gate
The project is **Validated** only after a real test-account review, documented configuration evidence, successful cleanup, and cost review. Until then: **Design complete / cloud review pending**.
