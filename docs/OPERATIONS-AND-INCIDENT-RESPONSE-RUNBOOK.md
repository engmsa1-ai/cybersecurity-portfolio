# Operations and Incident Response Runbook

**Project:** Global Line Enterprise Assessment Platform  
**Document status:** Initial operational baseline; requires owner review before production use  
**Scope:** Application, API, database, identity integration, evidence metadata, report workflow, and release artifacts.

## 1. Operating principles

- Operate only infrastructure owned by Global Line LTD or covered by written authorization.
- Use separate development, staging, and production environments.
- Never copy production customer data into development or staging.
- Store credentials only in an approved secret manager. Never place secrets in Git, tickets, chat, screenshots, shell history, or CI output.
- Use immutable image digests for deployment records. Do not promote an unverified mutable tag.
- Keep production access limited to named operators with MFA and auditable access.
- Treat a successful CI build as build evidence, not proof of production readiness.

## 2. Service components and trust boundaries

| Component | Responsibility | Trust boundary |
|---|---|---|
| Static portal | User interface and OIDC client | Public browser; no private credentials |
| API service | Authorization, workflow and database access | Private service network |
| OIDC provider | User authentication and token signing | External identity trust |
| PostgreSQL | Tenant-scoped application records | Private network; TLS verified |
| Future evidence object store | Private binary evidence storage | Private bucket and scoped access |
| Future malware scanner | Scan and quarantine lifecycle | Separate worker identity |
| CI and artifact store | Build, test, SBOM and candidate artifact | Repository and build-system trust |

Evidence binary storage and malware scanning are not currently implemented. Keep those features disabled until their dedicated controls are in place.

## 3. Routine operational checks

### Before each deployment

1. Confirm the approved source commit and release artifact digest.
2. Review dependency and container scan results.
3. Confirm database migration order and rollback strategy.
4. Verify the target environment and secret references.
5. Confirm health checks, monitoring, backup status, and operator availability.
6. Deploy to staging first and complete the acceptance plan.
7. Obtain explicit production approval before promotion.

### Daily after production authorization

- Check API liveness and readiness.
- Review error-rate and latency trends.
- Review database connection saturation and storage capacity.
- Review identity provider errors and authentication-denial trends.
- Review privileged actions and unusual authorization failures.
- Confirm backups completed and alerts are operational.
- Confirm no evidence upload or report publication capability has been enabled outside its approved readiness gate.

### Weekly

- Review dependency and container vulnerability advisories.
- Review privileged accounts and tenant memberships.
- Review audit-log integrity and retention.
- Review backup age and perform scheduled restore validation.
- Review expiring certificates and identity-provider signing-key changes.
- Review unresolved security findings and release exceptions.

## 4. Severity classification

| Severity | Example | Initial response objective |
|---|---|---|
| SEV-1 Critical | Confirmed cross-tenant data exposure, production credential compromise, or sustained platform compromise | Immediate escalation and containment |
| SEV-2 High | Privileged account takeover, suspected sensitive evidence exposure, or major service outage | Urgent operator and security review |
| SEV-3 Medium | Limited workflow failure, elevated errors, or contained policy misconfiguration | Prioritized investigation |
| SEV-4 Low | Cosmetic issue or non-sensitive documentation defect | Normal backlog |

These are internal triage categories, not contractual response-time commitments. Customer notification timelines must be defined by applicable contracts and legal requirements.

## 5. Incident response sequence

### A. Detect and record

- Record discovery time, reporter, affected environment, observed symptoms, and request IDs.
- Preserve relevant security logs using approved access controls.
- Avoid copying secrets, tokens, raw evidence, or unnecessary personal data into the incident ticket.
- Identify the likely severity and appoint an incident lead.

### B. Contain

- Use approved administrative controls to suspend affected sessions or accounts.
- Restrict affected service access or isolate the impacted component where necessary.
- Disable a feature flag or integration if it is contributing to exposure.
- Preserve required forensic evidence before destructive changes, where safe and lawful.
- Do not delete logs or rewrite audit history.

### C. Investigate

- Establish the affected time window and systems.
- Identify affected tenants and data classes using authorized audit records.
- Review identity, API, database, and infrastructure events.
- Determine whether the issue is confirmed, suspected, or ruled out.
- Record the evidence supporting each conclusion and the confidence level.

### D. Eradicate and recover

- Rotate compromised credentials through the secret manager and invalidate affected sessions or signing keys as appropriate.
- Patch or revert the vulnerable component.
- Restore from a known-good backup only after verifying the restore point and scope.
- Deploy a reviewed image digest through the normal release process.
- Validate tenant isolation, authentication, data integrity, and monitoring before reopening service.

### E. Communicate and learn

- Notify the designated security, product, operations, legal, and customer contacts according to the approved incident communication plan.
- Do not make unverified statements about scope or impact.
- Record root cause, contributing factors, decisions, timeline, and corrective actions.
- Track each corrective action to an owner and due date.
- Conduct a blameless post-incident review.

## 6. Data protection and evidence handling

- Treat assessment evidence and customer reports as confidential by default.
- Do not upload real customer evidence until private storage, malware scanning, quarantine, encryption, retention, deletion, and audit controls are implemented and approved.
- Do not send evidence files through email, public issue trackers, or chat.
- Use synthetic data in demonstrations and automated tests.
- Apply retention and deletion schedules approved by legal/privacy review.
- Restrict report access by tenant and role; approval must not be treated as publication.

## 7. Backup and disaster recovery

Before production launch, document and approve:

- Database backup frequency and retention.
- Point-in-time recovery availability.
- Encryption and key-management arrangements.
- Backup access restrictions and separation from production credentials.
- Recovery point objective (RPO) and recovery time objective (RTO).
- Restore procedure, responsible operator, and escalation contact.
- Scheduled restore drills and evidence of successful application-level validation.

Do not claim recoverability based only on a successful backup job. A restore test is required.

## 8. Monitoring and alerting baseline

Configure alerts for:

- Liveness or readiness failures.
- Sustained elevated 5xx responses or latency.
- Database connection failures, pool saturation, and storage pressure.
- OIDC discovery/JWKS errors and unusual authentication-denial rates.
- Repeated authorization denials or cross-tenant access attempts.
- Unexpected changes to privileged memberships or security configuration.
- Backup failures, certificate expiry, and container vulnerability findings.

Logs must redact authorization headers and avoid passwords, tokens, private keys, raw evidence, and unnecessary personal information. Set retention according to approved privacy and legal requirements.

## 9. Change and release management

Every production change must have:

- A reviewed pull request and successful required CI checks.
- A recorded source commit and immutable artifact digest.
- A migration review and backup/rollback plan when schema changes are involved.
- Staging acceptance evidence.
- An explicit production approval.
- A deployment record with operator, timestamp, target environment, and outcome.

Do not merge or deploy an unreviewed change solely to make a release checklist appear complete.

## 10. Contacts and environment-specific values

Complete this table in the organization's approved internal operations system. Do not commit private phone numbers, personal addresses, or secrets to the public repository.

| Role | Assigned owner | Secure contact route |
|---|---|---|
| Product owner | Pending assignment | Pending |
| Operations lead | Pending assignment | Pending |
| Security incident lead | Pending assignment | Pending |
| Database operator | Pending assignment | Pending |
| Identity provider administrator | Pending assignment | Pending |
| Legal/privacy contact | Pending assignment | Pending |
| Hosting provider escalation | Pending assignment | Pending |

## 11. Readiness status

This runbook is a procedural baseline, not evidence that production operations exist. Hosting, monitoring, alert routing, backup schedules, recovery objectives, identity administration, storage, malware scanning, and named operators must be configured and tested before production launch.
