# Synthetic Cloud Security Baseline Review 001

**Dataset:** CLOUD-SYNTH-001  
**Tenant alias:** EXAMPLE-TENANT-01  
**Assessment type:** Synthetic training example  
**Live tenant access:** None  
**Status:** Demonstration only — not a cloud security assessment

## Executive summary

This fictional baseline contains seven cloud security control examples: two illustrative passes, three requiring evidence review, and two not tested. These counts describe the authored fixture only. They do not represent a real provider configuration or tenant posture.

## Control review

| ID | Control | Fixture status | Evidence gap / interpretation |
|---|---|---|---|
| CL-01 | Privileged identity MFA | Review required | Obtain approved policy export and confirm enforcement for privileged identities. |
| CL-02 | Least-privilege role assignment | Review required | Review role inventory, business owner, scope, and periodic recertification. |
| CL-03 | Public storage exposure | Pass (synthetic) | Example label only; verify every storage resource and exception in an authorized tenant. |
| CL-04 | Audit logging | Pass (synthetic) | Example label only; confirm event categories, destination, retention, access, and alerting. |
| CL-05 | Encryption configuration | Review required | Validate approved TLS and at-rest encryption settings, including key ownership and rotation policy. |
| CL-06 | Network ingress restrictions | Not tested | Review ingress rules against approved service flows and documented administrative paths. |
| CL-07 | Backup restore and budget guardrails | Not tested | Validate recovery evidence and spend-alert configuration using approved test procedures. |

## Evidence handling

For an actual authorized review, record tenant/account scope, assessor, approval reference, provider and service versions where relevant, UTC collection time, evidence source, resource identifier (redacted where appropriate), and reviewer. Do not collect secrets, access tokens, private keys, or unnecessary personal data.

## Safe review sequence

1. Confirm written authorization, tenant scope, and permitted read-only operations.
2. Export relevant configuration through the provider's approved administrative interface.
3. Map evidence to each control and record gaps without changing production settings.
4. Have a responsible cloud owner review exceptions and risk acceptance.
5. Schedule any restore or alert validation in a dedicated test environment with cost limits.
6. Record remediation owner, due date, and evidence required for closure.

## Limitations

- All tenant, provider, and control values are fictional.
- No cloud account, identity provider, storage service, network, key vault, backup, or billing system was accessed.
- No live cloud posture score or compliance claim is made.
- A fixture validator checks data structure and vocabulary only; it does not prove control effectiveness.

## Acceptance gate

This portfolio artifact is ready for demonstration when the fixture validator and repository quality workflow pass. A real assessment remains out of scope until a dedicated, explicitly authorized test tenant and an approved evidence plan are available.
