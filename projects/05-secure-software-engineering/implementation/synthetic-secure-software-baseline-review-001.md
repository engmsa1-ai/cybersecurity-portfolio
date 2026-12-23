# Synthetic Secure Software Engineering Review 001

**Dataset:** SWE-SYNTH-001  
**Application alias:** DEMO-PORTAL-01  
**Review type:** Synthetic training example  
**Source code accessed:** None  
**Status:** Demonstration only — not an application security assessment

## Executive summary

This fictional review contains seven secure software engineering controls: two illustrative passes, three requiring evidence review, and two not tested. These are labels in a training fixture, not findings about a real application.

## Control register

| ID | Control | Fixture status | Evidence needed for a real review |
|---|---|---|---|
| SWE-01 | Authentication design review | Review required | Approved architecture, identity configuration, session policy, and test evidence. |
| SWE-02 | Server-side authorization | Review required | Route-to-role matrix, policy implementation, negative authorization tests, and audit trail. |
| SWE-03 | Input validation and output encoding | Pass (synthetic) | Source review and context-specific positive/negative test evidence; label is not verified. |
| SWE-04 | Dependency and build provenance | Review required | Lockfiles, dependency inventory/SBOM, supported-version policy, and vulnerability review. |
| SWE-05 | Secret management | Pass (synthetic) | Secret-scanning evidence, deployment configuration review, and rotation process; label is not verified. |
| SWE-06 | Security test coverage | Not tested | Test plan and results covering authentication, authorization, validation, and error handling. |
| SWE-07 | Release and change controls | Not tested | Branch/ruleset settings, required reviews/checks, build provenance, and release approvals. |

## Safe engineering review workflow

1. Confirm repository ownership or explicit authorization and define the review scope.
2. Prefer read-only source and configuration review; do not access production credentials or customer data.
3. Map application roles to sensitive server-side operations.
4. Review dependency manifests and lockfiles; record tool versions and scan scope.
5. Verify secrets are not committed and that deployment credentials are managed outside source code.
6. Review existing unit and integration tests. Use harmless synthetic accounts and data in an isolated test environment for any approved validation.
7. Record findings with affected component, evidence reference, impact, remediation owner, and retest criteria.
8. Require review and documented approval before release.

## Evidence quality rules

- Distinguish observed evidence from assumptions and synthetic examples.
- Record commit ID, file path, tool/version, test timestamp (UTC), and reviewer where applicable.
- Redact credentials, tokens, private keys, personal data, and customer information.
- Do not describe a control as passed unless reproducible evidence supports that conclusion.
- A static fixture validator checks structure and labels only; it does not inspect application security.

## Limitations

- Application and control values are fictional.
- No source code, repository history, build pipeline, identity provider, deployment environment, or secret store was accessed.
- No exploit, penetration test, or live application test was performed.
- No compliance certification or security guarantee is implied.

## Acceptance gate

The portfolio artifact is ready for demonstration when the fixture validator and repository quality workflow pass. A real code review requires an explicitly authorized source scope and evidence plan.
