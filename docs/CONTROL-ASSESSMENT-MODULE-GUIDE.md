# Cybersecurity Control Assessment Module

## Purpose
A structured, evidence-led way to assess defensive security controls across governance, identity, assets, network, monitoring, endpoints, cloud, software delivery, and incident readiness.

## Assessment sequence
1. Define written authorization, assessment purpose, systems, time window, exclusions, and stakeholders.
2. Select applicable controls; mark out-of-scope controls with a reason rather than assigning a zero.
3. Identify an accountable owner alias and the expected evidence for each control.
4. Review evidence for provenance, relevance, completeness, freshness, and redaction.
5. Assign an implementation maturity score using the rubric below.
6. Assign evidence confidence separately. Do not infer implementation from policy documents alone.
7. Record a concise finding, limitation, owner, and remediation action.
8. Obtain review and approval before publishing conclusions.

## Implementation maturity rubric

| Score | Level | Interpretation |
|---:|---|---|
| 0 | Not implemented / unknown | No reliable evidence of implementation. Use Unknown when the control has not been assessed; do not equate missing evidence with proof of absence. |
| 1 | Initial | Ad hoc or person-dependent activity; inconsistent evidence. |
| 2 | Developing | Partially defined process with uneven adoption. |
| 3 | Defined | Documented, approved process with assigned ownership. |
| 4 | Managed | Measured and periodically reviewed; exceptions are tracked. |
| 5 | Optimized | Continually improved using measured outcomes and lessons learned. |

## Evidence confidence (separate from maturity)

- 0 — Not reviewed / no evidence.
- 1 — Weak: indirect, incomplete, stale, or uncorroborated.
- 2 — Moderate: relevant evidence, with limited gaps.
- 3 — Strong: current, attributable, corroborated evidence reviewed by an authorized assessor.

A high maturity score must not be assigned solely because a policy exists. Evidence confidence is not a probability and must not be averaged into the maturity score.

## Reporting rules
- Report maturity as a control-by-control profile; avoid presenting a single average as proof of security.
- Show Not-assessed and Out-of-scope separately from a score of zero.
- Every finding must link to an evidence-register ID held in an approved restricted evidence repository.
- Document sample sizes, assessment dates, assumptions, and limitations.
- Do not put sensitive evidence, credentials, personal data, customer information, or confidential network details in this public repository.
- The supplied matrix is a template with synthetic examples only. No real environment has been assessed.

## Completion gate
A control is not "Verified" until scope authorization, evidence provenance, reviewer identity, review date, evidence confidence, and conclusion are recorded. A static schema check validates formatting only; it does not validate a real control or evidence.
