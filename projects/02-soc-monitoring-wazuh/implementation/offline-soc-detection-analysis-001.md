# Offline SOC Detection Analysis — Synthetic Dataset 001

**Status:** Training fixture and analysis template  
**Data classification:** Entirely synthetic; not collected from a real system  
**Runtime status:** No Wazuh instance, endpoint, SIEM, or production tenant was accessed  
**Purpose:** Exercise basic event normalization, expected alert decisions, analyst triage, and false-positive review without installing software or connecting to live systems.

## 1. Scope and safety

This exercise uses fictional account aliases and documentation-only IP ranges reserved for examples (192.0.2.0/24, 198.51.100.0/24, and 203.0.113.0/24). It contains no credentials, real personal data, payloads, exploit steps, or live telemetry.

Dataset: `synthetic-events-001.json`

## 2. Detection hypotheses

| ID | Detection hypothesis | Expected behavior | Severity |
|---|---|---|---|
| DET-01 | Multiple authentication failures for the same synthetic account and source within a short review window | Raise a low-priority alert for analyst review | Low |
| DET-02 | A sign-in attempt associated with a disabled account | Raise an alert and verify account lifecycle/change records | Medium |
| CTRL-01 | One isolated authentication failure | Do not alert by itself; retain searchable event context | Informational |
| CTRL-02 | Approved administrative sign-in or approved change | Do not alert when the expected approval context is present | Informational |
| CTRL-03 | Routine service and endpoint health messages | Do not alert | Informational |

These are conceptual detection requirements, not ready-to-deploy Wazuh rules. Exact field mappings, event identifiers, correlation windows, and rule syntax must be confirmed against the target product/version before implementation.

## 3. Expected fixture outcomes

| Event IDs | Expected result | Analyst note |
|---|---|---|
| SYN-001 to SYN-003 | No alert | Normal baseline activity |
| SYN-004 to SYN-006 | Low alert / one correlated case | Three synthetic failures for one account/source; avoid counting each record as a separate incident |
| SYN-007 | Medium alert | Confirm whether the account should remain disabled and whether a legitimate process explains the event |
| SYN-008 to SYN-009 | No alert | Approved administrative activity; verify approval context is available to the detection process |
| SYN-010 | No alert | Single failure is a control case and should not independently trigger the repeated-failure hypothesis |

## 4. Analyst triage example

**Case ID:** CASE-SYN-001  
**Related events:** SYN-004, SYN-005, SYN-006  
**Priority:** Low  
**Status:** Simulated — not a real incident

**Summary:** The fixture contains three authentication-failure records for the same fictional account alias and documentation-only source address within a short interval.

**Validation steps:**
1. Confirm all records belong to the same synthetic agent and normalized event category.
2. Check that timestamps are parsed as UTC and sorted correctly.
3. Confirm the correlation groups the records into one case rather than three unrelated alerts.
4. Review the fictional account context and any documented maintenance or user-support explanation.
5. Record the disposition as expected test behavior, benign explanation, or requires further review.

**Disposition:** Expected detection for this fixture. No claim is made about real-world malicious activity.

**Second case:** CASE-SYN-002 relates to SYN-007. Verify the account lifecycle record in the exercise data, then record whether the medium-priority alert is correctly raised. Do not infer malicious intent from the event alone.

## 5. Offline validation checklist

- [ ] JSON parses successfully.
- [ ] Every event has a unique `event_id`.
- [ ] Every timestamp is valid ISO-8601 UTC.
- [ ] All IP addresses belong to documentation-only ranges.
- [ ] All user aliases and agent identifiers are fictional.
- [ ] DET-01 groups SYN-004 through SYN-006 into one correlated case.
- [ ] CTRL-01 does not alert on SYN-010 alone.
- [ ] DET-02 identifies SYN-007 for review.
- [ ] Approved administrative activity is not incorrectly classified as suspicious.
- [ ] Event counts and alert counts are reported separately.
- [ ] Any mismatch is recorded with the fixture ID, expected result, observed result, and explanation.

## 6. Metrics worksheet

Populate these values only after executing a documented offline parser or test harness. Until then, they are **not measured**.

| Metric | Definition | Current status |
|---|---|---|
| Fixture events | Number of event records in the JSON fixture | 10 (known from authored fixture) |
| Expected alert events | Records marked as expected alert | 4 |
| Expected no-alert events | Records marked as expected no-alert | 6 |
| Detection test pass rate | Passed detection assertions / executed assertions × 100 | Not measured |
| False-positive count | No-alert controls incorrectly flagged | Not measured |
| Missed-detection count | Expected alert cases not identified | Not measured |
| Mean triage time | Total measured triage duration / cases reviewed | Not measured |

Do not describe the expected labels as observed SIEM output. They are ground-truth labels authored for this exercise.

## 7. Evidence record

For each future offline test, capture:
- dataset version or commit SHA;
- parser/test-harness name and version;
- command or test procedure used;
- execution date/time and environment;
- expected versus observed result;
- pass/fail and reviewer;
- limitations and follow-up issue.

Do not upload secrets, personal data, production logs, or sensitive endpoint details.

## 8. Acceptance criteria

This documentation-only stage is complete when:
- the fixture is valid JSON;
- every event has a unique identifier and complete required fields;
- all addresses are in documentation ranges;
- expected alert and control cases are clearly distinguished;
- the report explicitly separates expected outcomes from measured results.

Wazuh integration remains a separate future stage requiring an authorized isolated lab and version-specific validation. No live monitoring or runtime test is claimed here.
