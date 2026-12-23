# SOC Monitoring and Wazuh — Defensive Validation Runbook

**Project:** 02 — SOC Monitoring (Wazuh)
**Status:** Design and validation runbook; runtime validation is pending.
**Environment:** An isolated, owner-controlled lab or an explicitly authorized test tenant only.
**Purpose:** Establish a repeatable process for validating Wazuh event ingestion, rule behavior, alert quality, and evidence handling.
**Safety boundary:** Do not monitor third-party devices, collect personal data without authorization, or publish real logs, identities, IP addresses, tokens, or hostnames.

## 1. Objectives and completion criteria

The project is complete only when the operator can demonstrate, with sanitized evidence, that:

1. The manager and agent versions are recorded and compatible.
2. The intended endpoint is enrolled and its status is healthy.
3. A known benign test event reaches the manager.
4. The event is decoded into the expected fields.
5. The intended rule matches and produces an explainable alert.
6. A benign control event does not create an unintended high-severity alert.
7. Alert timestamps, source, rule ID, severity, and event fields are traceable.
8. Any custom rule is documented, reviewed, and tested against both positive and negative examples.

No result may be marked Pass without captured evidence from the authorized lab.

## 2. Environment and asset record

Complete this table using synthetic identifiers in public documentation.

| Field | Value |
|---|---|
| Lab ID | SOC-LAB-01 |
| Wazuh manager version | To be recorded |
| Wazuh agent version | To be recorded |
| Endpoint OS/build | To be recorded |
| Deployment type | To be recorded |
| Timezone / time sync | To be recorded |
| Test owner / authorization | To be recorded |
| Log retention policy | To be recorded |
| Evidence storage location | To be recorded |

Do not assume a Wazuh version or configuration. Confirm the actual version and supported syntax from the installed product documentation before implementation.

## 3. Data-flow and trust-boundary review

Document the approved flow:

- Authorized endpoint produces a benign test event.
- The endpoint agent collects only the configured event sources.
- The manager receives the event over the approved management path.
- Decoders normalize the event into fields.
- Rules classify the event and determine alert severity.
- The dashboard or alert store presents the result to an authorized analyst.

Review controls:
- Limit enrollment to inventoried endpoints.
- Use unique agent identities and protect enrollment secrets.
- Restrict manager administration to approved administrators.
- Encrypt supported communications and verify certificate handling.
- Synchronize clocks and record timezone.
- Limit log access and retention to the approved purpose.
- Avoid collecting unrelated user content.

## 4. Custom rule review checklist

For each custom rule, record:

| Review item | Required evidence |
|---|---|
| Rule ID and description | Unique ID, documented purpose |
| Parent / dependency | Existing rule or decoder dependency |
| Input event | Sanitized representative event |
| Expected fields | Field names and expected values |
| Positive test | Event that should match |
| Negative test | Similar benign event that should not match |
| Severity rationale | Documented impact and triage priority |
| False-positive considerations | Known benign lookalikes |
| Version compatibility | Tested against recorded Wazuh version |
| Review / owner | Named role and review date |

Do not copy example rule identifiers blindly into a live environment. Confirm identifier availability and syntax for the installed version.

## 5. Benign validation scenarios

All scenarios are **planned and not run**. Use synthetic or benign events generated on an authorized lab endpoint. Do not create destructive events or simulate real compromise.

| Test ID | Scenario | Expected result | Evidence to retain | Status |
|---|---|---|---|---|
| SOC-01 | Agent reports healthy connection | Agent appears active | Sanitized agent status | Pending |
| SOC-02 | Benign operating-system audit event is generated | Event reaches manager | Sanitized event record | Pending |
| SOC-03 | Known event is decoded | Expected fields are populated | Decoder output / field view | Pending |
| SOC-04 | Approved custom rule matches its positive fixture | Expected rule ID and severity appear | Sanitized alert | Pending |
| SOC-05 | Benign negative fixture is evaluated | No unintended match | Test output | Pending |
| SOC-06 | Timestamp and timezone are checked | Event time is consistent with source | Sanitized timestamp comparison | Pending |
| SOC-07 | Agent disconnect / recovery status is reviewed without disrupting production | Status transition is correctly represented | Lab status evidence | Pending |
| SOC-08 | Analyst reviews and closes a sample alert | Triage notes are recorded | Sanitized case record | Pending |

## 6. Alert triage record

For each sample alert, record:
- Alert reference (synthetic ID).
- Timestamp and timezone.
- Agent / asset alias.
- Rule ID, description, and severity.
- Relevant normalized fields.
- Analyst interpretation.
- False-positive assessment.
- Disposition and reason.
- Evidence reference and reviewer.

Do not include credentials, personal content, or unnecessary endpoint data.

## 7. Quality metrics

Calculate only from a clearly defined and sufficiently reviewed test set:

- **Precision:** true positive alerts divided by all positive alerts.
- **Recall:** true positive alerts divided by all known positive test cases.
- **False-positive rate:** false positives divided by all known negative test cases.
- **Ingestion success:** expected test events received divided by test events sent.
- **Mean time to acknowledge:** average elapsed time between alert creation and analyst acknowledgement.

State the test-set size and limitations. Do not present a tiny lab sample as production SOC performance.

## 8. Evidence and change control

Before changing agent configuration, decoders, or rules:
1. Record the current version and configuration revision.
2. Back up the relevant configuration securely outside the public repository.
3. Review the proposed change.
4. Apply only in the isolated lab.
5. Run positive and negative fixtures.
6. Compare alerts before and after.
7. Record rollback steps and restore if the change causes unexpected behavior.

Public portfolio evidence must be synthetic or sanitized. Never commit raw endpoint logs or private configuration files.

## 9. Known limitations and open items

- Wazuh manager and agent versions have not yet been supplied.
- No authorized endpoint or test tenant has been confirmed in this runbook.
- The custom XML example has not been validated against a specific installed version.
- No agent enrollment, event ingestion, decoder test, rule test, or dashboard review has been performed as part of this document.
- This runbook is not a penetration test, incident-response certification, or independent audit.

## 10. Acceptance gate

Mark the project **Validated in lab** only after SOC-01 through SOC-06 have observed results, sanitized evidence, and reviewer sign-off. SOC-07 and SOC-08 should also be completed where applicable. Otherwise retain the status **Design complete / validation pending**.
