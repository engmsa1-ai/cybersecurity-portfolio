# Cybersecurity Portfolio — Delivery Status

**Repository:** engmsa1-ai/cybersecurity-portfolio  
**Overall status:** Five project design packs prepared; hands-on implementation and validation remain pending where indicated.

## Executive summary
This portfolio contains five defensive cybersecurity learning projects. Documentation, reference designs, build sequences, validation matrices, and evidence requirements are being standardized. No document in this dashboard should be interpreted as proof that a tool was installed, a cloud resource was provisioned, a device was configured, or a test was executed unless an evidence record explicitly says so.

## Project dashboard
| # | Project | Design pack | Build/deployment | Validation |
|---:|---|---|---|---|
| 1 | Enterprise Network Security / Cisco CML | Prepared | Pending | Not run |
| 2 | SOC Monitoring / Wazuh | Prepared | Pending | Not run |
| 3 | Endpoint Security | Prepared | Pending | Not run |
| 4 | Cloud Security | Prepared | Pending | Not run |
| 5 | Secure Software Engineering | Prepared | Pending | Not run |

## Project entry points
1. [Enterprise Network Security](../projects/01-enterprise-network-security/PROJECT-PACK.md)
2. [SOC Monitoring with Wazuh](../projects/02-soc-monitoring-wazuh/PROJECT-PACK.md)
3. [Endpoint Security Baseline](../projects/03-endpoint-security/PROJECT-PACK.md)
4. [Cloud Security Foundations](../projects/04-cloud-security/PROJECT-PACK.md)
5. [Secure Software Engineering](../projects/05-secure-software-engineering/PROJECT-PACK.md)

## Evidence standard
Every test record must include:
- Unique test ID and date/time.
- Lab platform, software version, and configuration scope.
- Preconditions and the benign test action.
- Expected result and actual observed result.
- Pass/fail/blocked status.
- Sanitized evidence reference.
- Reviewer notes and retest status where applicable.

Use **Not run**, **Blocked**, **Pass**, or **Fail**. Never replace **Not run** with an expected outcome. Do not fabricate screenshots, logs, command output, cloud resources, or test results.

## Global safety controls
- Use isolated labs and disposable endpoints.
- Use only owned systems or systems with explicit authorization.
- No production data, customer telemetry, real credentials, or personal data.
- No malware execution or destructive testing.
- Apply budget controls before creating cloud resources.
- Respect software and vendor image licensing.
- Sanitize evidence before publishing.

## Definition of done
A project is complete for portfolio purposes only when its implementation notes, version inventory, actual test evidence, findings/remediation, and final review are present. Documentation-only completion must remain labelled **Design package prepared**.

## Next implementation sequence
1. Confirm the host can run the selected virtualization platform.
2. Build the smallest isolated network lab and capture real evidence.
3. Deploy Wazuh and enroll one disposable endpoint.
4. Apply the endpoint baseline to the same disposable endpoint.
5. Complete a cloud security review using a test account only, with budget and cleanup controls.
6. Create a small owned sample application and run local secure-SDLC checks.
7. Update this dashboard only from verified evidence.
