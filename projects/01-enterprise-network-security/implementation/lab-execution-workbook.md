# Enterprise Network Security Lab — Execution Workbook

**Status:** Prepared for a future isolated lab session; not deployed or tested  
**Owner:** Portfolio maintainer  
**Scope:** Systems owned by the author or covered by explicit written authorization  
**Related documents:**
- [Project overview](../README.md)
- [Implementation and test pack](implementation-and-test-pack.md)
- [Device hardening baseline](device-hardening-baseline.md)
- [Validation report template](../reports/validation-report-template.md)

> This workbook is an execution record. It contains no claim that a lab exists or that any test has passed. Complete the environment fields from the actual lab before making changes.

## 1. Change record

| Field | Value |
|---|---|
| Lab name / identifier | Not recorded |
| Change / session ID | To be assigned |
| Date and time (include timezone) | To be recorded |
| Operator | To be recorded |
| Authorization reference | To be recorded; do not include confidential documents |
| Lab isolation confirmed by | To be recorded |
| Planned maintenance window | To be recorded |
| Rollback owner | To be recorded |

## 2. Environment inventory

Record observed facts; do not infer models, versions, or interface names.

| Component | Vendor / model | OS / firmware version | Role | Management address (lab-only) | Evidence reference |
|---|---|---|---|---|---|
| Edge firewall / router | Pending | Pending | Lab perimeter | Pending | Pending |
| Layer 3 switch | Pending | Pending | Routing | Pending | Pending |
| Access switch | Pending | Pending | Endpoint access | Pending | Pending |
| Admin workstation | Pending | Pending | Authorized administration | Pending | Pending |
| User test endpoint | Pending | Pending | Benign test source | Pending | Pending |
| Server test endpoint | Pending | Pending | Demo service | Pending | Pending |
| Log collector | Pending | Pending | Central logging | Pending | Pending |

### Isolation gate

- [ ] All systems are owned or explicitly authorized for this exercise.
- [ ] The lab is physically or logically separated from production and public networks.
- [ ] No public targets or third-party systems are included.
- [ ] Test data is synthetic and contains no personal or customer information.
- [ ] Recovery or console access is available.
- [ ] A known-good configuration backup exists and is stored securely.
- [ ] No secrets, credentials, tokens, or private keys will be committed to Git.

**Stop condition:** If any item above cannot be confirmed, do not proceed with configuration or testing.

## 3. Design-to-lab mapping

Map the approved logical design to the actual environment before implementation.

| Design element | Approved value | Actual lab mapping | Verified by | Evidence |
|---|---|---|---|---|
| User zone / VLAN 10 | 10.10.10.0/24 (example only) | Pending | Pending | Pending |
| Server zone / VLAN 20 | 10.10.20.0/24 (example only) | Pending | Pending | Pending |
| Management zone / VLAN 30 | 10.10.30.0/24 (example only) | Pending | Pending | Pending |
| Guest zone / VLAN 40 | 10.10.40.0/24 (example only) | Pending | Pending | Pending |
| DMZ zone / VLAN 50 | 10.10.50.0/24 (example only) | Pending | Pending | Pending |
| Monitoring zone / VLAN 60 | 10.10.60.0/24 (example only) | Pending | Pending | Pending |

All sample networks are illustrative. Check for overlap with the actual lab and do not copy sample values into another environment without review.

## 4. Implementation sequence

Complete each stage only after its entry criteria are met.

### Stage A — Baseline and recovery
- [ ] Record device identity, software version, interfaces, and current relevant settings.
- [ ] Export a configuration backup using the platform's documented method.
- [ ] Confirm out-of-band or console recovery access.
- [ ] Record the approved change plan and rollback trigger.
- [ ] Verify the lab boundary.

**Exit evidence:** Sanitized inventory and backup reference. Never commit the backup if it contains secrets or sensitive topology.

### Stage B — Segmentation
- [ ] Create only the VLANs required by the approved lab design.
- [ ] Map each test endpoint to its intended segment.
- [ ] Restrict trunk links to required VLANs.
- [ ] Confirm unused ports are disabled or assigned to a documented unused-port policy.
- [ ] Verify addressing and default gateways from test endpoints.

**Exit evidence:** Sanitized configuration excerpts and endpoint address records.

### Stage C — Least-privilege traffic policy
- [ ] Translate the approved access matrix into platform-specific policy.
- [ ] Permit only documented application flows required by the lab.
- [ ] Deny and log unauthorized inter-zone access where supported.
- [ ] Keep device management reachable only from the designated admin segment.
- [ ] Review rule order, implicit behavior, and logging impact before applying changes.

**Exit evidence:** Sanitized policy excerpts and completed test records.

### Stage D — Secure administration
- [ ] Use individual administrator identities where supported.
- [ ] Prefer encrypted management protocols.
- [ ] Restrict management-plane sources to the approved admin endpoint or segment.
- [ ] Disable unused management services and accounts where safe and supported.
- [ ] Record authentication and administrative event logging settings.
- [ ] Confirm recovery access remains available.

**Exit evidence:** Sanitized management configuration review.

### Stage E — Central logging
- [ ] Configure lab devices to send relevant events to the designated collector.
- [ ] Confirm time synchronization and timezone.
- [ ] Generate only benign administrative or connectivity events.
- [ ] Verify receipt and timestamp consistency at the collector.
- [ ] Remove or redact identifiers and secrets before evidence is stored.

**Exit evidence:** Sanitized collector event with timestamp and source role.

## 5. Validation record

Record actual outcomes. Use **Not run** until a test has genuinely been performed.

| Test ID | Validation objective | Expected outcome | Actual outcome | Status | Evidence |
|---|---|---|---|---|---|
| NET-01 | Endpoint receives address from intended segment | Correct lab subnet and gateway | Not run | Not run | Pending |
| NET-02 | User reaches approved demo service | Allowed | Not run | Not run | Pending |
| NET-03 | User cannot access management segment | Blocked | Not run | Not run | Pending |
| NET-04 | Guest cannot access internal server segment | Blocked | Not run | Not run | Pending |
| NET-05 | Approved admin endpoint reaches device management | Allowed | Not run | Not run | Pending |
| NET-06 | Non-admin endpoint cannot reach device management | Blocked | Not run | Not run | Pending |
| NET-07 | Device events reach the log collector | Received and time-correlated | Not run | Not run | Pending |
| NET-08 | Trunk configuration is reviewed | Only required VLANs allowed | Not run | Not run | Pending |
| NET-09 | Unused access ports are reviewed | Disabled or safely isolated | Not run | Not run | Pending |
| NET-10 | Management services are reviewed | Only approved secure services enabled | Not run | Not run | Pending |

For each test, record:
- Test ID and date/time with timezone
- Source and destination roles (avoid publishing sensitive addresses)
- Platform and software version
- Method used, limited to benign checks between lab endpoints
- Expected and observed outcomes
- Pass, fail, blocked, or not-run status
- Evidence filename and sanitization reviewer
- Any corrective action and retest reference

## 6. Rollback and incident handling

Stop the exercise and use the approved recovery process if:
- Management or console access is unexpectedly lost.
- A change affects a network outside the isolated lab.
- Unexpected traffic or exposure is observed.
- A device becomes unstable or the lab cannot be restored safely.
- The actual environment differs materially from the approved design.

Record the trigger, time, action taken, recovery result, and follow-up work. Do not attempt unapproved changes to production or third-party systems.

## 7. Evidence handling

Use neutral filenames such as `NET-03-deny-result-YYYYMMDD.png`. Before committing evidence:
- [ ] Remove credentials, tokens, keys, serial numbers where sensitive, and personal data.
- [ ] Redact public or production IP addresses and confidential hostnames.
- [ ] Remove customer, employer, and third-party information.
- [ ] Confirm the evidence supports the stated test and is not misleading.
- [ ] Record tool and platform versions.
- [ ] Obtain a second review for sensitive evidence where practical.

Keep raw backups and unredacted logs outside the public repository in an appropriately protected location.

## 8. Session closeout

| Field | Value |
|---|---|
| Tests passed | Not assessed |
| Tests failed | Not assessed |
| Tests not run | All until evidence is recorded |
| Findings opened | Pending |
| Remediation required | Pending |
| Retest completed | No |
| Evidence review completed | No |
| Final reviewer | Pending |
| Overall status | Design / execution pending |

## 9. Status rule

Do not mark this project **Implemented**, **Validated**, or **Completed** solely because this workbook is filled in. Use the repository's status definitions and require real, sanitized evidence for every claimed result.
