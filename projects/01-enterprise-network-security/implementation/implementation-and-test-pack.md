# Cisco Enterprise Network Security Lab — Implementation & Test Pack

**Status:** Ready for lab adaptation; not deployed or tested  
**Scope:** Isolated, owned/authorized lab only  
**Related design:** ../design/enterprise-network-security-lab-design.md

## 1. Lab inventory worksheet

Complete this table before configuring anything.

| Role | Platform / model | Software version | Interface(s) | Notes |
|---|---|---|---|---|
| Edge router / firewall | To be recorded | To be recorded | To be recorded | Lab edge only |
| Layer 3 core | To be recorded | To be recorded | To be recorded | Inter-VLAN routing |
| Access switch | To be recorded | To be recorded | To be recorded | Endpoint access |
| User test host | To be recorded | To be recorded | NIC | Synthetic test data |
| Server test host | To be recorded | To be recorded | NIC | Demo service only |
| Monitoring host | To be recorded | To be recorded | NIC | Syslog / SIEM |

## 2. Logical port assignment worksheet

These are placeholders, not device-specific interface commands. Map them to the actual interfaces after inspecting the lab hardware or simulator.

| Logical connection | Suggested role | VLAN / mode |
|---|---|---|
| Core ↔ Edge | Routed transit link | Dedicated transit network |
| Core ↔ Access switch | Switch uplink | Trunk; allow only required VLANs |
| Access port A | User test host | Access VLAN 10 |
| Access port B | Server test host | Access VLAN 20 |
| Access port C | Admin workstation | Access VLAN 30 |
| Access port D | Guest test host | Access VLAN 40 |
| Access port E | DMZ demo host | Access VLAN 50 |
| Access port F | Monitoring collector | Access VLAN 60 |

Do not copy this table into a live network without confirming topology, interface capabilities, VLAN use, and change authorization.

## 3. Address allocation worksheet

| VLAN | Subnet | Gateway | Reserved / example host |
|---:|---|---|---|
| 10 USERS | 10.10.10.0/24 | 10.10.10.1 | 10.10.10.10 |
| 20 SERVERS | 10.10.20.0/24 | 10.10.20.1 | 10.10.20.10 |
| 30 MANAGEMENT | 10.10.30.0/24 | 10.10.30.1 | 10.10.30.10 |
| 40 GUEST | 10.10.40.0/24 | 10.10.40.1 | 10.10.40.10 |
| 50 DMZ | 10.10.50.0/24 | 10.10.50.1 | 10.10.50.10 |
| 60 MONITORING | 10.10.60.0/24 | 10.10.60.1 | 10.10.60.10 |

All values are examples for an isolated lab. Check for address overlap before use.

## 4. Safe validation plan

Perform only benign connectivity checks between test endpoints you control. Record the expected result before each test.

| ID | Test | Expected result | Evidence |
|---|---|---|---|
| T01 | User host obtains correct VLAN address | Pass | Sanitized IP configuration |
| T02 | User host reaches approved demo application | Allow | Timestamped connection result |
| T03 | User host attempts management-subnet reachability | Block | Sanitized test result |
| T04 | Guest host attempts internal server reachability | Block | Sanitized test result |
| T05 | Approved admin workstation reaches lab device management service | Allow | Redacted session evidence |
| T06 | Non-admin test host attempts device management | Block | Sanitized test result |
| T07 | Lab device sends logs to monitoring collector | Allow | Redacted collector event |
| T08 | Review VLAN trunk allow-list | Only required VLANs present | Sanitized config excerpt |
| T09 | Review unused access ports | Disabled or assigned to an unused isolated VLAN | Sanitized config excerpt |
| T10 | Review management access policy | Restricted to approved admin source | Policy review |

Do not test against public IP ranges, third-party systems, or production networks.

## 5. Test result record

Copy one block per test:

- Test ID:
- Date / time:
- Lab platform and version:
- Source endpoint:
- Destination endpoint:
- Expected result:
- Observed result:
- Pass / Fail / Not run:
- Evidence filename:
- Notes / corrective action:

## 6. Change and rollback checklist

Before a lab change:
- [ ] Confirm written authorization and isolated scope.
- [ ] Record current topology and device versions.
- [ ] Save a sanitized known-good configuration backup.
- [ ] Confirm console or recovery access.
- [ ] Define the expected result and rollback condition.

After a lab change:
- [ ] Verify management access remains available.
- [ ] Run the benign tests in section 4.
- [ ] Review logs and configuration.
- [ ] Roll back if the lab becomes unreachable or behaves unexpectedly.
- [ ] Store sanitized evidence; never commit credentials, keys, or personal data.

## 7. Completion criteria

The lab can be marked **Validated** only when:
1. The actual platform and versions are documented.
2. VLAN membership and addressing match the approved design.
3. All applicable allow/deny tests have recorded outcomes.
4. Management access is restricted as intended.
5. Logging evidence is captured.
6. Configuration and evidence are sanitized.
7. Any failed test has a documented finding and remediation retest.

Until then, keep the project status as **Design / In progress**. Do not claim a deployment or certification based on this document alone.
