# Cisco Enterprise Network Security Lab — Design

**Status:** Design baseline (not deployed)  
**Scope:** Authorized, isolated learning lab only  
**Version:** 1.0

## 1. Objectives

- Demonstrate enterprise network segmentation and least-privilege traffic policy.
- Separate user, server, management, guest, and security-monitoring traffic.
- Document expected flows before implementing any device configuration.
- Validate controls with benign connectivity tests and configuration review.

## 2. Logical architecture

```mermaid
flowchart TB
  WAN[Simulated WAN / Internet]
  EDGE[Edge Router or Firewall]
  CORE[Layer 3 Core Switch]
  DMZ[DMZ Services VLAN 50]
  USERS[User VLAN 10]
  SERVERS[Server VLAN 20]
  MGMT[Management VLAN 30]
  GUEST[Guest VLAN 40]
  SOC[Monitoring VLAN 60]
  WAN --> EDGE --> CORE
  CORE --> USERS
  CORE --> SERVERS
  CORE --> MGMT
  CORE --> GUEST
  CORE --> DMZ
  CORE --> SOC
```

All components are logical lab elements. Do not connect this topology to a production network.

## 3. VLAN and IPv4 plan

Use RFC 1918 private addressing. The following subnets are illustrative and must be checked for overlap with the local lab before use.

| VLAN | Name | Subnet | Example gateway | Purpose |
|---:|---|---|---|---|
| 10 | USERS | 10.10.10.0/24 | 10.10.10.1 | Test workstations |
| 20 | SERVERS | 10.10.20.0/24 | 10.10.20.1 | Lab application and file services |
| 30 | MANAGEMENT | 10.10.30.0/24 | 10.10.30.1 | Network-device administration |
| 40 | GUEST | 10.10.40.0/24 | 10.10.40.1 | Untrusted guest clients |
| 50 | DMZ | 10.10.50.0/24 | 10.10.50.1 | Deliberately limited demo services |
| 60 | MONITORING | 10.10.60.0/24 | 10.10.60.1 | Syslog / SIEM collector |

## 4. Access policy matrix

Default stance: deny inter-VLAN traffic unless a documented business need permits it.

| Source | Destination | Policy | Rationale |
|---|---|---|---|
| USERS | Approved application services in SERVERS | Allow only required service ports | Normal lab application use |
| USERS | MANAGEMENT | Deny | Protect device administration |
| GUEST | Internal VLANs | Deny | Guest isolation |
| GUEST | Simulated Internet | Allow via controlled egress | Limited external access |
| MANAGEMENT | Network devices | Allow from designated admin workstation only | Restricted administration |
| SERVERS | MONITORING | Allow required logging flows | Centralized visibility |
| DMZ | Internal VLANs | Deny by default; add narrow documented exceptions only | Limit exposure |
| MONITORING | Managed lab devices | Allow required collection flows | Monitoring and alerting |

Do not treat this matrix as a ready-to-paste ACL. Confirm platform syntax, direction, statefulness, and required ports for the specific lab equipment.

## 5. Management-plane baseline

- Use SSH for device administration; disable insecure remote management protocols in the lab.
- Restrict management access to the designated management subnet and admin workstation.
- Use individual accounts and strong, unique lab credentials; never commit credentials to Git.
- Use role-based access where supported.
- Record configuration changes and retain a known-good backup.
- Keep device software and lab images at supported versions where possible.

## 6. Validation checklist

- [ ] Confirm the lab is isolated and subnets do not overlap with any real network.
- [ ] Confirm each test endpoint receives an address from the intended VLAN.
- [ ] Verify permitted user-to-application connectivity.
- [ ] Verify user-to-management traffic is blocked.
- [ ] Verify guest-to-internal traffic is blocked.
- [ ] Verify management access is limited to the approved admin workstation.
- [ ] Verify representative device logs reach the monitoring collector.
- [ ] Review firewall / ACL rules for overly broad permits.
- [ ] Save sanitized evidence: topology, address plan, policy matrix, test results.
- [ ] Remove secrets, public IPs, personal data, and sensitive identifiers from evidence before publication.

## 7. Evidence to add after lab validation

1. Sanitized topology diagram.
2. VLAN and addressing table with actual lab values.
3. Redacted configuration excerpts.
4. Test table: source, destination, expected result, observed result, pass/fail.
5. Short findings and remediation report.

## 8. Limitations and next steps

This document is a design artifact, not proof of a working deployment. No device configuration has been applied or tested. Before implementation, identify the authorized lab platform (for example, Packet Tracer, CML, or owned physical equipment), software version, and available interfaces. Then adapt the design and validate it in isolation.
