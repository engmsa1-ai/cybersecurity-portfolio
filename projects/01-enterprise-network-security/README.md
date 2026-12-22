# 01 — Enterprise Network Security Architecture

**Status:** In progress — design and documentation prepared; lab deployment and validation pending  
**Focus:** Cisco enterprise networking and defensive network security

## Objective
Design and validate a small enterprise network-security architecture in an isolated lab. Demonstrate segmentation, least-privilege traffic policy, secure device administration, centralized logging, and operational documentation.

## Work packages and deliverables

1. Logical topology and trust boundaries — [topology and data flows](design/network-topology-and-data-flows.md).
2. VLANs, subnet plan, and access matrix — [design baseline](design/enterprise-network-security-lab-design.md).
3. Lab inventory, port mapping, and safe validation plan — [implementation and test pack](implementation/implementation-and-test-pack.md).
4. Defensive device controls — [hardening baseline](implementation/device-hardening-baseline.md).
5. Evidence and results — [validation report template](reports/validation-report-template.md).

## Current state

- [x] Logical topology documented.
- [x] VLAN and private IPv4 plan documented.
- [x] Inter-zone policy matrix documented.
- [x] Management-plane and device-hardening baseline documented.
- [x] Benign validation cases and evidence template prepared.
- [ ] Select and record the actual lab platform, models, and software versions.
- [ ] Implement in an isolated, authorized lab.
- [ ] Run tests and attach genuine, sanitized evidence.
- [ ] Review findings, remediation, and retest results.

## Validation criteria

- Each zone has a documented purpose.
- Access is denied by default where appropriate.
- Only required flows are permitted.
- Administrative access is restricted to the management zone.
- Logging and configuration backup requirements are documented.
- Results are supported by genuine lab evidence.

## Evidence integrity

All current deliverables are design and planning documents. No device configuration has been applied, no connectivity tests have been run, and no deployment or certification is claimed. Keep the project **In progress** until implementation and evidence review are complete.
