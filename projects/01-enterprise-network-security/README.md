# 01 — Enterprise Network Security

**Status:** In progress — design and execution documentation prepared; lab deployment and validation pending  
**Scope:** Defensive, isolated, owned or explicitly authorized learning environment

## Objective

Design and validate an enterprise-style network security architecture that demonstrates segmentation, least-privilege traffic policy, secure device administration, logging, and evidence-based reporting.

## Deliverables

### 1. Architecture and addressing
- [Enterprise network design and VLAN/IP plan](design/enterprise-network-security-lab-design.md)
- [Topology and trust boundaries](design/network-topology-and-data-flows.md)

### 2. Implementation planning and device baseline
- [Implementation worksheet and safe validation plan](implementation/implementation-and-test-pack.md)
- [Defensive device hardening baseline](implementation/device-hardening-baseline.md)
- [Lab execution workbook](implementation/lab-execution-workbook.md)

### 3. Reporting
- [Validation report template](reports/validation-report-template.md)

## Progress

- [x] Logical topology documented.
- [x] Trust zones and VLAN/subnet plan documented.
- [x] Inter-zone access policy matrix documented.
- [x] Management-plane and device-hardening baseline documented.
- [x] Lab inventory and logical port-mapping worksheets prepared.
- [x] Benign validation cases and report template prepared.
- [x] Platform-neutral execution workbook and isolation gates prepared.
- [ ] Select and document the actual simulator or owned lab equipment.
- [ ] Record exact platform, model, software version, and lab interfaces.
- [ ] Implement the design in an isolated lab.
- [ ] Run applicable tests and record genuine results.
- [ ] Review sanitized evidence, findings, remediation, and retests.

## Validation requirements

The project may be marked **Validated** only after:
1. The actual lab platform and versions are recorded.
2. VLAN membership and addressing are verified.
3. Permitted and denied traffic cases are tested between lab endpoints.
4. Administrative access is shown to be restricted as intended.
5. Relevant logs are received by the monitoring collector.
6. Evidence is sanitized and reviewed.
7. Failed tests have documented remediation and retest results.

## Important limitation

All current files are design, planning, execution-workbook, and reporting artifacts. No device configuration has been applied, no lab tests have been run, and no production deployment or certification is claimed.
