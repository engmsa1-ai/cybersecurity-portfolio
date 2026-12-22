# 01 — Enterprise Network Security

**Status:** In progress — design and execution documentation prepared; lab deployment and validation pending  
**Scope:** Defensive, isolated, owned or explicitly authorized learning environment

## Implementation starter asset

- [Cisco IOS lab configuration template](implementation/sample-ios-lab-config.txt)

## Objective

Design and validate an enterprise-style network security architecture that demonstrates segmentation, least-privilege traffic policy, secure device administration, logging, and evidence-based reporting.

## Deliverables

### 1. Architecture and addressing
- [Enterprise network design and VLAN/IP plan](design/enterprise-network-security-lab-design.md)
- [Topology and trust boundaries](design/network-topology-and-data-flows.md)

### 2. Implementation planning and device baseline
- [Implementation worksheet and safe validation plan](implementation/implementation-and-test-pack.md)
- [Defensive device hardening baseline](implementation/device-hardening-baseline.md)
- [Platform-neutral lab execution workbook](implementation/lab-execution-workbook.md)
- [Cisco Modeling Labs build record](implementation/cml-lab-build-record.md)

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
- [x] Cisco Modeling Labs build record and evidence register prepared.
- [ ] Confirm host virtualization support and available resources.
- [ ] Install CML-Free and record the exact version.
- [ ] Deploy the topology using supported node images.
- [ ] Implement segmentation and management restrictions in the isolated lab.
- [ ] Run benign allow/deny tests and record genuine results.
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

The current files are design and execution-planning artifacts. CML has not yet been installed, no topology has been deployed, no device configuration has been applied, and no lab tests have been run. No production deployment or certification is claimed.
