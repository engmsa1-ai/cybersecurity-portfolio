# 01 — Enterprise Network Security Architecture

**Status:** Planned  
**Focus:** Cisco enterprise networking and defensive network security

## Objective
Design and validate a small enterprise network-security architecture in an isolated lab. Demonstrate segmentation, least-privilege traffic policy, secure device administration, and operational documentation.

## Proposed lab zones
Use fictional names and private lab-only addressing:
- Users
- Servers
- Network management
- Guest
- Security monitoring

No production network or third-party system is in scope.

## Work packages
1. Create a logical topology and sanitized asset inventory.
2. Define VLANs and layer-3 boundaries.
3. Build an inter-zone access matrix based on business requirements.
4. Document management-plane protections and administrative access.
5. Define logging, time synchronization, configuration backup, and change control.
6. Validate permitted and denied flows using benign connectivity tests.
7. Record sanitized configurations and genuine test evidence.

## Deliverables
- Architecture diagram
- VLAN and subnet plan
- Inter-zone policy matrix
- Device-hardening checklist
- Validation report
- Lessons learned

## Validation criteria
- Each zone has a documented purpose.
- Access is denied by default where appropriate.
- Only required flows are permitted.
- Administrative access is restricted to the management zone.
- Logging and configuration backup requirements are documented.
- Results are supported by genuine lab evidence.

## Evidence
Pending implementation. No lab results are claimed yet.
