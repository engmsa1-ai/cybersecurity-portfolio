# Enterprise Network Security — Project Pack

**Delivery state:** Design package prepared; implementation and validation not run.  
**Environment:** Isolated lab only. All addressing below is documentation examples, not live network data.

## 1. Outcomes
- Separate user, server, guest, and management trust zones.
- Apply least-privilege inter-zone policy.
- Restrict management access to a dedicated admin segment.
- Centralize device logs and retain sanitized evidence.
- Demonstrate both allowed and denied connectivity with benign test traffic.

## 2. Reference architecture
| Zone | Example VLAN | Example subnet | Purpose | Default policy |
|---|---:|---|---|---|
| User | 10 | 192.0.2.0/24 | Standard workstations | Only approved business services |
| Server | 20 | 198.51.100.0/24 | Demo services | No unsolicited user access |
| Guest | 30 | 203.0.113.0/24 | Guest clients | Internet-only in a real deployment |
| Management | 40 | 10.40.0.0/24 | Admin workstation and device management | Admin-source only |
| Monitoring | 60 | 10.60.0.0/24 | Syslog / monitoring collector | Receive approved logs |

The IP ranges are reserved documentation ranges and must be replaced with non-overlapping lab ranges before implementation.

## 3. Logical components
- R1: routing between approved zones.
- SW1: VLAN membership and Layer-2 separation.
- FW1: policy enforcement where a supported, licensed image is available.
- PC-USER, PC-ADMIN, PC-GUEST: disposable test endpoints.
- SRV-DEMO: non-sensitive test service.
- SYSLOG: isolated log receiver.

Respect the platform's node limits and use only images licensed for the chosen lab platform.

## 4. Access policy
| Source | Destination | Decision | Reason |
|---|---|---|---|
| User | Demo application on server zone | Allow only documented service | Business access |
| User | Management interfaces | Deny | Protect control plane |
| Guest | Internal zones | Deny | Guest isolation |
| Admin workstation | Device management | Allow | Authorized administration |
| Guest | Public test destination | Allow only if lab gateway supports it | Controlled egress |
| Any | Monitoring collector | Deny by default; allow device log sources only | Reduce exposure |

## 5. Build sequence
1. Create an isolated virtual network with no bridge to production networks.
2. Add nodes and record image names, versions, and license basis.
3. Create VLANs and assign documented ports.
4. Configure routing only for required paths.
5. Apply the policy matrix and restrict management protocols to the admin zone.
6. Configure time synchronization and centralized logging using lab-only settings.
7. Save sanitized configurations and topology exports.
8. Run the validation cases below and record actual outputs.

## 6. Validation cases — expected outcomes, not test results
| ID | Test | Expected result | Actual result |
|---|---|---|---|
| NET-01 | User to approved demo service | Allowed | Not run |
| NET-02 | User to management interface | Blocked | Not run |
| NET-03 | Guest to user/server zone | Blocked | Not run |
| NET-04 | Admin workstation to managed device | Allowed | Not run |
| NET-05 | Device log to collector | Received | Not run |
| NET-06 | Unlisted inter-zone flow | Blocked | Not run |

## 7. Cisco CML topology
See [Cisco CML Isolated Reference Topology](implementation/cml-isolated-reference-topology.md) for the node inventory, VLAN/address plan, link register, safe build order, and pre-test checklist. This is a logical design; no CML nodes have been created.

## 8. Detailed policy and test plan
See [Inter-Zone Policy and Isolated-Lab Test Plan](implementation/inter-zone-policy-and-test-plan.md) for the scoped service assumptions, default-deny policy matrix, management-plane controls, validation cases, and rollback criteria. This remains a design artifact; no lab tests have been run.

## 9. Device configuration workbook
See [Device Configuration Workbook](implementation/device-configuration-workbook.md) for the prerequisite register, switch/router/firewall worksheets, read-only verification checklist, change control, rollback, and evidence gates. Device-specific commands are intentionally deferred until licensed image versions and actual interface mappings are known.

## 10. IOSvL2 switch template
See [IOSvL2 Switch VLAN and Trunk Template](implementation/iosvl2-switch-vlan-template.txt) for an illustrative VLAN/access-port/trunk baseline with explicit interface placeholders. It is not device-version validated and must not be applied until the CML interface map and image syntax are confirmed.

## 11. R1 router management baseline
See [R1 Router Management-Plane Baseline](implementation/r1-router-management-baseline.md) for the precondition register, SSH-only VTY policy worksheet, admin-source restriction, read-only verification checklist, isolated validation plan, and rollback controls. It is an illustrative worksheet; no router configuration has been deployed or tested.

## 12. Evidence checklist
- Topology screenshot with no real public addresses or secrets.
- VLAN and interface membership output.
- Sanitized policy configuration.
- Timestamped allow/deny test record.
- Log collector receipt.
- Findings, remediation, and retest notes.

## 13. Completion gate
Mark **Validated** only after all required tests are run in the isolated lab, evidence is reviewed, and exceptions are documented. Until then the project status remains **Design complete / lab pending**.

## 14. Risk controls
No production connectivity, no third-party targets, no real credentials, no customer data, and no unlicensed device images.
