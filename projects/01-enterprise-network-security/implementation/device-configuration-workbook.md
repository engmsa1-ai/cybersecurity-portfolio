# Device Configuration Workbook — Isolated Cisco CML Lab

**Status:** Planning worksheet only. No device configuration has been generated for a specific image or deployed.
**Scope:** Defensive configuration planning for an isolated, disposable training lab.

## 1. Lab identity and prerequisites

Complete before device-specific commands are written.

| Item | Value to record |
|---|---|
| Cisco CML version | Not recorded |
| Lab name / snapshot ID | Not created |
| SW1 template and version | Select licensed image |
| FW1 template and version | Select licensed image; confirm stateful zones |
| R1 template and version | Select licensed image |
| Endpoint template and version | Select disposable host image |
| License basis | Confirm for every image |
| Console recovery method | Record before configuration |
| Interface map | Complete from actual CML node templates |
| Private lab address plan | Replace documentation-only ranges with non-overlapping private ranges |

Do not proceed if image licensing, interface mapping, or recovery access is unknown. Do not add an external cloud, bridge, or production connection.

## 2. Switch worksheet — SW1

### VLAN register

| VLAN | Name | Purpose | Created / verified |
|---:|---|---|---|
| 10 | USER | User endpoint | Pending |
| 20 | SERVER | Synthetic demo service | Pending |
| 30 | GUEST | Guest isolation | Pending |
| 40 | MANAGEMENT | Admin workstation | Pending |
| 60 | MONITORING | Log receiver | Pending |

### Port assignment register

Fill these from the actual CML interface list; do not assume interface numbering.

| Endpoint / neighbor | Actual SW1 interface | Mode | VLAN / allowed VLANs | Status |
|---|---|---|---|---|
| PC-USER | TBD | Access | 10 | Pending |
| SRV-DEMO | TBD | Access | 20 | Pending |
| PC-GUEST | TBD | Access | 30 | Pending |
| PC-ADMIN | TBD | Access | 40 | Pending |
| SYSLOG | TBD | Access | 60 | Pending |
| FW1 / routing boundary | TBD | Trunk or routed links per approved design | Explicitly limited | Pending |

Configuration review checklist:
- [ ] Only required VLANs exist.
- [ ] Endpoint-facing ports are access ports in the intended VLAN.
- [ ] Trunks allow only required VLANs.
- [ ] Unused ports are administratively disabled where supported and documented.
- [ ] No unintended Layer-2 path bypasses the policy enforcement point.
- [ ] Configuration is saved only after console recovery and management access are confirmed.

## 3. Router worksheet — R1

Record the actual role before configuring R1:
- [ ] Management-plane demonstration only
- [ ] Lab routing
- [ ] Both, with explicit routed interfaces documented

Management baseline review:
- [ ] SSH only for remote administration; no Telnet.
- [ ] Management access limited to the approved admin source/subnet.
- [ ] Use locally generated lab-only credentials/keys; never place secrets in this repository.
- [ ] Use least-privilege administrative access.
- [ ] Record software/image version and supported cryptographic settings.
- [ ] Keep console recovery available during changes.

| Interface | Connected peer | Address / mask | Purpose | Verified |
|---|---|---|---|---|
| TBD | TBD | TBD | Lab transit / management | Pending |

Do not paste passwords, private keys, tokens, or real device configuration backups into GitHub.

## 4. Firewall worksheet — FW1

Confirm the selected image supports stateful policy and the required interfaces. If it does not, stop and revise the design; do not describe stateless ACL filtering as equivalent to a stateful firewall.

| Zone | Connected VLAN / interface | Security level / notes |
|---|---|---|
| USER | VLAN 10 / TBD | Standard endpoints |
| SERVER | VLAN 20 / TBD | Synthetic demo service |
| GUEST | VLAN 30 / TBD | Isolated clients |
| MANAGEMENT | VLAN 40 / TBD | Admin workstation only |
| MONITORING | VLAN 60 / TBD | Approved log receiver |

### Rule implementation worksheet

Use the authoritative [Inter-Zone Policy and Isolated-Lab Test Plan](inter-zone-policy-and-test-plan.md). Translate each approved row to the exact syntax supported by the chosen image.

| Rule ID | Source zone / host | Destination zone / host | Protocol / port | Action | Logging | Implemented / reviewed |
|---|---|---|---|---|---|---|
| POL-01 | USER | SRV-DEMO | Approved demo service only | Allow | Log | Pending |
| POL-02 | USER | MANAGEMENT | Any | Deny | Log | Pending |
| POL-03 | GUEST | Internal zones | Any | Deny | Log | Pending |
| POL-04 | PC-ADMIN | Device management | Approved management protocol only | Allow | Log | Pending |
| POL-05 | Approved devices | SYSLOG | Collector-supported syslog only | Allow | Log | Pending |
| POL-06 | Any unlisted inter-zone flow | Any | Any | Deny | Log where supported | Pending |

- [ ] Default-deny is explicit.
- [ ] Rules are ordered and reviewed for shadowing.
- [ ] Management plane is not reachable from USER or GUEST.
- [ ] No broad any-to-any permit exists.
- [ ] No outside/Internet interface is connected.
- [ ] Rule counters/logging are available for the planned tests.

## 5. Read-only verification checklist

Run only on the devices in the user's own isolated lab. Exact command syntax varies by image and release; consult the documentation for the selected licensed image.

| Component | Evidence to collect | Expected review |
|---|---|---|
| SW1 | VLAN summary and interface switchport status | Correct VLAN membership; no unintended trunk |
| SW1 | Trunk status and allowed VLAN list | Only intended VLANs allowed |
| R1 | Interface and routing summaries | Only documented lab paths exist |
| R1 | SSH/VTY configuration review | SSH only; admin-source restriction |
| FW1 | Zone/interface summary and policy listing | All zones attached; default-deny; no bypass |
| FW1 | Policy counters / event log | Evidence for each test case |
| SYSLOG | Sanitized receiver event record | Approved device event received |

Do not run broad network discovery, vulnerability scans, exploitation, or tests against systems outside this isolated lab.

## 6. Change control and rollback

Before each change:
1. Confirm console access and recovery path.
2. Export a sanitized pre-change configuration locally.
3. Record the change, operator, timestamp, and expected impact.
4. Apply one logical change at a time.
5. Verify management reachability and the specific intended behavior.
6. If access or isolation is lost, revert to the known-good snapshot using the lab platform's documented recovery process.

## 7. Evidence and completion gate

Attach sanitized evidence for:
- [ ] CML version, image names/versions, and license basis.
- [ ] Completed interface/link map.
- [ ] VLAN and trunk verification.
- [ ] Sanitized device configuration excerpts.
- [ ] Firewall policy and counters.
- [ ] Actual results for every test in the policy plan.
- [ ] Syslog receipt.
- [ ] Rollback/recovery check.
- [ ] Findings, remediation, and retest record.

**Do not mark this project validated** until implementation and all required tests have actually been completed and reviewed. This workbook is not evidence of deployment or successful operation.
