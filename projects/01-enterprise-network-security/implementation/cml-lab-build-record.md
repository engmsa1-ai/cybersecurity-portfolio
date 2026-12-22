# Cisco Modeling Labs — Enterprise Network Security Build Record

**Status:** Planning record only — CML has not been installed and no topology has been deployed.  
**Scope:** Isolated lab using licensed Cisco Modeling Labs software and authorized node images.

## Target learning outcomes

- Build a small enterprise topology with user, server, management, guest, and monitoring zones.
- Apply least-privilege segmentation between lab zones.
- Restrict device management to an approved admin endpoint.
- Verify permitted and denied connectivity using benign tests between lab nodes.
- Capture sanitized configuration and test evidence.

## Proposed topology

| Node | Role | Planned zone |
|---|---|---|
| R1 | Lab edge / inter-zone routing | Transit |
| SW1 | Access switching (if supported by selected node image) | Access |
| PC-USER | Synthetic user endpoint | VLAN 10 |
| SRV-DEMO | Benign demo service | VLAN 20 |
| PC-ADMIN | Administration workstation | VLAN 30 |
| PC-GUEST | Guest test endpoint | VLAN 40 |
| SYSLOG | Monitoring / log collector | VLAN 60 |

The final topology depends on the selected CML version, licensed node images, and supported node types. This table is a proposed design, not a deployed topology.

## Addressing plan (illustrative only)

| Zone | VLAN | Example subnet | Example gateway |
|---|---:|---|---|
| Users | 10 | 10.10.10.0/24 | 10.10.10.1 |
| Servers | 20 | 10.10.20.0/24 | 10.10.20.1 |
| Management | 30 | 10.10.30.0/24 | 10.10.30.1 |
| Guest | 40 | 10.10.40.0/24 | 10.10.40.1 |
| Monitoring | 60 | 10.10.60.0/24 | 10.10.60.1 |

Check for address overlap with the host, VPN, and any other lab networks before use.

## Pre-installation gate

- [ ] Confirm host CPU virtualization support is enabled.
- [ ] Confirm host RAM and free disk against current official CML requirements.
- [ ] Confirm the intended hypervisor and version are supported by the selected CML release.
- [ ] Obtain a valid CML license and use only node images included or otherwise authorized.
- [ ] Download installation media from Cisco's official CML portal.
- [ ] Record CML version, host OS, hypervisor version, and license type.
- [ ] Keep the lab isolated; do not bridge it to production or third-party networks.

## Build and validation checklist

- [ ] Install CML and confirm its system services are healthy.
- [ ] Create the proposed topology using supported node types.
- [ ] Start nodes and record their exact image/version.
- [ ] Configure segmentation and management restrictions.
- [ ] Verify intended allowed flows between lab endpoints.
- [ ] Verify intended denied flows between lab endpoints.
- [ ] Confirm logs or device events reach the lab monitoring node.
- [ ] Save sanitized topology and configuration evidence.
- [ ] Record test results and any remediation.

## Evidence register

| Evidence ID | Evidence | Status |
|---|---|---|
| CML-001 | CML installation/version screen | Pending |
| CML-002 | Topology screenshot | Pending |
| CML-003 | Node inventory and image versions | Pending |
| CML-004 | Segmentation configuration review | Pending |
| CML-005 | Benign allow/deny test results | Pending |
| CML-006 | Sanitized monitoring event | Pending |

## Completion rule

Do not mark the lab implemented or validated until installation, topology deployment, configuration, and benign tests have actually been completed and reviewed. Never publish license keys, credentials, or sensitive host/network identifiers.
