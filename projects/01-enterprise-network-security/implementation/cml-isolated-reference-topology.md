# Cisco CML 2.11 Free — Isolated Reference Topology

**Target platform:** Cisco Modeling Labs (CML) 2.11 Free.  
**Status:** Topology design prepared; no nodes have been instantiated or connected.  
**Use:** Defensive training in a closed, disposable virtual lab only.  
**Network boundary:** Do not bridge this topology to a production LAN, public network, customer environment, or third-party system.

## 1. CML Free capacity plan

The design stays within the previously identified CML Free limits of up to **5 network devices and 5 helper nodes**:

| Node class | Planned | Nodes |
|---|---:|---|
| Network devices | 3 of 5 | SW1, FW1, R1 |
| Helper nodes | 5 of 5 | PC-USER, SRV-DEMO, PC-GUEST, PC-ADMIN, SYSLOG |
| Total | 8 | 3 network devices + 5 helper nodes |

No additional network device or helper node is required for the initial build. The firewall image must be available under the user's licensing entitlement and must support the selected interface and policy design. If a suitable firewall image is unavailable, stop before configuration and revise the design; do not silently substitute stateless ACLs for stateful firewall controls.

## 2. Logical topology

```mermaid
flowchart TB
    ADMIN["PC-ADMIN\n10.10.40.10/24"] --> SW1["SW1\nVLAN-aware L2 switch"]
    USER["PC-USER\n10.10.10.10/24"] --> SW1
    GUEST["PC-GUEST\n10.10.30.10/24"] --> SW1
    SRV["SRV-DEMO\n10.10.20.10/24\nTCP/443 test service"] --> SW1
    SYSLOG["SYSLOG\n10.10.60.10/24"] --> SW1
    SW1 --> FW1["FW1\nInter-zone policy enforcement"]
    FW1 --> R1["R1\nLab routing / management"]
```

The diagram is conceptual. The exact placement of routing and firewall functions depends on the licensed images and supported interfaces selected in Cisco CML. Use one authoritative inter-zone enforcement point; do not create alternate paths that bypass it.

## 3. Node inventory

| Node | Role | Suggested lab image class | Interfaces / connections |
|---|---|---|---|
| SW1 | Layer-2 VLAN switching | Licensed IOSvL2 or equivalent | Access links to endpoints; one 802.1Q trunk toward the enforcement/routing design |
| FW1 | Inter-zone policy | Licensed supported virtual firewall, if available | Inside/zone interfaces for User, Server, Guest, Management, Monitoring; outside interface disconnected |
| R1 | Lab routing and management demonstration | Licensed IOSv or equivalent | Console plus only the routed links required by the selected topology |
| PC-USER | User-zone test host | Lightweight Linux helper node | SW1 access port, VLAN 10 |
| SRV-DEMO | Synthetic application endpoint | Lightweight Linux helper node | SW1 access port, VLAN 20 |
| PC-GUEST | Guest-isolation test host | Lightweight Linux helper node | SW1 access port, VLAN 30 |
| PC-ADMIN | Authorized admin test host | Lightweight Linux helper node | SW1 access port, VLAN 40 |
| SYSLOG | Log receiver | Lightweight Linux helper node | SW1 access port, VLAN 60 |

If the selected firewall image cannot support five distinct zones, use a supported design with VLAN subinterfaces and explicit zone policy. Confirm that the actual image can implement the intended stateful rules before proceeding. Do not claim stateful enforcement where only stateless ACLs exist.

## 4. VLAN and endpoint addressing

Use the following private RFC1918 lab-only example ranges. Confirm they do not overlap with the host's local networks or VPN routes before connecting any virtual interfaces. Keep the CML lab disconnected from external bridges.

| VLAN | Name | Lab subnet | Example endpoint | Gateway placeholder |
|---:|---|---|---|---|
| 10 | USER | 10.10.10.0/24 | PC-USER 10.10.10.10 | 10.10.10.1 |
| 20 | SERVER | 10.10.20.0/24 | SRV-DEMO 10.10.20.10 | 10.10.20.1 |
| 30 | GUEST | 10.10.30.0/24 | PC-GUEST 10.10.30.10 | 10.10.30.1 |
| 40 | MANAGEMENT | 10.10.40.0/24 | PC-ADMIN 10.10.40.10 | 10.10.40.1 |
| 60 | MONITORING | 10.10.60.0/24 | SYSLOG 10.10.60.10 | 10.10.60.1 |

Gateway values are placeholders only. Assign them to the actual enforcement/routing interfaces after choosing the topology. Avoid duplicate gateways or overlapping connected networks.

## 5. Link and port register

Port numbers are intentionally left as placeholders because CML node templates and interface numbering vary.

| Link ID | From | To | Mode / VLAN | Actual interface mapping |
|---|---|---|---|---|
| L1 | PC-USER | SW1 | Access VLAN 10 | Record after node creation |
| L2 | SRV-DEMO | SW1 | Access VLAN 20 | Record after node creation |
| L3 | PC-GUEST | SW1 | Access VLAN 30 | Record after node creation |
| L4 | PC-ADMIN | SW1 | Access VLAN 40 | Record after node creation |
| L5 | SYSLOG | SW1 | Access VLAN 60 | Record after node creation |
| L6 | SW1 | FW1 / routing boundary | 802.1Q trunk or documented routed links | Record after node creation |
| L7 | FW1 | R1 | Routed lab transit only, if required | Record after node creation |

Do not connect an outside/Internet cloud node. Keep external connectivity absent throughout the initial validation.

## 6. Required image and configuration decisions

Before writing device-specific configuration, record:
- Exact IOSvL2, IOSv, and firewall image/template names and versions available in this CML installation.
- Confirmation that each image is covered by the user's license entitlement.
- Whether FW1 supports stateful zone policy and the required number of interfaces/subinterfaces.
- Whether R1 performs routing, management demonstration, or both.
- Actual interface IDs and switchport capabilities after node creation.
- The demo application's actual test port (design assumption: TCP/443).
- Syslog transport and port supported by the collector and devices.
- Console/recovery method and snapshot identifier.

Do not guess image names, versions, interface numbers, or firewall syntax.

## 7. Safe build order

1. Create a new isolated CML lab with no external cloud or bridge connection.
2. Add SW1, FW1, R1, and the five disposable helper nodes, staying within the CML Free capacity plan.
3. Record image versions and license details.
4. Connect only the links in the link register; document actual port IDs.
5. Configure VLAN membership and verify Layer-2 separation before enabling routing.
6. Configure the approved enforcement point with default-deny inter-zone rules.
7. Configure the demo service and syslog receiver using synthetic data only.
8. Verify authorized management access from PC-ADMIN before running deny tests.
9. Execute the ten cases in the inter-zone policy test plan and record sanitized evidence.
10. Save a snapshot and export only sanitized configurations.

## 8. Pre-test checklist

- [ ] Lab has no external bridge/cloud connection.
- [ ] Node count remains within the CML Free capacity plan.
- [ ] All nodes are disposable and use licensed images.
- [ ] No real credentials, secrets, or customer data are present.
- [ ] Private lab subnets do not overlap with host or VPN routes.
- [ ] VLANs and link/interface mapping are recorded.
- [ ] Only one documented inter-zone enforcement path exists.
- [ ] Admin console recovery is available.
- [ ] Default-deny policy is reviewed before enabling inter-zone routing.
- [ ] Test evidence contains no secrets or identifying data.

## 9. Validation and status

This topology document is a design artifact only. No CML lab was created, no device configuration was deployed, and no connectivity test was run. Update the link register with real CML interface IDs and confirm exact licensed images before configuration.

**Current project status:** CML 2.11 Free capacity-aware design prepared / implementation and hands-on validation pending.
