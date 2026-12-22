# Cisco CML — Isolated Reference Topology

**Status:** Topology design prepared; no nodes have been instantiated or connected.  
**Use:** Defensive training in a closed, disposable virtual lab only.  
**Network boundary:** Do not bridge this topology to a production LAN, public network, customer environment, or third-party system.

## 1. Logical topology

```mermaid
flowchart TB
    ADMIN["PC-ADMIN\n10.40.0.10/24"] --> SW1["SW1\nVLAN-aware L2 switch"]
    USER["PC-USER\n192.0.2.10/24"] --> SW1
    GUEST["PC-GUEST\n203.0.113.10/24"] --> SW1
    SRV["SRV-DEMO\n198.51.100.10/24\nTCP/443 test service"] --> SW1
    SYSLOG["SYSLOG\n10.60.0.10/24"] --> SW1
    SW1 --> FW1["FW1\nInter-zone policy enforcement"]
    FW1 --> R1["R1\nLab routing / management"]
```

The diagram is conceptual. The exact placement of routing and firewall functions depends on the licensed images and supported interfaces selected in Cisco CML. Use one authoritative inter-zone enforcement point; do not create alternate paths that bypass it.

## 2. Node inventory

| Node | Role | Suggested lab image class | Interfaces / connections |
|---|---|---|---|
| SW1 | Layer-2 VLAN switching | Licensed IOSvL2 or equivalent | Access links to endpoints; one 802.1Q trunk toward the enforcement/routing design |
| FW1 | Inter-zone policy | Licensed supported virtual firewall, if available | Inside/zone interfaces for User, Server, Guest, Management, Monitoring; outside interface disconnected |
| R1 | Lab routing and management demonstration | Licensed IOSv or equivalent | Console plus only the routed links required by the selected topology |
| PC-USER | User-zone test host | Lightweight Linux host | SW1 access port, VLAN 10 |
| SRV-DEMO | Synthetic application endpoint | Lightweight Linux host | SW1 access port, VLAN 20 |
| PC-GUEST | Guest-isolation test host | Lightweight Linux host | SW1 access port, VLAN 30 |
| PC-ADMIN | Authorized admin test host | Lightweight Linux host | SW1 access port, VLAN 40 |
| SYSLOG | Log receiver | Lightweight Linux host | SW1 access port, VLAN 60 |

If the selected firewall image cannot support five distinct zones, use a supported design with VLAN subinterfaces and explicit zone policy. Do not silently substitute an untested topology or claim stateful enforcement where only stateless ACLs exist.

## 3. VLAN and endpoint addressing

These are documentation-only example values. They must be replaced with non-overlapping private ranges before implementation if required by the lab platform.

| VLAN | Name | Example subnet | Example endpoint | Default gateway (design placeholder) |
|---:|---|---|---|---|
| 10 | USER | 192.0.2.0/24 | PC-USER 192.0.2.10 | 192.0.2.1 |
| 20 | SERVER | 198.51.100.0/24 | SRV-DEMO 198.51.100.10 | 198.51.100.1 |
| 30 | GUEST | 203.0.113.0/24 | PC-GUEST 203.0.113.10 | 203.0.113.1 |
| 40 | MANAGEMENT | 10.40.0.0/24 | PC-ADMIN 10.40.0.10 | 10.40.0.1 |
| 60 | MONITORING | 10.60.0.0/24 | SYSLOG 10.60.0.10 | 10.60.0.1 |

Gateway values are placeholders only. Assign them to the actual enforcement/routing interfaces after choosing the topology. Avoid duplicate gateways or overlapping connected networks.

## 4. Link and port register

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

## 5. Required configuration decisions before implementation

Record these in the lab notes before writing device-specific configuration:
- Exact Cisco CML version and node template names/versions.
- License basis for each image.
- Whether FW1 supports stateful zone policy and the required number of interfaces.
- Whether R1 performs routing, management demonstration, or both.
- Actual interface IDs and switchport capabilities.
- The demo application's actual test port (default design assumption: TCP/443).
- Syslog transport and port supported by the collector and devices.
- Console/recovery method and snapshot identifier.

## 6. Safe build order

1. Create a new isolated CML lab with no external cloud or bridge connection.
2. Add SW1, FW1, R1, and the five disposable endpoints.
3. Record image versions and license details.
4. Connect only the links in the link register; document actual port IDs.
5. Configure VLAN membership and verify Layer-2 separation before enabling routing.
6. Configure the approved enforcement point with default-deny inter-zone rules.
7. Configure the demo service and syslog receiver using synthetic data only.
8. Validate management access from PC-ADMIN before running the deny tests.
9. Execute the ten cases in the inter-zone policy test plan and record sanitized evidence.
10. Save a snapshot and export only sanitized configurations.

## 7. Pre-test checklist

- [ ] Lab has no external bridge/cloud connection.
- [ ] All nodes are disposable and use licensed images.
- [ ] No real credentials, secrets, or customer data are present.
- [ ] VLANs and link/interface mapping are recorded.
- [ ] Only one documented inter-zone enforcement path exists.
- [ ] Admin console recovery is available.
- [ ] Default-deny policy is reviewed before enabling inter-zone routing.
- [ ] Test evidence contains no secrets or identifying data.

## 8. Validation and status

This topology document is a design artifact only. No CML lab was created, no device configuration was deployed, and no connectivity test was run. Mark a test **Pass** only after recording its actual output and evidence. Update the link register with real CML interface IDs before configuration.

**Current project status:** Topology design prepared / implementation and hands-on validation pending.
