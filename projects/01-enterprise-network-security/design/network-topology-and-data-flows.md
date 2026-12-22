# Network Topology and Trust Boundaries

**Status:** Logical diagram only — not deployed  
**Scope:** Isolated, authorized lab

## Logical topology

```mermaid
flowchart TB
  SIM["Simulated Internet / WAN"]
  FW["Edge Firewall / Router"]
  CORE["Layer 3 Core Switch"]
  subgraph ZONES["Isolated lab security zones"]
    U["VLAN 10 — USERS\n10.10.10.0/24"]
    S["VLAN 20 — SERVERS\n10.10.20.0/24"]
    M["VLAN 30 — MANAGEMENT\n10.10.30.0/24"]
    G["VLAN 40 — GUEST\n10.10.40.0/24"]
    D["VLAN 50 — DMZ\n10.10.50.0/24"]
    L["VLAN 60 — MONITORING\n10.10.60.0/24"]
  end
  SIM --> FW --> CORE
  CORE --> U
  CORE --> S
  CORE --> M
  CORE --> G
  CORE --> D
  CORE --> L
```

## Trust boundaries

- **Untrusted:** Guest endpoints and simulated external network.
- **Restricted:** User, server, and DMZ zones. Each has only explicitly approved flows.
- **Privileged:** Management zone. Access originates only from the designated administrator workstation.
- **Observability:** Monitoring zone receives approved logs; it is not a general-purpose user network.

## Expected traffic principles

1. Deny inter-zone traffic by default unless a documented requirement exists.
2. Permit only the minimum application and management flows required for the exercise.
3. Prevent guest access to internal and management networks.
4. Keep DMZ-to-internal access denied unless a specific, reviewed service dependency is documented.
5. Send required device and server logs to the monitoring collector.
6. Document every exception with owner, purpose, source, destination, service, and review date.

## Diagram limitations

This diagram does not define physical cabling, interface numbers, routing protocol, firewall vendor, or exact service ports. Those details depend on the selected simulator or owned equipment and must be recorded before implementation.
