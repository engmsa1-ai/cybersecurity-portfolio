# Project 1 — Inter-Zone Policy and Isolated-Lab Test Plan

**Status:** Design specification prepared; not deployed or runtime-tested.  
**Scope:** Defensive architecture for an isolated Cisco CML-style lab.  
**Safety boundary:** No production links, public targets, real credentials, customer data, or external scanning.

## 1. Design assumptions

Use only the documentation subnets below inside a closed virtual topology. These ranges are examples, not routable lab assignments; replace them with non-overlapping private lab ranges only after checking the complete topology.

| Zone | VLAN | Example subnet | Example endpoint |
|---|---:|---|---|
| User | 10 | 192.0.2.0/24 | PC-USER: 192.0.2.10 |
| Server | 20 | 198.51.100.0/24 | SRV-DEMO: 198.51.100.10 |
| Guest | 30 | 203.0.113.0/24 | PC-GUEST: 203.0.113.10 |
| Management | 40 | 10.40.0.0/24 | PC-ADMIN: 10.40.0.10 |
| Monitoring | 60 | 10.60.0.0/24 | SYSLOG: 10.60.0.10 |

Example service assumptions for the lab only:
- User-to-demo application: TCP/443 to 198.51.100.10.
- Admin-to-device management: SSH TCP/22 and HTTPS TCP/443, only to explicitly inventoried management addresses.
- Device-to-syslog: UDP/514 to 10.60.0.10, only from inventoried infrastructure sources.
- Do not expose RDP, database ports, or broad management ranges unless a documented lab requirement specifically needs them.

## 2. Enforcement model

1. Route inter-zone traffic through a policy enforcement point. Prefer a stateful firewall with explicit zone policies where the selected licensed lab image supports it.
2. Set the inter-zone baseline to **deny by default**. Add narrowly scoped rules for the services listed in the approved flow register.
3. Keep the management plane separate. Device management interfaces must be reachable only from the designated admin workstation or a specifically approved admin jump host.
4. Permit log delivery from inventoried devices to the monitoring collector; do not allow the monitoring subnet to initiate general connections into user, guest, or server zones.
5. Do not treat a stateless IOS ACL as a substitute for a stateful firewall. Confirm return-traffic behavior and platform semantics before implementation.
6. Apply ingress filtering at the zone boundary where supported, and document rule order, direction, object definitions, and logging behavior.

## 3. Policy matrix

| Source zone | Destination | Service | Decision | Rationale |
|---|---|---|---|---|
| User | SRV-DEMO 198.51.100.10 | TCP/443 | Allow | Single documented demo application |
| User | Management subnet | Any | Deny | Protect device control plane |
| User | Guest / Monitoring | Any | Deny | Prevent lateral access |
| Guest | User / Server / Management / Monitoring | Any | Deny | Guest isolation |
| Admin host 10.40.0.10 | Inventoried device management IPs | TCP/22, TCP/443 | Allow | Authorized administration |
| Other Management sources | Device management IPs | Any | Deny unless explicitly approved | Prevent broad admin access |
| Inventoried network devices | SYSLOG 10.60.0.10 | UDP/514 | Allow | Centralized logging |
| Monitoring collector | Other internal zones | Any | Deny by default | Collector is not a pivot point |
| Any unlisted flow | Any | Any | Deny and log where supported | Least privilege |

**Important:** The example services and addresses are design assumptions. Confirm actual application ports, device management addresses, syslog transport, and firewall capabilities before generating platform-specific rules.

## 4. Management-plane controls

- Permit SSH only; disable Telnet.
- Use unique lab-only credentials and modern supported SSH key settings.
- Restrict VTY access to the admin source subnet and, where feasible, the single admin host.
- Keep console access available during configuration to avoid accidental lockout.
- Do not store passwords, private keys, tokens, or real device configurations in Git.
- Record software/image versions and license basis for every lab node.

## 5. Validation plan — expected results only

Run only against disposable nodes in the isolated lab. Use benign connectivity checks to the lab endpoints; do not scan public or third-party systems.

| ID | Source | Destination / service | Expected | Actual | Evidence |
|---|---|---|---|---|---|
| NET-01 | PC-USER | SRV-DEMO TCP/443 | Allow | Not run | Timestamped connection result |
| NET-02 | PC-USER | Device management TCP/22, TCP/443 | Deny | Not run | Denied connection result |
| NET-03 | PC-GUEST | PC-USER and SRV-DEMO | Deny | Not run | Denied connection results |
| NET-04 | PC-ADMIN 10.40.0.10 | Inventoried device SSH/HTTPS | Allow | Not run | Successful admin session record |
| NET-05 | Non-admin management-zone host | Device management | Deny | Not run | Denied connection result |
| NET-06 | Inventoried device | SYSLOG UDP/514 | Allow | Not run | Collector receipt |
| NET-07 | SYSLOG collector | Initiate connection to user/guest/server | Deny | Not run | Denied connection result |
| NET-08 | Any zone | Unlisted internal flow | Deny | Not run | Firewall/ACL log evidence |
| NET-09 | Non-admin source | Router VTY SSH | Deny | Not run | VTY access log |
| NET-10 | Admin source | Router VTY SSH | Allow | Not run | Successful lab-only SSH session |

For each test record: lab topology revision, device image/version, source and destination, protocol/port, timestamp, expected result, actual result, relevant sanitized log, and pass/fail. A test is not a pass until the actual result and evidence are recorded.

## 6. Rollback and lockout prevention

- Save a known-good baseline before each change.
- Keep console access and a recovery snapshot.
- Apply one zone policy at a time and verify management access after each change.
- If admin access is lost, use the lab console/snapshot recovery path; do not weaken production controls to recover a lab.
- Remove temporary test rules and disposable credentials after validation.

## 7. Completion gate

Project 1 remains **Design expanded / lab validation pending** until:
- the exact topology and device versions are documented;
- platform-specific rules are reviewed against vendor documentation;
- all applicable allow and deny tests are run;
- sanitized evidence is committed; and
- findings and retests are recorded.

This document is a defensive design and test plan, not a tested configuration or production deployment guide.
