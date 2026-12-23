# Platform-Independent Enterprise Network Security Implementation Plan

**Status:** Architecture and verification plan; no network has been deployed or tested.
**Purpose:** Continue Project 1 without Cisco CML or any local network simulator.
**Scope:** Defensive design, configuration requirements, change control, and evidence planning for an environment the owner is authorized to administer.
**Boundary:** This document does not authorize testing against public, production, customer, or third-party systems.

## 1. What changes when CML is not used

The project will proceed in two tracks:

1. **Platform-independent work (can be completed now):** zone model, asset inventory, trust boundaries, policy requirements, management-plane baseline, logging requirements, test cases, evidence templates, and risk register.
2. **Platform-specific implementation (deferred):** vendor syntax, interface names, device commands, firewall objects, and runtime tests. These require a confirmed target platform and an explicitly authorized isolated environment.

No software installation is required for the current documentation and design stages. We will not invent device outputs or mark unexecuted tests as passed.

## 2. Logical security zones

Use these zones as labels, not fixed VLAN IDs or IP ranges. Addressing and segmentation technology are intentionally left implementation-neutral.

| Zone ID | Zone | Trust level | Intended assets | Default posture |
|---|---|---|---|---|
| Z-USER | User | Internal / standard | Managed user endpoints | Restricted access |
| Z-SERVER | Server | Protected | Approved application services | Inbound allow-list |
| Z-GUEST | Guest | Untrusted | Guest endpoints | Internet-only if later approved; no internal access |
| Z-MGMT | Management | Highly trusted | Admin workstation and management interfaces | Admin-source allow-list |
| Z-MON | Monitoring | Protected | Log collector and monitoring services | Receive approved telemetry only |

The zone labels do not prescribe VLAN numbers, subnets, physical interfaces, or a particular firewall product.

## 3. Asset inventory template

Complete this inventory only with assets the owner is authorized to manage. Use synthetic identifiers in the public portfolio.

| Asset ID | Role | Zone | Owner / approval | Management method | Criticality | Status |
|---|---|---|---|---|---|---|
| AST-USER-01 | User endpoint | Z-USER | To be recorded | To be recorded | Medium | Planned |
| AST-APP-01 | Demo application | Z-SERVER | To be recorded | To be recorded | High | Planned |
| AST-GUEST-01 | Guest test endpoint | Z-GUEST | To be recorded | To be recorded | Low | Planned |
| AST-ADMIN-01 | Admin workstation | Z-MGMT | To be recorded | To be recorded | High | Planned |
| AST-LOG-01 | Log collector | Z-MON | To be recorded | To be recorded | High | Planned |
| AST-NET-01 | Network enforcement device | Boundary | To be recorded | Console / approved admin channel | High | Planned |

Do not publish real hostnames, serial numbers, public IPs, usernames, credentials, or customer details.

## 4. Vendor-neutral policy requirements

| Policy ID | Source | Destination | Service | Decision | Control objective |
|---|---|---|---|---|---|
| P-01 | Z-USER | AST-APP-01 | Approved application service only | Allow | Enable required business use |
| P-02 | Z-USER | Z-MGMT | Any | Deny | Protect management plane |
| P-03 | Z-GUEST | Internal zones | Any | Deny | Guest isolation |
| P-04 | AST-ADMIN-01 | Inventoried management interfaces | Approved secure admin protocols only | Allow | Controlled administration |
| P-05 | Other sources | Management interfaces | Any | Deny | Prevent unauthorized administration |
| P-06 | Inventoried infrastructure assets | AST-LOG-01 | Approved logging transport only | Allow | Centralized telemetry |
| P-07 | AST-LOG-01 | User, guest, and server zones | Any initiation | Deny by default | Prevent monitoring system becoming a pivot |
| P-08 | Any unlisted inter-zone flow | Any | Any | Deny | Least privilege |

Implementation notes:
- Use a default-deny baseline for inter-zone traffic.
- Prefer stateful inspection where the chosen platform supports it and document the actual behavior.
- Do not claim that a stateless access-control list provides stateful firewall behavior.
- Scope rules to named assets and required services; avoid broad any-to-any permits.
- Document rule direction, ordering, logging, owner, business reason, and review date.
- Keep management access separate from ordinary user and guest traffic.

## 5. Management-plane baseline

The selected platform must be reviewed for these controls before implementation:

- Secure administration protocols only; disable insecure legacy remote administration where supported.
- Restrict management access to an explicitly approved admin source.
- Use unique, non-reused credentials and supported multifactor authentication where available.
- Apply least privilege and separate administrator accounts from daily-use accounts.
- Keep a documented recovery path before changing management access rules.
- Record software versions, support status, and configuration backup location.
- Never commit secrets, private keys, tokens, or unredacted configuration backups to the public repository.

## 6. Logging and monitoring requirements

Record the following for each policy enforcement device and critical server:
- Event source and asset identifier.
- Timestamp with timezone and clock synchronization status.
- Event category and severity.
- Source and destination zone identifiers where available.
- Policy/rule identifier and allow/deny outcome.
- Central collection status and retention owner.

Use synthetic events for portfolio demonstrations. Redact addresses, identities, tokens, and environment-specific details before publishing evidence.

## 7. Vendor-neutral validation cases

All tests below are **planned, not run**. Execute only in an isolated environment owned by the user or with explicit written authorization.

| Test ID | Scenario | Expected result | Actual result | Evidence | Status |
|---|---|---|---|---|---|
| V-01 | User accesses approved demo application service | Allow | Not run | Sanitized connection result and policy event | Pending |
| V-02 | User attempts management access | Deny | Not run | Denial event | Pending |
| V-03 | Guest attempts access to user/server/management zones | Deny | Not run | Denial events | Pending |
| V-04 | Approved admin source accesses inventoried management endpoint | Allow | Not run | Admin session and policy record | Pending |
| V-05 | Non-admin source attempts management access | Deny | Not run | Denial event | Pending |
| V-06 | Approved infrastructure source sends telemetry to collector | Allow | Not run | Collector receipt | Pending |
| V-07 | Collector initiates an unapproved connection into internal zones | Deny | Not run | Denial event | Pending |
| V-08 | Unlisted inter-zone flow is attempted | Deny | Not run | Default-deny log | Pending |
| V-09 | Insecure legacy administration method is attempted, if applicable | Deny | Not run | Configuration review / denial evidence | Pending |
| V-10 | Recovery procedure is reviewed and safely rehearsed | Recovery succeeds | Not run | Change record and recovery evidence | Pending |

A test may be marked Pass only when the observed result matches the expected result and supporting sanitized evidence is recorded. Otherwise mark Fail, Blocked, or Not Applicable with an explanation.

## 8. Change and rollback record

For each implementation change, record:
- Change ID, date/time and authorized operator.
- Target asset and exact configuration area.
- Business/security reason and expected effect.
- Pre-change backup or snapshot reference.
- Peer review / approval.
- Verification result.
- Rollback trigger and recovery procedure.
- Post-change owner and review date.

Do not make changes to a production network as part of this portfolio exercise.

## 9. Platform selection gate

Before generating vendor-specific configurations, record:
1. Target vendor and product/model.
2. Exact software/firmware version and support status.
3. Whether the environment is a disposable lab, owned test tenant, or explicitly authorized system.
4. Available interfaces and supported segmentation/firewall features.
5. Management recovery method.
6. Logging destination and supported transport.
7. Any licensing or resource constraints.

Until these details are confirmed, keep implementation examples conceptual and vendor-neutral.

## 10. Current completion statement

**Completed:** platform-independent zone model, policy requirements, management baseline, logging requirements, validation cases, and change-control structure.

**Not completed:** device configuration, deployment, connectivity testing, firewall validation, monitoring integration, or independent security assessment.

This plan advances the design work without CML and does not represent a deployed or certified network.
