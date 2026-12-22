# Endpoint Security Baseline

## Scope

A defensive baseline for disposable lab endpoints. This document is a planning artifact, not proof that any product or policy has been deployed.

## Control matrix

| Control area | Baseline expectation | Evidence to collect |
|---|---|---|
| Asset inventory | Record OS, version, owner role, and lab purpose | Sanitized inventory |
| Updates | Enable supported security updates and record patch state | Update status |
| Malware protection | Use built-in or properly licensed endpoint protection | Health/status view |
| Host firewall | Enable host firewall with a documented inbound policy | Sanitized policy view |
| Disk protection | Enable platform-supported encryption where available | Protection status only |
| Identity | Use standard accounts for routine activity; restrict admin use | Account-role matrix |
| Application control | Permit only required, trusted applications | Approved application list |
| Logging | Enable relevant security and system event collection | Event-source checklist |
| Recovery | Document restore method and verify a clean backup/snapshot | Recovery record |
| Exceptions | Record owner, reason, expiry, and compensating control | Exception register |

## Operational review

- Review endpoint protection and update health on a documented cadence.
- Assign an owner to investigate alerts.
- Record disposition, rationale, and follow-up actions.
- Reassess exceptions before their expiry.
- Do not collect personal or production endpoint telemetry.

## Acceptance criteria

The lab baseline is ready for review when each applicable control has an owner, expected state, verification method, and recorded result. Any control not supported by the selected operating system must be marked Not applicable with a reason.

## Status

Baseline drafted. No endpoint product has been configured or validated in this repository.
