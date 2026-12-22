# Wazuh SOC Monitoring Lab — Architecture

## Purpose and scope

This document defines a small, isolated learning environment for defensive monitoring. It is a design only; no platform has been deployed and no detections have been tested.

## Logical components

| Component | Role | Boundary |
|---|---|---|
| Wazuh server | Receives and analyzes agent telemetry | Dedicated lab network |
| Wazuh dashboard | Analyst interface for alerts and inventory | Restricted to lab administrator |
| Test endpoint A | Generates ordinary operating-system and application events | Disposable VM |
| Test endpoint B (optional) | Provides a second telemetry source | Disposable VM |
| Admin workstation | Manages the lab and records evidence | Separate management access |

## Example network layout

Use documentation-only example ranges and adapt them to a private, non-routed lab network.

| Segment | Example subnet | Purpose |
|---|---|---|
| MANAGEMENT | 10.20.10.0/24 | Administrator access |
| MONITORING | 10.20.20.0/24 | Wazuh services |
| ENDPOINTS | 10.20.30.0/24 | Disposable test systems |

These example addresses are illustrative and must not be assumed to exist in any real environment.

## Data flow

1. Test endpoints send configured telemetry to the Wazuh server.
2. The server processes received events and produces alerts according to enabled rules.
3. The dashboard presents endpoint health, event details, and alert context.
4. The analyst records only the minimum sanitized evidence needed for the lab report.

## Access principles

- Keep the environment isolated from production and customer networks.
- Restrict dashboard and management access to the lab administrator.
- Use unique lab credentials; never reuse personal or organizational passwords.
- Do not expose management interfaces directly to the public internet.
- Use synthetic events and test accounts only.
- Keep time synchronized across lab systems.
- Record component versions and configuration changes.

## Resource and availability notes

Determine CPU, memory, storage, and supported operating-system requirements from the official documentation for the selected Wazuh release before deployment. Start with one server and one disposable endpoint; expand only after health checks pass.

## Acceptance criteria

- All lab components and versions are documented.
- Endpoint enrollment is confirmed.
- Expected benign events appear in the monitoring platform.
- Alert details can be reviewed and documented.
- Evidence is sanitized and contains no personal data, secrets, or production information.

## Current status

Architecture drafted. Deployment, endpoint enrollment, event validation, and report evidence remain pending.
