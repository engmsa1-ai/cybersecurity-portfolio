# Secure Software Threat Model

## Scope and assumptions

Describe the sample application, intended users, data types, trust boundaries, and excluded components. Use owned sample code and synthetic data only.

## Assets

| Asset | Why it matters | Protection objective |
|---|---|---|
| User input | Can influence application behavior | Validate and handle safely |
| Session state | Represents authenticated activity | Protect integrity and confidentiality |
| Application data | Sample business records | Limit access and exposure |
| Configuration | Controls application behavior | Keep secrets outside source control |
| Dependencies | Third-party code | Track versions and known advisories |

## Trust boundaries

Document browser/client, application service, database, external service, and administrator boundaries where applicable. Show which data crosses each boundary.

## Threat review prompts

- Could untrusted input be interpreted as executable content?
- Could one user access another user's records?
- Could errors reveal sensitive implementation details?
- Could session or authorization checks be bypassed?
- Could an unsafe dependency introduce known vulnerabilities?
- Could logs or telemetry contain secrets or personal information?
- Could default configuration expose an administrative interface?

## Mitigations

For each identified risk, record the control, implementation location, verification method, owner, and status. Prefer established framework protections and current official security guidance.

## Review status

Template only. No application threat model has yet been completed.
