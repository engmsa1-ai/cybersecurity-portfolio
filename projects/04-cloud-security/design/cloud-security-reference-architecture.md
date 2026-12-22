# Cloud Security Reference Architecture

## Purpose

Define a small, cost-controlled learning environment for defensive cloud configuration review. No cloud tenant or subscription is represented as deployed.

## Logical components

| Component | Purpose | Security expectation |
|---|---|---|
| Cloud account/project | Isolated learning boundary | Dedicated lab only |
| Identity provider | Authentication and role assignment | MFA for privileged users |
| Administrative role | Lab configuration | Least privilege and limited membership |
| Workload | Small sample service or storage resource | No real user data |
| Network boundary | Restrict inbound and outbound exposure | Default-deny where practical |
| Audit logging | Record administrative and resource activity | Enabled and retained safely |
| Key management | Protect supported data at rest | Provider-managed or lab-managed keys |
| Budget controls | Limit accidental spend | Budget alerts and resource cleanup |

## Identity model

- Use a unique lab identity.
- Require MFA for privileged access where supported.
- Separate daily-use identity from administrative role.
- Avoid long-lived access keys; prefer provider-supported short-lived authentication.
- Review and remove unused roles and identities.

## Network and data principles

- Expose only the minimum required service endpoints.
- Do not publish administrative interfaces to the internet.
- Use synthetic data only.
- Enable encryption using provider-supported defaults.
- Keep audit logs free of secrets and personal information.

## Cost and cleanup

Set a budget alert before creating resources. Record the resource inventory and a cleanup checklist. Remove unused lab resources after validation.

## Status

Reference architecture drafted. No cloud resources have been created or tested.
