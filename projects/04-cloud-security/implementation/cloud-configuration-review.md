# Cloud Configuration Review Checklist

## Review record

| Field | Value |
|---|---|
| Provider and service | To be completed |
| Lab account/project alias | Synthetic label only |
| Review date | To be completed |
| Reviewer | To be completed |
| Configuration/version context | To be completed |

## Checklist

| ID | Review area | Expected evidence | Status |
|---|---|---|---|
| CLD-01 | MFA for privileged identities | Sanitized identity-policy view | Not run |
| CLD-02 | Least-privilege role assignments | Role and permission matrix | Not run |
| CLD-03 | Public network exposure | Sanitized network-rule inventory | Not run |
| CLD-04 | Encryption at rest | Service encryption status | Not run |
| CLD-05 | Audit logging | Logging configuration and sample event | Not run |
| CLD-06 | Backup and recovery | Backup policy and restore plan | Not run |
| CLD-07 | Budget alerts | Budget threshold and alert status | Not run |
| CLD-08 | Secret handling | Confirmation that no secrets are stored in source control | Not run |
| CLD-09 | Resource cleanup | Completed resource inventory and cleanup record | Not run |

## Findings format

For each finding, record:
- Unique finding ID
- Affected service (use a sanitized alias)
- Evidence and observed configuration
- Risk and business/learning impact
- Recommended provider-supported remediation
- Priority and owner
- Retest status

## Safety

Never include access tokens, keys, tenant IDs, subscription IDs, billing details, or unredacted resource names in public evidence.

## Status

Checklist drafted. All review items remain Not run.
