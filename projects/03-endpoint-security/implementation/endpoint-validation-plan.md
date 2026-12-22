# Endpoint Security Validation Plan

## Preconditions

- Use a disposable virtual machine or a device explicitly designated for this lab.
- Record operating-system version and protection-product version.
- Take a restorable snapshot.
- Use test accounts and synthetic files/events only.
- Do not disable protections or introduce real malware.

## Validation cases

| ID | Test | Expected result | Status |
|---|---|---|---|
| END-01 | Review update status | Update state is visible and current for the lab image | Not run |
| END-02 | Review endpoint protection health | Protection reports healthy/enabled | Not run |
| END-03 | Review host firewall state | Firewall is enabled with documented policy | Not run |
| END-04 | Review standard-user permissions | Routine test account is not a local administrator | Not run |
| END-05 | Generate a benign system event | Expected event is recorded | Not run |
| END-06 | Review recovery point | Snapshot/backup is available and documented | Not run |
| END-07 | Sanitize evidence | Screenshots contain no personal data or secrets | Not run |

## Evidence record

For each test, record the date, OS/product version, preconditions, expected result, actual result, status, sanitized evidence reference, and reviewer notes.

## Completion rule

Do not mark the project Validated until test results and evidence have been reviewed. All cases currently remain Not run.
