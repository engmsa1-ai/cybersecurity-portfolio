# Endpoint Security Baseline — Project Pack

**Delivery state:** Control baseline and test plan prepared; no endpoint product deployed or tested.
**Scope:** Disposable, owned Windows or Linux lab endpoints.

## 1. Objectives
- Establish a documented endpoint configuration baseline.
- Review identity, updates, host firewall, encryption status, application control, and audit visibility.
- Demonstrate safe policy verification without malware or destructive testing.
- Track deviations and remediation.

## 2. Control baseline
| Control | Desired state | Verification evidence |
|---|---|---|
| User privileges | Daily user is standard; admin access is separate | Local account/group review |
| Updates | Supported OS and security updates applied | Update status report |
| Host firewall | Enabled with documented inbound rules | Firewall status and rule summary |
| Disk protection | Encryption enabled where supported and appropriate | Status only; never export recovery keys |
| Endpoint protection | Supported built-in or licensed protection active | Product health/status view |
| Application control | Only approved software sources used | Inventory and policy record |
| Logging | Security-relevant events available for review | Sanitized event samples |
| Backup | Recovery process documented and tested on sample data | Restore checklist |
| Browser | Updates enabled; unsafe extensions removed | Configuration review |
| Secrets | No credentials or tokens stored in source files | Secret-scanning review |

## 3. Implementation workflow
1. Create a clean disposable virtual endpoint.
2. Record OS edition, version, patch level, and virtual hardware.
3. Create a standard test account and separate administrative account.
4. Apply supported OS updates.
5. Review host firewall and endpoint protection status.
6. Enable supported encryption only after understanding recovery and backup requirements.
7. Configure audit visibility using vendor-supported settings.
8. Capture a baseline report and sanitize identifiers.
9. Apply one change at a time and record before/after status.

## 4. Validation matrix — expected outcomes
| ID | Check | Expected outcome | Actual |
|---|---|---|---|
| EP-01 | Standard user privilege review | No unnecessary admin membership | Not run |
| EP-02 | Host firewall status | Enabled | Not run |
| EP-03 | Update status | No outstanding critical update in test baseline | Not run |
| EP-04 | Endpoint protection health | Active and reporting healthy | Not run |
| EP-05 | Encryption status | Matches documented device policy | Not run |
| EP-06 | Audit event visibility | Benign test event can be reviewed | Not run |
| EP-07 | Backup restore drill | Sample file restored and integrity checked | Not run |

## 5. Findings register template
| Finding | Asset alias | Risk | Evidence | Remediation | Retest |
|---|---|---|---|---|---|
| TBD | TEST-ENDPOINT-01 | TBD | Not collected | TBD | Not run |

## 6. Safety boundaries
Do not download, create, execute, or test real malware. Do not disable protection to bypass controls. Use vendor-provided health checks and benign operating-system events. Do not collect personal files or recovery keys.

## 7. Completion gate
A control is marked **Pass** only when its actual state is verified and sanitized evidence is attached. All rows currently remain **Not run**.
