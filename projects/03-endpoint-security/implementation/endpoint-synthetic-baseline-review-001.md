# Endpoint Security — Synthetic Baseline Review 001

**Assessment type:** Offline documentation exercise  
**Dataset:** `synthetic-endpoint-baseline-001.json`  
**Asset alias:** TEST-WIN-01 (fictional)  
**Evidence status:** Synthetic example only; no real endpoint assessed  
**Overall result:** Not assessed — this fixture must not be interpreted as a real security rating.

## 1. Executive summary

This exercise demonstrates how a Windows endpoint baseline can be recorded, classified, and reported without connecting to or changing a computer. The example contains seven controls: two illustrative passes, three requiring evidence review, and two not tested. These are authored sample labels, not observed technical results.

## 2. Control summary

| Control | Example status | Interpretation |
|---|---|---|
| EP-01 — Account privilege | Review required | No group-membership evidence supplied |
| EP-02 — Host firewall | Pass (synthetic) | Example states applicable profiles enabled |
| EP-03 — Security updates | Review required | No patch inventory supplied |
| EP-04 — Endpoint protection | Pass (synthetic) | Example health status only |
| EP-05 — Disk encryption | Review required | No volume status evidence supplied |
| EP-06 — Event visibility | Not tested | No benign event review performed |
| EP-07 — Backup restore | Not tested | No restore exercise performed |

## 3. Evidence quality rules

A real assessment should record:
- authorized asset alias and scope;
- collection timestamp and time zone;
- operating system edition, version, and supported lifecycle;
- exact control source and tool/version;
- sanitized output or screenshot reference;
- reviewer and evidence integrity reference;
- exceptions, compensating controls, and retest date.

Never collect or publish passwords, access tokens, BitLocker recovery keys, personal files, or unrelated user data. Sanitize hostnames, usernames, serial numbers, IP addresses, and organization identifiers before publishing.

## 4. Recommended analyst workflow

1. Confirm written authorization and the asset scope.
2. Use a disposable, owned test endpoint rather than a personal daily-use computer.
3. Review the existing read-only PowerShell audit script before any use.
4. Check command availability and PowerShell compatibility in a controlled test environment.
5. Compare collected values with the organization's approved baseline.
6. Mark a control Pass only when sufficient evidence supports it.
7. Record unknown or unavailable values as Review Required or Not Tested—not Pass.
8. Create a remediation ticket for confirmed deviations and define a safe retest.
9. Sanitize and review all evidence before adding it to the public portfolio.

## 5. Risk and priority guidance

| Priority | Example condition | Handling |
|---|---|---|
| High | Confirmed critical protection disabled or unsupported platform in scope | Escalate through authorized security process |
| Medium | Confirmed policy gap in firewall, encryption, or update posture | Assign owner and remediation date |
| Low | Evidence incomplete or documentation inconsistent | Gather evidence and reassess |
| Informational | Control verified and aligned with approved policy | Retain sanitized evidence |

Priority must be assigned from verified impact, exposure, and compensating controls—not from this synthetic fixture.

## 6. Limitations

- No endpoint commands were executed.
- No PowerShell parser or runtime validation is claimed.
- No Windows Defender, firewall, BitLocker, patch, or backup state was queried.
- No security score is calculated because the example is not real assessment evidence.

## 7. Acceptance gate

This documentation stage is complete when the synthetic fixture validates, all control states use the approved vocabulary, and the report clearly distinguishes synthetic examples from observed evidence. Actual endpoint validation remains pending and must be performed only in an authorized disposable lab.
