# R1 Router Management-Plane Baseline — Lab Worksheet

**Status:** Illustrative preparation worksheet only; not deployed or syntax-validated.  
**Scope:** Defensive management-plane hardening for R1 in the isolated Cisco CML lab.  
**Do not apply to production devices.** Confirm the exact IOS/IOSv image, feature support, interface map, and recovery method first.

## 1. Preconditions

Record these before drafting device-specific configuration:

| Item | Required value | Current status |
|---|---|---|
| CML version | Exact version/build | Not supplied |
| Router image | Exact IOSv/IOSvL2 image name and version | Not supplied |
| Management interface | Actual interface ID and VLAN/zone | Not supplied |
| Admin workstation | Dedicated lab-only source IP/prefix | Not supplied |
| Local admin account | Created through approved lab process; do not record its password here | Pending |
| Console access | Confirmed working out-of-band recovery | Pending |
| Existing config backup | Sanitized backup stored securely | Pending |
| Logging receiver | Lab-only address and transport supported by image | Pending |
| NTP source | Lab-only source, if available | Pending |

Use only reserved documentation ranges in examples. Do not reuse real corporate, public, or home-network addresses in published evidence.

## 2. Management-plane design requirements

- Permit SSH version 2 only for remote CLI administration.
- Permit VTY access only from the dedicated admin workstation/subnet.
- Set an idle session timeout and a bounded number of VTY sessions.
- Do not enable Telnet.
- Do not expose device management on user, guest, or server interfaces.
- Disable unused management services only after confirming they are not required by the lab image.
- Send system logs to the isolated collector when supported.
- Use consistent timestamps; configure a lab NTP source only when available.
- Keep credentials, private keys, enable secrets, and key material out of the repository and screenshots.
- Preserve console access and a tested rollback path.

## 3. Illustrative IOS command skeleton

This is a **review template**, not a paste-ready configuration. Replace every placeholder only after the preconditions are satisfied. Some commands or syntax may differ by IOS release and image.

```text
! R1 management-plane baseline — isolated lab only
! Confirm platform syntax and prerequisites before use.

hostname R1-LAB

! Use an approved lab-only domain value.
ip domain-name <LAB-DOMAIN>

! Generate device keys only after confirming image support and key policy.
! Do not export or commit private key material.
! crypto key generation is intentionally a manual, version-specific step.

ip ssh version 2

! The approved local administrator account must already exist.
! Do not place usernames, passwords, or secrets in this template.
line vty 0 4
 login local
 transport input ssh
 exec-timeout 5 0
 access-class <ADMIN-SOURCE-ACL-NAME> in
!
! Confirm whether additional VTY lines exist on this image.
! Apply equivalent restrictions only after reviewing the platform.

! Define a standard ACL only after the dedicated admin source is confirmed.
! The exact ACL name/number and address must be selected from the lab plan.
! Example structure (not complete until placeholders are replaced):
! ip access-list standard <ADMIN-SOURCE-ACL-NAME>
!  permit <ADMIN-WORKSTATION-IP>
!  deny any
!
! Optional service reductions — verify feature dependencies first:
! no ip http server
! no ip http secure-server

! Logging and timestamps — fill only with confirmed lab values:
service timestamps log datetime msec
! logging host <LAB-SYSLOG-IP>
! logging trap informational

! Save only after console recovery and management access have been verified.
```

**Important:** The ACL applied to VTY lines controls remote CLI access; it does not implement inter-VLAN traffic filtering. Do not treat it as a replacement for the firewall policy matrix or interface ACL design.

## 4. Read-only verification checklist

Capture sanitized output and compare it with the intended state:

| Check | Read-only command / evidence | Expected observation | Result |
|---|---|---|---|
| Platform identity | `show version` | Exact image/version recorded | Not run |
| Interfaces | `show ip interface brief` | Actual interface map recorded | Not run |
| SSH state | `show ip ssh` | SSH enabled; version 2 | Not run |
| VTY policy | `show running-config \\| section line vty` | SSH only, timeout, approved ACL | Not run |
| ACL contents | `show access-lists` | Only approved admin source permitted | Not run |
| Routes | `show ip route` | Only intended lab routes present | Not run |
| Logging | `show logging` | Collector destination/state visible if configured | Not run |
| Configuration review | `show running-config` | No unexpected services or exposed secrets | Not run |

Before sharing evidence, remove usernames, secrets, keys, serial numbers, public addresses, and other sensitive identifiers.

## 5. Safe validation plan

1. Build R1 only inside the isolated CML topology; do not bridge the lab to a production or public network.
2. Keep the console session open while testing remote management.
3. From the designated admin workstation, verify SSH access.
4. From a non-admin lab endpoint, verify that VTY access is denied.
5. Verify Telnet is not accepted.
6. Confirm user/guest/server endpoints cannot reach the router management plane.
7. Confirm expected log messages reach the lab collector, if configured.
8. Record actual results, timestamps, image version, and sanitized evidence. Do not mark a test passed based on expected behavior alone.

## 6. Rollback and lockout prevention

- Keep console access available throughout the change.
- Save a sanitized pre-change configuration backup outside the public repository.
- Apply one small change at a time and verify after each change.
- Do not change management addressing, VTY ACLs, or authentication simultaneously.
- If remote access is lost, use the authorized lab console and restore the known-good configuration.
- Do not save an unverified configuration as the only startup configuration.

## 7. Completion gate

R1 management hardening remains **Pending** until the exact image and interface map are documented, the configuration is reviewed against that image, all positive and negative tests are run, rollback is demonstrated, and sanitized evidence is recorded.

No router configuration has been deployed or tested as part of preparing this worksheet.
