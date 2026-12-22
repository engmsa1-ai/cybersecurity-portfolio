# Network Device Hardening Baseline

**Status:** Recommended control checklist — not applied  
**Scope:** Devices owned by the lab operator or explicitly authorized for configuration.

## Identity and administration

- [ ] Use named administrator accounts; avoid shared accounts.
- [ ] Apply unique, strong credentials and store them in an approved password manager.
- [ ] Restrict management access to the management zone and designated admin workstation.
- [ ] Prefer encrypted management protocols supported by the platform.
- [ ] Disable unused management services and insecure legacy protocols.
- [ ] Apply role-based access and least privilege where supported.
- [ ] Review administrative accounts periodically.

## Network-plane protections

- [ ] Use explicit VLAN membership for access ports.
- [ ] Restrict trunks to the VLANs actually required.
- [ ] Disable unused switch ports or place them in an isolated unused VLAN.
- [ ] Document and review native VLAN settings where applicable.
- [ ] Apply documented, least-privilege inter-zone policies.
- [ ] Avoid broad permit rules and undocumented exceptions.
- [ ] Review Layer 2 protections supported by the specific platform.

## Operations and monitoring

- [ ] Synchronize device clocks with an approved lab time source.
- [ ] Forward relevant logs to the monitoring collector.
- [ ] Set appropriate log severity and retention for the lab.
- [ ] Back up sanitized configurations after approved changes.
- [ ] Maintain a change log and rollback procedure.
- [ ] Track software versions and vendor security advisories.
- [ ] Review configuration drift and access policy periodically.

## Evidence checklist

For each completed control, record:
- Device role and model (do not publish serial numbers).
- Software version.
- Control description and reason.
- Review date and reviewer role.
- Sanitized evidence filename.
- Exceptions and remediation owner.

## Safety and deployment note

This is a platform-neutral baseline, not a command script. Validate each control against the official documentation for the exact device and software release. Test changes only in an isolated lab with recovery access. Do not paste generic settings into production equipment.
