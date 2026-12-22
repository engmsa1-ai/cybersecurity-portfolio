# Technical Assessment — Five Defensive Cybersecurity Projects

**Repository:** `engmsa1-ai/cybersecurity-portfolio`  
**Assessment date:** 2026-12-23  
**Assessment type:** Read-only static review of repository artifacts and automated CI checks  
**Overall disposition:** **Static checks passed; hands-on lab validation remains pending.**

## Executive summary

The five project packs were reviewed against their stated defensive objectives. A static validator was added at `tools/validate_portfolio.py` and wired into the repository quality workflow. The successful CI run confirms the tested repository assertions, Markdown lint, and XML well-formedness checks. A separate Gitleaks run scanned 107 commits across fetched refs and reported no leaks.

These results do not establish that a live network, SOC, endpoint, cloud tenant, or application is secure. No lab was deployed, no production or third-party system was contacted, and the PowerShell audit script was not executed.

## Project-by-project results

| Project | Static review result | Open validation |
|---|---|---|
| 1. Enterprise Network Security | Sample includes five VLAN identifiers, reserved documentation ranges, SSH-only VTY access, and an admin-source ACL; no inline IOS password statements or Telnet VTY setting detected. | IOS syntax/platform validation, switchport/trunk validation, inter-VLAN policy enforcement, and allow/deny tests in isolated Cisco CML remain pending. |
| 2. SOC Monitoring — Wazuh | XML is well-formed; one numeric-ID rule, valid 0–15 level, and the documented Windows event field/value are present. | Confirm installed Wazuh version, decoder/field mapping, rule loading, and actual benign event alert in an isolated lab. XML parsing is not Wazuh semantic validation. |
| 3. Endpoint Security | Audit script uses read-oriented system queries; static checks found no obvious state-changing PowerShell cmdlets or dynamic execution/download indicators. Global error suppression was removed so query errors remain visible. | Run PowerShell parser/static analysis and review output on a disposable owned endpoint. The script has not been executed. |
| 4. Cloud Security | Review template covers identity, access, exposure, encryption, logging, backup, budget, secrets, and cleanup. | No cloud tenant/account was assessed. Complete only in a dedicated test tenant with explicit authorization and budget controls. |
| 5. Secure Software Engineering | Checklist includes synthetic data, server-side authorization, input validation, parameterized queries, secret handling, dependency review, and safe error handling. | No application source was supplied or tested. Unit, authorization, dependency, and runtime checks remain pending. |

## CI evidence

- Markdown lint: **Passed**.
- XML well-formedness: **Passed** for the repository XML example.
- Static defensive portfolio validator: **Passed**.
- Gitleaks full reachable-history scan: **Passed — 107 commits scanned; no leaks found**.
- Workflow token permissions observed: `contents: read`.

Workflow evidence:
- [Repository quality run](https://github.com/engmsa1-ai/cybersecurity-portfolio/actions/runs/51191107981)
- [Gitleaks history scan](https://github.com/engmsa1-ai/cybersecurity-portfolio/actions/runs/51191108051)

## Findings and next actions

### NET-01 — Network isolation is not yet demonstrated
**Priority:** High  
The IOS sample is explicitly a teaching skeleton. It restricts router VTY management access, but it does not itself implement the full user/server/guest/management inter-zone policy matrix. A detailed default-deny policy matrix, explicit lab-only service assumptions, management-plane controls, ten validation cases, and rollback criteria are documented in `projects/01-enterprise-network-security/implementation/inter-zone-policy-and-test-plan.md`. A logical Cisco CML topology, node inventory, VLAN/address plan, link register, and safe build order are documented in `projects/01-enterprise-network-security/implementation/cml-isolated-reference-topology.md`. A device configuration workbook provides switch, router, and firewall worksheets; read-only verification evidence requirements; and change/rollback controls in `projects/01-enterprise-network-security/implementation/device-configuration-workbook.md`. An illustrative IOSvL2 VLAN/access/trunk template with explicit interface placeholders is available at `projects/01-enterprise-network-security/implementation/iosvl2-switch-vlan-template.txt`. An R1 management-plane worksheet covering SSH-only VTY access, admin-source restrictions, logging, read-only checks, and rollback is available at `projects/01-enterprise-network-security/implementation/r1-router-management-baseline.md`. Neither artifact has been parsed or validated against a specific IOS image.

These additions advance the design and preparation only. Exact CML node templates, licensed image versions, interface IDs, and firewall capabilities must be confirmed before device-specific configuration. No CML nodes have been created, no device configuration has been deployed, and no runtime tests have been run. Stateless ACL filtering must not be represented as equivalent to stateful firewall enforcement.

### SOC-01 — Wazuh rule runtime compatibility is unverified
**Priority:** Medium  
The XML parser confirms syntax well-formedness only. Confirm the rule against the exact Wazuh release and the actual Windows event decoder before claiming detection.

### EP-01 — Endpoint audit requires parser and runtime validation
**Priority:** Medium  
The script is intended to be read-only and now leaves query errors visible. Confirm PowerShell syntax and expected permissions on a disposable endpoint before relying on its output.

### CLOUD-01 — No cloud evidence exists
**Priority:** High before any cloud-security completion claim  
The current cloud content is a checklist only. No cloud configuration or account has been assessed.

### SWE-01 — No application has been tested
**Priority:** High before any secure-software completion claim  
The current secure-software content is a checklist only. There is no application code or runtime test evidence in this project.

## Acceptance criteria

A project may be marked **Validated for the documented test scope** only after:
1. The isolated test environment and exact component versions are recorded.
2. The applicable functional/security checks are executed.
3. Sanitized evidence is attached.
4. Findings are remediated or explicitly accepted with rationale.
5. Retests are recorded.

**Final status:** The repository's static checks are passing. All five projects remain **implementation / hands-on validation pending**. No penetration test, independent audit, or security certification has been performed.
