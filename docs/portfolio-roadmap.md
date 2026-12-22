# Portfolio Implementation Roadmap

## Objective

Build a verifiable defensive cybersecurity portfolio covering enterprise networking, security monitoring, endpoint controls, cloud security, and secure software engineering.

## Phase 1 — Repository foundation

- [x] Establish repository overview and five project briefs.
- [x] Establish evidence, safety, and data-handling rules.
- [x] Add report and release-checklist templates.
- [x] Add Markdown quality workflow and Dependabot configuration.
- [ ] Review repository visibility and public-release privacy settings.
- [ ] Confirm whether an open-source license is desired.

## Phase 2 — Enterprise network security

- [x] Document illustrative lab topology and asset inventory.
- [x] Define VLAN and trust-zone boundaries.
- [x] Create least-privilege inter-zone access matrix.
- [x] Document secure administrative access and device hardening.
- [x] Prepare a platform-neutral lab execution workbook with isolation gates, staged implementation, rollback, and evidence handling.
- [ ] Select and document the actual simulator or owned lab equipment.
- [ ] Validate permitted and denied flows in an isolated lab.
- [ ] Publish sanitized diagrams and genuine test evidence.

## Phase 3 — SOC monitoring

- [x] Document isolated Wazuh lab architecture.
- [x] Prepare benign event validation plan.
- [ ] Deploy Wazuh using official guidance.
- [ ] Connect disposable test endpoints.
- [ ] Generate benign test events and review alerts.
- [ ] Publish sanitized screenshots and a sample incident report.

## Phase 4 — Endpoint security

- [x] Document endpoint control baseline.
- [x] Prepare a benign validation plan.
- [ ] Configure a disposable endpoint lab.
- [ ] Verify update, protection, firewall, identity, and recovery controls.
- [ ] Publish sanitized evidence and findings.

## Phase 5 — Cloud security

- [x] Document cloud reference architecture and identity principles.
- [x] Prepare configuration review checklist.
- [ ] Create a budget-controlled test environment.
- [ ] Review identity, network exposure, encryption, logging, and backup controls.
- [ ] Document findings and remediation priorities.

## Phase 6 — Secure software engineering

- [x] Prepare threat-model template.
- [x] Prepare secure-SDLC checklist.
- [ ] Select or create an owned sample application.
- [ ] Add appropriate static analysis and dependency checks.
- [ ] Run local tests and document remediation.
- [ ] Publish sanitized results.

## Phase 7 — Repository governance and release readiness

- [x] Document repository maintenance and recommended security settings.
- [x] Add structured documentation and lab-evidence issue forms.
- [x] Add a reusable evidence register template.
- [x] Confirm Markdown quality workflow passes.
- [ ] Verify branch protection and required status checks in GitHub settings.
- [ ] Review secret scanning, push protection, Dependabot alerts, and private reporting settings.
- [ ] Complete a full Git-history privacy review before any public release.
- [ ] Decide whether to add an open-source license.

## Definition of done

A project is complete only when it includes scope and authorization, architecture, environment/version details, reproducible defensive tests, genuine evidence, findings, limitations, and a sanitization review.

## Status vocabulary

- **Planned:** Brief exists; work has not started.
- **In progress:** Design or implementation work is underway.
- **Implemented:** Configured in the stated lab; validation may still be pending.
- **Validated:** Relevant tests were run and evidence was reviewed.
- **Completed:** Scope, implementation, tests, evidence, findings, and limitations are documented.
