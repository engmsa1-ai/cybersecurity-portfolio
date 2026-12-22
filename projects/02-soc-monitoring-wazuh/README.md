# 02 — SOC Monitoring with Wazuh

**Status:** In progress — architecture and validation plan prepared; lab deployment pending  
**Focus:** Defensive security monitoring and alert triage

## Implementation starter asset

- [Illustrative local Wazuh rule](implementation/local_rules_example.xml)

## Objective
Build an isolated monitoring lab to learn log collection, alert review, endpoint visibility, and incident documentation using Wazuh.

## Architecture and validation documents
- [SOC lab architecture](design/soc-lab-architecture.md)
- [SOC validation plan](implementation/soc-validation-plan.md)

## Proposed components
- Wazuh server and dashboard
- Disposable test endpoints
- Synthetic or benign security events
- Documented analyst triage workflow

Use official Wazuh documentation for installation and supported configuration.

## Work packages
1. Record lab requirements and resource limits.
2. Deploy the monitoring platform in an isolated environment.
3. Enroll a test endpoint.
4. Confirm expected log ingestion and system health.
5. Generate benign test events.
6. Review alerts, record context, and classify priority.
7. Write a sample incident report using synthetic data.
8. Sanitize screenshots and exported evidence.

## Deliverables
- Lab topology
- Deployment notes and version list
- Log-source inventory
- Alert-triage checklist
- Sample incident report
- Sanitized screenshots

## Safety and privacy
Do not ingest personal, customer, or production logs. Do not publish raw exports containing identifiers or secrets.

## Evidence
Pending implementation. No detection performance or incident outcome is claimed yet.
