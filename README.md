# Mohammad Amin Salehi — Cybersecurity & Network Engineering Portfolio

**Focus:** Cisco networking · Enterprise infrastructure · Defensive cybersecurity · Secure software engineering

This repository is a structured portfolio of defensive security designs, isolated lab exercises, validation plans, and technical reports. Its purpose is to demonstrate clear engineering methods and evidence-based security work.

> **Evidence and accuracy:** Design documents and templates are not proof of deployment. A project is marked Validated or Completed only after its tests have been performed and genuine, sanitized evidence has been reviewed. No customer or production environment is represented here.

## Portfolio overview

| Project | Focus | Current status |
|---|---|---|
| [01 — Enterprise Network Security](projects/01-enterprise-network-security/README.md) | Network segmentation, trust boundaries, management-plane hardening, validation | **In progress — design package prepared; lab execution pending** |
| [02 — SOC Monitoring with Wazuh](projects/02-soc-monitoring-wazuh/README.md) | Defensive log collection, alert review, incident documentation | Planned |
| [03 — Endpoint Security](projects/03-endpoint-security/README.md) | Endpoint protection baselines and defensive monitoring | Planned |
| [04 — Cloud Security](projects/04-cloud-security/README.md) | Identity, least privilege, logging, encryption, configuration review | Planned |
| [05 — Secure Software Engineering](projects/05-secure-software-engineering/README.md) | Secure SDLC, dependency hygiene, code review | Planned |

## Start here

1. Read the [portfolio roadmap](docs/portfolio-roadmap.md).
2. Review the [architecture and evidence standard](docs/architecture-and-evidence-standard.md).
3. Explore the [report template](docs/report-template.md).
4. Check the [release checklist](docs/portfolio-release-checklist.md).
5. Open the individual project README for scope and deliverables.

## Featured project: Enterprise Network Security

The first project contains a complete design and documentation package:

- [Enterprise network design and VLAN plan](projects/01-enterprise-network-security/design/enterprise-network-security-lab-design.md)
- [Topology and trust boundaries](projects/01-enterprise-network-security/design/network-topology-and-data-flows.md)
- [Implementation worksheet and validation plan](projects/01-enterprise-network-security/implementation/implementation-and-test-pack.md)
- [Device hardening baseline](projects/01-enterprise-network-security/implementation/device-hardening-baseline.md)
- [Validation report template](projects/01-enterprise-network-security/reports/validation-report-template.md)

**Current limitation:** The design package is prepared, but no Cisco device or simulator has yet been configured or tested in this repository. The project remains In progress.

## Repository structure

```text
cybersecurity-portfolio/
├── README.md
├── .gitignore
├── SECURITY.md
├── CONTRIBUTING.md
├── SUPPORT.md
├── docs/
│   ├── architecture-and-evidence-standard.md
│   ├── portfolio-roadmap.md
│   ├── portfolio-release-checklist.md
│   └── report-template.md
└── projects/
    ├── 01-enterprise-network-security/
    │   ├── design/
    │   ├── implementation/
    │   └── reports/
    ├── 02-soc-monitoring-wazuh/
    ├── 03-endpoint-security/
    ├── 04-cloud-security/
    └── 05-secure-software-engineering/
```

## Engineering and safety principles

- Work only in isolated environments owned by the operator or explicitly authorized for testing.
- Focus on defensive architecture, secure configuration, monitoring, and benign validation.
- Use synthetic data and private example address ranges.
- Never commit passwords, API keys, tokens, private keys, customer data, or confidential configurations.
- Record platform versions, assumptions, test steps, observed results, and limitations.
- Do not claim a certification, deployment, test result, or professional credential without verifiable evidence.

## Project status definitions

- **Planned:** Scope and intended work are documented; implementation has not started.
- **In progress:** Design or implementation work is underway.
- **Implemented:** Configured in the stated lab; validation may still be pending.
- **Validated:** Relevant tests were run and evidence was reviewed.
- **Completed:** Scope, implementation, tests, evidence, findings, and limitations are documented.

## Policies

- [Security policy](SECURITY.md)
- [Contribution guidelines](CONTRIBUTING.md)
- [Support information](SUPPORT.md)
- [Portfolio release checklist](docs/portfolio-release-checklist.md)

## Professional links

- LinkedIn: [Mohammad Amin Salehi](https://www.linkedin.com/in/mohammad-amin-salehi/)
- GitHub: [@engmsa1-ai](https://github.com/engmsa1-ai)

## License and reuse

No open-source license has been selected for this repository. Unless a license is added, do not assume that repository content may be reused, redistributed, or modified. Contact the repository owner for permission.
