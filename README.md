## Release candidate packaging

The `.github/workflows/release-candidate.yml` workflow builds the Rust workspace, runs Rust-native production and public-portal configuration validators, audits the Rust and transitional portal dependency trees, builds the Rust API container, and packages the binaries, Cargo lockfile, CycloneDX SBOMs, and checksums into a release-candidate bundle on pull requests, manual dispatch, or a `v*` tag. It does not deploy or publish the image. The OIDC values remain placeholders until deployment administrators configure the identity provider. Follow [deployment readiness gates](docs/DEPLOYMENT-READINESS-GATES.md) and verify the artifact in staging before production promotion.

### Report export and publication safety

The API now provides authenticated, on-demand PDF exports for authorized report viewers. Exports are generated in memory and audited; they are not digitally signed or archived. A licensed Unicode font can be configured server-side with `PDF_FONT_PATH`, but complex-script/RTL shaping must be validated before Persian PDF output is considered customer-ready. Report publication fails closed with `503 REPORT_ARCHIVE_NOT_CONFIGURED` until immutable snapshot generation and private archive storage are implemented. See [deployment readiness gates](docs/DEPLOYMENT-READINESS-GATES.md).

راهنمای فارسی استفاده و پیکربندی پورتال: [راهنمای کاربری پورتال Global Line](docs/PORTAL-USER-GUIDE-FA.md).

## Enterprise assessment web portal

A Persian RTL OIDC/PKCE web portal is available in [portal/](portal/README.md). It includes tenant selection and read-oriented engagement, findings, control, evidence metadata, report, and audit views. Configure the public OIDC and API values before use. The portal build is CI-validated but not deployed; file transfer and immutable PDF generation remain gated on production storage and report services.

## Rust portal migration gate

The [Rust Portal Feature Parity Gate](docs/RUST-PORTAL-PARITY-GATE.md) tracks the remaining feature, security, accessibility, browser-test, and staging requirements. The legacy JavaScript/Vite portal must remain until all applicable cutover gates pass.

## Production deployment readiness

The release gates, external prerequisites, and deployment procedure are documented in [Deployment Readiness and Release Gates](docs/DEPLOYMENT-READINESS-GATES.md). Passing CI does not mean the service is deployed or certified.

## Backend container and deployment preparation

A non-root multi-stage Docker build and CI image-build check have been added. This prepares a repeatable artifact but does not deploy it. Production credentials, OIDC configuration, managed database, private evidence storage, malware scanning, and an approved hosting environment remain external deployment gates.

## Evidence metadata and quarantine lifecycle

The API can register tenant-scoped evidence metadata, enforce engagement and control-assessment ownership, apply filename/media-type/size allowlists, and record a quarantine-first state. Migration 002 adds upload and malware-scan lifecycle fields. The API intentionally issues no upload URL and does not claim a file was stored: private object storage, upload authorization, malware scanning, and release after a clean scan must be configured before file transfer is enabled.

## Control assessment workflow API

Control assessments can now be listed and created within an engagement. The API checks that optional scope items belong to that engagement and are in scope. Review decisions are restricted to reviewers and tenant administrators, and an assessor cannot review their own assessment. These endpoints are implemented in the Rust workspace; production readiness still depends on full authorization tests and operational controls.

## Tenant administration and audit API

The backend includes tenant-administrator member listing and role/status changes, with protection against demoting or suspending the last active tenant administrator. It also exposes tenant-scoped audit-event reads to administrators and reviewers. Member management applies to existing provisioned accounts; automated invitations and account provisioning are not implemented. Audit coverage is selective and is not yet a complete immutable audit service.

## Assessment report review workflow

The backend now contains report workflow records and state transitions for draft creation, submission for review, independent approval, and tenant-administrator publication. The approval route enforces separation of duties so the report creator cannot approve their own report. This is workflow metadata only: PDF rendering, report-content snapshots, secure evidence attachments, and delivery are not yet implemented. The report routes are covered by the Rust workspace CI and PostgreSQL RLS validation gates.

## Security findings and remediation API

The backend now includes tenant-scoped read/create routes for security findings and remediation actions. Both use OIDC-authenticated principals, active tenant membership checks, transaction-local RLS context, role checks for creation, parameterized SQL, and audit-event insertion. These are initial endpoints only; evidence upload, workflow updates, and report approvals remain future work. Rust workspace unit tests and PostgreSQL integration checks validate the implemented routes and data access; they do not replace independent production authorization and security review.

## Backend API — tenant-scoped foundation

The backend scaffold now includes OIDC token verification, PostgreSQL-backed current-user lookup, transaction-local user/tenant context, tenant-scoped engagement listing and creation, role checks, and audit-event insertion. The SQL migration includes a membership bootstrap RLS policy so the authenticated user's own active memberships can be resolved before a tenant context is selected.

The Rust workspace is compiled and tested in repository CI, and PostgreSQL migrations are exercised against a disposable database. These checks do not prove production runtime isolation or complete authorization coverage. See [Rust backend implementation notes](backend-rust/README.md) and [the migration](database/migrations/001_initial_schema.sql).

## Backend API foundation — initial scaffold

The canonical backend is the Rust/Axum workspace in [backend-rust](backend-rust/README.md), with OIDC verification, PostgreSQL connection pooling, health endpoints, and tenant-scoped API foundations. CI validates the Rust workspace and PostgreSQL migrations. The transitional browser portal still uses JavaScript and Vite; it has no TypeScript compiler dependency. It is not deployed, and these checks do not establish production authorization completeness. Review the backend README for security limitations and required release gates.

## API contract and authorization baseline — draft

The [OpenAPI v1 contract](api/openapi-v1.yaml) defines the proposed HTTP interface. The [server-side role and permission matrix](docs/ROLE-PERMISSION-MATRIX.md) defines deny-by-default access expectations, and the [API security test plan](docs/API-SECURITY-TEST-PLAN.md) records tenant-isolation, role, evidence, report, and audit negative tests. These are specifications and test cases only; no API service has been deployed or runtime-tested.

## PostgreSQL implementation — draft

The [tenant-aware PostgreSQL schema](database/migrations/001_initial_schema.sql), [implementation plan](docs/POSTGRESQL-IMPLEMENTATION-PLAN.md), and [database security checklist](docs/DATABASE-SECURITY-REVIEW-CHECKLIST.md) describe the data layer. CI applies migrations to a disposable PostgreSQL instance and exercises tenant row-level security. No managed production database has been provisioned; review, complete authorization tests, backup/restore validation, and production TLS configuration remain mandatory before deployment.

## Enterprise assessment platform — design phase

The next product-design stage is documented in the [platform architecture blueprint](docs/ENTERPRISE-ASSESSMENT-PLATFORM-ARCHITECTURE.md), [logical data model](docs/ENTERPRISE-ASSESSMENT-DATA-MODEL.md), and [draft API contract](docs/ENTERPRISE-ASSESSMENT-API-CONTRACT-DRAFT.md). These documents define tenant isolation, roles, assessment workflow, evidence lifecycle, reporting, and release gates. They are design specifications only; no production backend, database, authentication, or evidence store has been deployed.

## Security control assessment dashboard

Open the [Security Control Assessment Dashboard](docs/security-control-assessment-dashboard.html) for a local-only interactive demo with synthetic control records, maturity and evidence-confidence scoring, status filtering, CSV export, and print-to-PDF. It has no server, authentication, database, or automatic persistence. Do not enter confidential information.

## Cybersecurity control assessment

Use the [control assessment guide](docs/CONTROL-ASSESSMENT-MODULE-GUIDE.md) and [control matrix](docs/control-assessment-matrix.csv) to assess control design and implementation maturity separately from evidence confidence. The matrix schema is checked automatically; all sample entries are illustrative.

## Assessment evidence management

Use the [assessment evidence register guide](docs/ASSESSMENT-EVIDENCE-REGISTER-GUIDE.md) and [CSV template](docs/assessment-evidence-register-template.csv) to track provenance, review, redaction, verification status, limitations, and retention. The schema is checked in CI; no real evidence is included.

## Interactive risk assessment prototype

Open the [Cybersecurity Assessment Portal](docs/cybersecurity-assessment-portal.html) for a local-only demonstration with fictional sample records, risk scoring, a heatmap, CSV export, and print view. It has no server, authentication, database, or live integrations; do not enter confidential information.

# Cybersecurity & Network Engineering Portfolio

**Focus:** Cisco networking · Enterprise infrastructure · Defensive cybersecurity · Secure software engineering

This repository presents a structured collection of defensive security designs, isolated lab plans, validation checklists, and technical reports. It emphasizes clear engineering methods and evidence-based work.

> **Evidence and accuracy:** Design documents and templates are not proof of deployment. A project is marked Validated or Completed only after tests have been performed and genuine, sanitized evidence has been reviewed. No customer or production environment is represented here.

## Portfolio overview

| Project | Focus | Current status |
|---|---|---|
| [01 — Enterprise Network Security](projects/01-enterprise-network-security/README.md) | Segmentation, trust boundaries, management-plane hardening | In progress — design ready; lab validation pending |
| [02 — SOC Monitoring with Wazuh](projects/02-soc-monitoring-wazuh/README.md) | Defensive log collection, alert review, incident documentation | In progress — architecture ready; deployment pending |
| [03 — Endpoint Security](projects/03-endpoint-security/README.md) | Endpoint protection baselines and defensive monitoring | In progress — baseline ready; lab validation pending |
| [04 — Cloud Security](projects/04-cloud-security/README.md) | Identity, least privilege, logging, encryption, configuration review | In progress — architecture ready; cloud review pending |
| [05 — Secure Software Engineering](projects/05-secure-software-engineering/README.md) | Threat modeling, secure SDLC, dependency hygiene | In progress — templates ready; sample app pending |

## Current delivery dashboard

Open the [interactive portfolio dashboard](docs/portfolio-dashboard.html) for a consolidated view of all five work packages, documented deliverables, and open evidence gates. The dashboard is documentation-only and does not represent live monitoring.

See the [Executive Portfolio Overview](docs/PORTFOLIO-EXECUTIVE-OVERVIEW.md) for the consolidated five-project status, latest CI evidence, limitations, and next delivery priorities. The [GitHub repository governance review](docs/GITHUB-REPOSITORY-GOVERNANCE-REVIEW.md) records verified settings, inaccessible controls, and recommended protections. See the [portfolio delivery status](docs/PORTFOLIO-DELIVERY-STATUS.md) for the current state of all five project work packages. The [preliminary repository security review](docs/SECURITY-REVIEW-STATUS.md) records the checks performed, open risks, and evidence gates required before any security-approval claim. Each project now has a consolidated [PROJECT-PACK.md](projects/01-enterprise-network-security/PROJECT-PACK.md) or corresponding file in its project folder. These packs define architecture, build sequence, validation cases, evidence requirements, and completion gates. They do not claim unperformed tests.

## Risk assessment framework

Use the [Cybersecurity Risk Assessment Framework](docs/risk-assessment-framework.md) with the [blank risk register template](docs/risk-register-template.csv). A [synthetic example register](docs/synthetic-risk-register-example.json) and offline validator demonstrate scoring arithmetic only; they are not a real organizational assessment.

## Start here

1. Read the [portfolio roadmap](docs/portfolio-roadmap.md).
2. Review the [architecture and evidence standard](docs/architecture-and-evidence-standard.md).
3. Use the [report template](docs/report-template.md).
4. Review the [release checklist](docs/portfolio-release-checklist.md).
5. Follow the [repository operations and security baseline](docs/repository-operations.md).
6. Use the [evidence register template](docs/evidence-register-template.md) for genuine lab results.
7. Open each project README for its scope, artifacts, and evidence status.

## Featured project: Enterprise Network Security

The first project contains a design and documentation package:

- [Enterprise network design and VLAN plan](projects/01-enterprise-network-security/design/enterprise-network-security-lab-design.md)
- [Topology and trust boundaries](projects/01-enterprise-network-security/design/network-topology-and-data-flows.md)
- [Implementation worksheet and validation plan](projects/01-enterprise-network-security/implementation/implementation-and-test-pack.md)
- [Device hardening baseline](projects/01-enterprise-network-security/implementation/device-hardening-baseline.md)
- [Validation report template](projects/01-enterprise-network-security/reports/validation-report-template.md)

**Current limitation:** No Cisco device or simulator has been configured or tested in this repository.

## Repository structure

```text
cybersecurity-portfolio/
├── README.md
├── .gitignore
├── .github/
│   ├── ISSUE_TEMPLATE/
│   ├── dependabot.yml
│   ├── PULL_REQUEST_TEMPLATE.md
│   └── workflows/
├── SECURITY.md
├── CONTRIBUTING.md
├── SUPPORT.md
├── docs/
│   ├── architecture-and-evidence-standard.md
│   ├── portfolio-roadmap.md
│   ├── portfolio-release-checklist.md
│   ├── repository-operations.md
│   ├── evidence-register-template.md
│   └── report-template.md
└── projects/
    ├── 01-enterprise-network-security/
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
- Do not claim a certification, deployment, test result, or credential without verifiable evidence.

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
- [Repository operations and security baseline](docs/repository-operations.md)
- [Evidence register template](docs/evidence-register-template.md)

## Project profile

This repository is maintained under the GitHub account [@engmsa1-ai](https://github.com/engmsa1-ai).

## License and reuse

No open-source license has been selected. Unless a license is added, do not assume repository content may be reused, redistributed, or modified. Contact the repository owner for permission.
