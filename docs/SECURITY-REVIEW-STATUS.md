# Preliminary Repository Security Review

**Repository:** `engmsa1-ai/cybersecurity-portfolio`  
**Review type:** Documentation and repository-configuration review  
**Review date:** 2026-12-23  
**Reviewed revision:** `e5bdbf5bced5260716b8125a2673b483e719d3ec`  
**Disposition:** **Not security-certified. Remediation and hands-on validation remain open.**

## 1. Executive result

A limited read-only review of the repository's visible documentation, selected implementation examples, ignore rules, Dependabot configuration, security policy, and Markdown quality workflow was completed.

The Markdown quality workflow completed successfully on the reviewed revision. Its workflow grants `contents: read`, which is an appropriate least-privilege permission for the lint job.

This is not a penetration test, source-code security audit, cloud configuration assessment, endpoint assessment, Cisco configuration review, or independent certification. No lab systems were deployed or tested. No claim is made that the repository is free of secrets or vulnerabilities.

## 2. Review coverage

| Area | Evidence inspected | Result |
|---|---|---|
| Documentation accuracy | Root README, delivery dashboard, five project packs | Design and pending-test states are clearly distinguished |
| GitHub Actions permissions | `.github/workflows/markdown-quality.yml` | `contents: read` observed |
| CI execution | Markdown quality run #63 | Passed |
| Secret-handling guidance | `.gitignore`, SECURITY.md, repository operations guide | Baseline guidance present |
| Dependency update configuration | `.github/dependabot.yml` | Weekly GitHub Actions updates configured |
| Cisco lab example | Sample IOS-style lab config | Explicitly labelled illustrative and lab-only |
| Wazuh example | Local rule XML | Explicitly labelled illustrative; version/decoder validation pending |
| Endpoint audit script | Read-only PowerShell script | Intended to query posture only; not executed |
| Cloud review template | Cloud review record | No cloud account assessed |
| Secure software checklist | Local verification checklist | No application security tests executed |

## 3. Findings and required actions

### R-01 — Workflow actions are referenced by version tags
**Priority:** Medium  
The Markdown workflow references third-party actions using version tags (`actions/checkout@v7` and `DavidAnson/markdownlint-cli2-action@v25`). Version tags are convenient but are not immutable references.

**Recommended action:** Verify the upstream release and pin each action to its full reviewed commit SHA. Use Dependabot to propose controlled updates and review the diff before merging.

### R-02 — Repository security settings are not verified
**Priority:** High before public release  
Branch protection/rulesets, required status checks, secret scanning, push protection, Dependabot alerts, private vulnerability reporting, and collaborator permissions have not been confirmed from repository settings.

**Recommended action:** Review and record each setting in GitHub. Require the Markdown workflow before merging to `main`; restrict force pushes; keep Actions permissions read-only unless a workflow has a documented need.

### R-03 — No historical secret scan has been evidenced
**Priority:** High before public release  
The `.gitignore` includes common secret and local-artifact patterns. An ignore file does not detect secrets and does not remove previously committed data. A full current-tree and Git-history secret scan has not been run in this review.

**Recommended action:** Run an approved secret scanner against the current tree and complete Git history. If any credential is found, revoke/rotate it first, then remove the exposed material from history using an approved process. Do not paste secrets into issues or reports.

### R-04 — Lab implementation and validation remain pending
**Priority:** High for operational completion  
The Cisco CML, Wazuh, endpoint, cloud, and secure software projects are design/documentation packs. Their validation matrices correctly remain `Not run`. No evidence was supplied showing that the lab nodes, agents, cloud controls, or application tests were executed.

**Recommended action:** Execute each project only in an isolated, owned test environment. Capture sanitized evidence and record platform versions, observed results, exceptions, remediation, and retest outcomes. Update the dashboard only from that evidence.

### R-05 — Software supply-chain and application checks are not yet present
**Priority:** Medium  
The inspected workflow performs Markdown linting only. It does not run secret scanning, dependency vulnerability checks, PowerShell static analysis, XML validation, unit tests, or an SBOM generation step.

**Recommended action:** Add narrowly scoped automated checks appropriate to the actual code and configuration assets. Review tool permissions and third-party actions before enabling them.

## 4. Required security acceptance gates

Do not mark this portfolio as security-approved until all applicable gates are complete:

1. Verify repository access, branch rules, required checks, and GitHub security features.
2. Complete current-tree and historical secret scanning; resolve any exposed credentials.
3. Pin third-party workflow actions to reviewed immutable commit SHAs.
4. Validate configuration examples against the exact lab platform/version.
5. Execute all five projects in isolated test environments.
6. Run the relevant benign functional and security checks; preserve sanitized evidence.
7. Record findings, remediation, accepted residual risks, and retest results.
8. Obtain a separate qualified human review for any external assurance or formal certification claim.

## 5. Current security disposition

- Repository Markdown CI: **Pass**
- Workflow permission review: **Pass for the inspected lint job**
- Documentation evidence discipline: **Pass**
- Immutable workflow action pinning: **Open**
- GitHub repository security settings: **Unverified**
- Current and historical secret scan: **Not run**
- Cisco CML validation: **Not run**
- Wazuh deployment and detection validation: **Not run**
- Endpoint baseline validation: **Not run**
- Cloud security review: **Not run**
- Secure software verification: **Not run**
- Independent security certification: **Not performed**

**Final decision:** This repository has passed a narrow documentation CI check and received a preliminary configuration review. It is **not security-certified and must not be presented as fully operational or independently security-approved** until the open gates are completed.
