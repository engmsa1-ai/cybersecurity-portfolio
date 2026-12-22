# Preliminary Repository Security Review

**Repository:** `engmsa1-ai/cybersecurity-portfolio`  
**Review type:** Documentation, workflow, and repository-configuration review  
**Review date:** 2026-12-23  
**Latest secret-scan workflow correction:** `b820389f3ed37ee93f4176a1dc7ad1fc14413b51`  
**Disposition:** **Not security-certified. Hands-on validation and administrative settings verification remain open.**

## 1. Executive result

A limited read-only review of visible repository documentation, selected implementation examples, ignore rules, Dependabot configuration, security policy, and GitHub Actions workflows was completed.

The Markdown quality workflow passed after both third-party actions were pinned to immutable commit SHAs. The workflow also runs a Python standard-library XML parser against repository XML files. This checks XML well-formedness only; it does not validate Wazuh rule semantics, schemas, decoder compatibility, or runtime behavior.

A Gitleaks workflow was added. The first implementation's successful run logged `--log-opts=-1` and scanned **one commit only**. It was therefore not a full-history result. That implementation has been corrected: the current workflow checks out complete history and runs Gitleaks CLI with `--log-opts=--all` across fetched refs. The corrected run is pending; no full-history finding result is claimed yet.

The workflow permissions for the corrected secret scanner are `contents: read`. The repository-quality workflow also uses read-only contents permission.

This is not a penetration test, application source-code audit, cloud configuration assessment, endpoint assessment, Cisco configuration review, or independent certification. No lab systems were deployed or tested.

## 2. Review coverage

| Area | Evidence inspected | Result |
|---|---|---|
| Documentation accuracy | Root README, delivery dashboard, five project packs | Design and pending-test states are distinguished |
| Repository-quality workflow | Markdown lint and XML parser | Earlier CI runs passed |
| Workflow action pinning | Upstream Git references for quality workflow actions | Full commit SHAs applied |
| Secret scan workflow | Gitleaks workflow and run logs | Corrected all-ref scan committed; first corrected run pending |
| Initial Gitleaks run | Run #3 job logs | One commit scanned; not evidence of full-history coverage |
| Secret-handling guidance | `.gitignore`, SECURITY.md, repository operations guide | Baseline guidance present |
| Dependency update configuration | `.github/dependabot.yml` | Weekly GitHub Actions updates configured; alerts not verified |
| Cisco lab example | Sample IOS-style lab config | Illustrative and lab-only |
| Wazuh example | Local rule XML | Illustrative; version/decoder validation pending |
| Endpoint audit script | Read-only PowerShell script | Not executed |
| Cloud review template | Cloud review record | No cloud account assessed |
| Secure software checklist | Local verification checklist | No application tested |

## 3. Findings and required actions

### R-01 — Workflow action pinning
**Status:** Applied for inspected quality workflow  
The workflow pins:
- `actions/checkout` to `3d3c42e5aac5ba805825da76410c181273ba90b1`
- `DavidAnson/markdownlint-cli2-action` to `3ce8f712b5d8f31acd8e201be6d97e3d2bb23eb7`

Pinning reduces the risk of a tag being moved, but does not replace source review or controlled updates.

### R-02 — Repository security settings are not verified
**Priority:** High before public release  
Branch protection/rulesets, required status checks, secret scanning, push protection, Dependabot alerts, and collaborator permissions have not been confirmed from repository settings.

**Recommended action:** Review and record each setting in GitHub. Require quality and corrected secret-scan workflows before merging to `main`; block force pushes.

### R-03 — Full-history secret scan: corrected workflow awaiting result
**Priority:** High before public release  
The initial Gitleaks action run succeeded but its logs show `--log-opts=-1` and one commit scanned. It must not be represented as a complete history scan.

The workflow has now been replaced with a direct Gitleaks CLI scan using `--log-opts=--all`, with complete history fetched by checkout. The corrected run is pending. Do not claim a clean full-history scan until that run succeeds and its log confirms the intended scan scope.

If a credential is found, revoke/rotate it first. Then remove exposed material from active content and coordinate any history rewrite through an approved recovery process. Do not paste secrets into issues or reports.

### R-04 — Lab implementation and validation remain pending
**Priority:** High for operational completion  
Cisco CML, Wazuh, endpoint, cloud, and secure software projects are design/documentation packs. Their validation matrices remain `Not run`. No evidence shows that lab nodes, agents, cloud controls, or application tests were executed.

**Recommended action:** Execute only in an isolated, owned test environment. Capture sanitized evidence and record versions, results, exceptions, remediation, and retest outcomes.

### R-05 — Software supply-chain and application checks remain incomplete
**Priority:** Medium  
The repository-quality workflow checks Markdown and XML well-formedness. It does not run dependency vulnerability checks, PowerShell static analysis, unit tests, or SBOM generation.

**Recommended action:** Add narrowly scoped automated checks appropriate to the actual code and configuration assets. Review tool permissions and third-party actions before enabling them.

## 4. Required security acceptance gates

Do not mark this portfolio as security-approved until all applicable gates are complete:

1. Verify repository access, branch rules, required checks, and GitHub security features.
2. Complete the corrected current and historical secret scan; resolve any exposed credentials.
3. Keep third-party workflow actions pinned to reviewed immutable commit SHAs.
4. Validate configuration examples against exact lab platform versions.
5. Execute all five projects in isolated test environments.
6. Run relevant benign functional/security checks and preserve sanitized evidence.
7. Record findings, remediation, accepted residual risks, and retest results.
8. Obtain a separate qualified human review for any external assurance or formal certification claim.

## 5. Current security disposition

- Markdown CI: **Passed in earlier runs**
- XML well-formedness CI: **Passed in earlier run**
- Quality workflow permissions: **Read-only contents permission observed**
- Quality workflow action pinning: **Applied**
- Initial Gitleaks run: **Passed, but only one commit scanned**
- Corrected all-ref Git-history scan: **Committed; run pending**
- GitHub repository security settings: **Unverified**
- Cisco CML validation: **Not run**
- Wazuh deployment and detection validation: **Not run**
- Endpoint baseline validation: **Not run**
- Cloud security review: **Not run**
- Secure software verification: **Not run**
- Independent security certification: **Not performed**

**Final decision:** Repository documentation and basic CI checks are in place. The corrected full-history scan has not yet produced a result, GitHub administrative settings remain unverified, and lab validation is pending. The portfolio is **not security-certified and must not be presented as fully operational or independently security-approved**.
