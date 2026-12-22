# GitHub repository administration hardening

Repository: `engmsa1-ai/cybersecurity-portfolio`  
Default branch: `main`  
Visibility: **Public — verified from GitHub repository metadata on 2026-12-23**

## Implemented in the repository

- Full-history secret-scan workflow: `.github/workflows/git-history-secret-scan.yml`.
- Checkout uses `fetch-depth: 0` to fetch complete branch/tag history.
- Gitleaks CLI runs from the versioned container `ghcr.io/gitleaks/gitleaks:v8.30.1`.
- The scan uses `git --log-opts=--all` to examine commits reachable from fetched refs, not only the latest push commit.
- Triggers: push, pull request, manual dispatch, and weekly scheduled scan.
- Workflow permissions are limited to `contents: read`.
- `.github/CODEOWNERS` routes review ownership to the repository owner.
- Markdown, XML, and static defensive artifact checks run in a separate quality workflow.

## Public repository handling

The owner has selected **Public** as the intended final visibility, and GitHub metadata confirms that the repository is currently public.

Because source and history are publicly readable:
- Do not commit credentials, API tokens, private keys, customer information, personal data, internal IP plans, confidential vendor documents, or unredacted security findings.
- Use synthetic data and documentation-only address ranges in examples.
- Review every change before pushing; the Gitleaks workflow is a detection control, not permission to publish sensitive material.
- If a real credential is exposed, revoke or rotate it immediately. Removing it from the latest file alone does not make the credential safe.
- Consider whether public disclosure of a vulnerability or operational detail could create risk before publishing it.

## Confirmed scan evidence

The corrected full-history Gitleaks workflow completed successfully on reviewed commit `71b9bc0f4010782c5c704faa0261de3efcb56cb6`.

- Run #31: [Full Git history secret scan](https://github.com/engmsa1-ai/cybersecurity-portfolio/actions/runs/51198821835).
- Result: **124 commits scanned; no leaks found**.
- This result covers commits reachable from refs fetched for that run. It does not cover deleted/unreachable Git objects, other repositories, external systems, or credentials exposed elsewhere.

The repository quality workflow also passed on that commit:
- Run #102: [Repository quality](https://github.com/engmsa1-ai/cybersecurity-portfolio/actions/runs/51198821873).
- Markdown lint, XML well-formedness, and static defensive portfolio validation: **Passed**.

## Required GitHub web settings

These controls must be enabled or reviewed in repository Settings by an account with administration permission. They have not yet been verified through an authorized settings read.

### 1. Branch protection for `main`

Open **Settings → Rules → Rulesets** (or **Branches → Add branch protection rule**, depending on plan).

Recommended controls:
- Require a pull request before merging.
- Require at least one approving review where a separate reviewer is available.
- Dismiss stale approvals when new commits are pushed.
- Require conversation resolution before merging.
- Require the repository-quality and full-history secret-scan status checks before merging, once selected and verified.
- Require branches to be up to date where practical.
- Block force pushes and branch deletion.
- Avoid bypass permissions except for a documented recovery need.

### 2. Secret protection and dependency security

Open **Settings → Security → Code security and analysis**.

Enable or review, where available for the account and repository:
- Secret scanning.
- Push protection.
- Secret scanning validity checks.
- Dependabot alerts.
- Dependabot security updates.
- Dependency graph.

Record unavailable controls as unavailable rather than enabled.

### 3. Actions security

Open **Settings → Actions → General**.

Recommended:
- Restrict actions to reviewed and explicitly approved actions where practical.
- Require third-party actions to be pinned to full-length commit SHAs.
- Set workflow permissions to read repository contents by default.
- Disable Actions from creating or approving pull requests unless a documented workflow needs it.
- Use the safest available approval settings for fork pull requests.

### 4. Repository access and merge controls

- Keep visibility **Public**, as selected by the repository owner.
- Review collaborators and outside collaborators; remove unneeded access.
- Require two-factor authentication for anyone with access where enforceable.
- Prefer squash merging if it fits the team's workflow.
- Enable automatic deletion of head branches after merge.
- Use signed commits as a team policy where contributors can support them.

## Verification record

Do not mark any setting complete until GitHub Settings UI or an authorized API read confirms it.

| Control | Status |
|---|---|
| Public repository visibility | Confirmed by GitHub repository metadata |
| Corrected full-history Gitleaks workflow | Implemented and passed on reviewed commit |
| Latest reachable-history scan | Passed; 124 commits scanned; no leaks found |
| Repository quality workflow | Passed: Markdown, XML, and static portfolio checks |
| Branch protection / ruleset | Not verified |
| Secret scanning / push protection | Not verified |
| Dependabot alerts / updates | Not verified; configuration alone does not prove alerts are enabled |
| Actions policy | Not verified |
| Collaborator / 2FA review | Not performed |

## Incident response for a detected secret

1. Treat any finding as exposed until confirmed false positive.
2. Revoke or rotate the affected credential at its issuing service.
3. Review audit logs and access history for misuse.
4. Remove the secret from active files and replace it with a secure secret reference.
5. Coordinate any history rewrite with repository users; do not rewrite shared history without an approved recovery plan.
6. Re-run the complete-history scan after remediation.

A clean scan does not prove that a credential was never exposed elsewhere, and repository automation is not an independent security certification.
