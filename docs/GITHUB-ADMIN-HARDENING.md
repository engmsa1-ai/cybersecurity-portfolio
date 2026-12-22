# GitHub repository administration hardening

Repository: `engmsa1-ai/cybersecurity-portfolio`
Default branch: `main`
Visibility: Private

## Implemented in the repository

- Full-history secret-scan workflow: `.github/workflows/git-history-secret-scan.yml`.
- Checkout uses `fetch-depth: 0` to fetch complete branch/tag history.
- Gitleaks CLI is invoked directly from the versioned container `ghcr.io/gitleaks/gitleaks:v8.30.1`.
- The scan uses `git --log-opts=--all` so it examines all commits reachable from fetched refs, not just the latest push commit.
- Triggers: push, pull request, manual dispatch, and weekly scheduled scan.
- Workflow permissions are limited to `contents: read`.
- `.github/CODEOWNERS` routes review ownership to the repository owner.
- Markdown/XML quality checks remain separate.

## Important scan-history correction

The first Gitleaks workflow used `gitleaks-action@v2`. Its successful push run logged `--log-opts=-1` and reported one commit scanned. That run did **not** establish that the complete repository history had been scanned. The workflow was replaced with a direct Gitleaks CLI invocation using `--log-opts=--all`.

The corrected workflow's first run must complete successfully before a full-history scan result can be recorded. A successful result means no matching findings in the Git objects/refs fetched for that run; it does not prove credentials were never exposed elsewhere or in refs not fetched.

## Required GitHub web settings

These controls must be enabled in the repository Settings UI by an account with repository administration permission. The connected GitHub integration cannot write these settings, and its read access to branch protection is restricted.

### 1. Branch protection for `main`

Open **Settings → Rules → Rulesets** (or **Branches → Add branch protection rule**, depending on plan) and apply to `main`.

Recommended controls:

- Require a pull request before merging.
- Require at least 1 approving review, where a separate reviewer is available.
- Dismiss stale approvals when new commits are pushed.
- Require conversation resolution before merging.
- Require status checks to pass before merging; select the repository-quality workflow and corrected full-history secret scan after each has completed successfully.
- Require branches to be up to date before merging, if practical.
- Block force pushes and branch deletion.
- Avoid bypass permissions except for a documented recovery need.

### 2. Secret protection

Open **Settings → Security → Code security and analysis**.

Enable, where available for this plan and private repository:

- Secret scanning.
- Push protection.
- Secret scanning validity checks.
- Dependabot alerts.
- Dependabot security updates.
- Dependency graph.

If a control is unavailable under the current plan, record it as unavailable rather than treating it as enabled.

### 3. Actions security

Open **Settings → Actions → General**.

Recommended:

- Restrict actions to GitHub-owned actions and explicitly approved actions, or allow only the reviewed actions used by this repository.
- Require actions to be pinned to full-length commit SHAs.
- Set workflow permissions to read repository contents by default.
- Disable GitHub Actions from creating or approving pull requests unless a documented workflow needs it.
- Keep fork pull request workflows on the safest available approval setting.

### 4. Repository access and merge controls

- Keep repository visibility Private.
- Review collaborators and outside collaborators; remove unneeded access.
- Require two-factor authentication for anyone with access, where enforceable.
- Prefer squash merging if it fits the team's workflow.
- Enable automatic deletion of head branches after merge.
- Use signed commits as a team policy where contributors can support them.

## Verification record

Do not mark any setting complete until GitHub Settings UI or an authorized API read confirms it.

| Control | Status |
|---|---|
| Corrected full-history Gitleaks workflow committed | Implemented; corrected run pending |
| Initial Gitleaks run | Passed but scanned only 1 commit; not a full-history result |
| Branch protection / ruleset | Not verified; integration read is restricted |
| Secret scanning / push protection | Not verified; requires Settings UI and plan availability |
| Dependabot alerts / updates | Not verified; configuration alone does not prove alerts are enabled |
| Actions policy | Not verified |
| Collaborator / 2FA review | Not performed |
| Corrected full-history scan findings | Pending corrected workflow run |

## Incident response for a detected secret

1. Treat any finding as exposed until confirmed false positive.
2. Revoke or rotate the affected credential at its issuing service.
3. Review audit logs and access history for misuse.
4. Remove the secret from active files and replace it with a secure secret reference.
5. Coordinate any history rewrite with repository users; do not rewrite shared history without an approved recovery plan.
6. Re-run the complete-history scan after remediation.

A clean scan does not prove that a credential was never exposed elsewhere, and a repository security workflow is not an independent security certification.
