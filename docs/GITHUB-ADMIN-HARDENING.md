# GitHub repository administration hardening

Repository: `engmsa1-ai/cybersecurity-portfolio`
Default branch: `main`
Visibility: Private

## Implemented in the repository

- Full-history Gitleaks workflow at `.github/workflows/git-history-secret-scan.yml`.
- The workflow checks out the complete reachable Git history with `fetch-depth: 0`.
- The scan runs on pushes to `main`, pull requests to `main`, and manual workflow dispatch.
- Workflow token permissions are explicitly limited to repository contents read and security-events write.
- Existing Markdown/XML quality workflow remains separate.

## Required GitHub web settings

These controls must be enabled in the repository Settings UI by an account with repository administration permission. The current connected GitHub integration cannot write these settings, and its read access to branch protection is restricted.

### 1. Branch protection for `main`

Open **Settings → Rules → Rulesets** (or **Branches → Add branch protection rule**, depending on the available GitHub plan) and apply to `main`.

Recommended controls:

- Require a pull request before merging.
- Require at least 1 approving review.
- Dismiss stale approvals when new commits are pushed.
- Require conversation resolution before merging.
- Require status checks to pass before merging; select the Markdown/XML quality workflow and the full Git history secret scan after each has completed successfully at least once.
- Require branches to be up to date before merging, if practical.
- Block force pushes.
- Block branch deletion.
- Do not allow bypass by default; retain only the minimum necessary administrator bypass for recovery.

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

- Restrict actions to GitHub-owned actions and explicitly approved actions, or allow the specific pinned actions used by this repository.
- Require actions to be pinned to full-length commit SHAs.
- Set workflow permissions to read repository contents by default.
- Disable GitHub Actions from creating or approving pull requests.
- Keep fork pull request workflows on the safest available approval setting.

### 4. Repository access and merge controls

- Keep repository visibility Private.
- Review collaborators and outside collaborators; remove unneeded access.
- Require two-factor authentication for anyone with access, where enforceable.
- Disable unused merge methods; prefer squash merging for a clean history.
- Enable automatic deletion of head branches after merge.
- Keep signed commits enabled as a team policy where contributors can support it.

## Verification record

Do not mark any setting complete until the GitHub Settings UI or an authorized API read confirms it.

| Control | Status |
|---|---|
| Full-history Gitleaks workflow committed | Implemented; first run pending |
| Branch protection / ruleset | Not verified; integration read is restricted |
| Secret scanning / push protection | Not verified; requires Settings UI and plan availability |
| Dependabot alerts / updates | Workflow/config presence is not proof that alerts are enabled |
| Actions policy | Not verified |
| Collaborator / 2FA review | Not performed |
| Historical scan findings | Pending successful Gitleaks run |

## Incident response for a detected secret

1. Treat any finding as exposed until confirmed false positive.
2. Revoke or rotate the affected credential immediately at its issuing service.
3. Review audit logs and access history for misuse.
4. Remove the secret from active files and replace it with a secret-manager reference.
5. Coordinate any history rewrite with all repository users; do not rewrite shared history without an approved recovery plan.
6. Re-run the complete-history scan after remediation.

A clean scan does not prove that a credential was never exposed elsewhere, and a repository security workflow is not an independent security certification.
