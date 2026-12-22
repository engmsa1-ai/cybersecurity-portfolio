# Repository Operations and Security Baseline

## Purpose

This document defines a repeatable maintenance process for the portfolio repository. It is an operational checklist, not a statement that every GitHub security control is already enabled.

## Recommended repository settings

Review these settings in GitHub before a public release:

- Keep the default branch set to `main`.
- Require pull requests for changes to `main` when practical.
- Require the Markdown quality workflow to pass before merging.
- Require at least one approval if additional trusted maintainers are added.
- Dismiss stale approvals when new commits materially change a pull request.
- Restrict force pushes and branch deletion on the default branch.
- Keep Actions permissions read-only by default; grant write permissions only to workflows that need them.
- Enable Dependabot alerts and security updates where available.
- Enable secret scanning and push protection where available on the selected GitHub plan.
- Enable private vulnerability reporting if the repository owner can monitor it.
- Review collaborator access periodically and remove access that is no longer required.

These are recommendations. Confirm each setting in GitHub; do not infer that a setting is active because it is documented here.

## Change workflow

1. Create a focused branch from the latest `main`.
2. Make one logical change per pull request.
3. Update the relevant project README and roadmap when scope or status changes.
4. Run Markdown lint locally when possible.
5. Review links, spelling, technical accuracy, and privacy.
6. Confirm that no secrets, personal data, customer data, or confidential configurations were introduced.
7. Open a pull request using the repository template.
8. Wait for required checks and review the diff before merging.
9. Delete the merged feature branch when it is no longer needed.

## Evidence and release control

- Keep design, implementation, validation, and completion states distinct.
- Record exact platform and software versions for lab work.
- Store only sanitized evidence that is necessary to support a claim.
- Never fabricate output, screenshots, metrics, or successful test results.
- Review the full Git history before changing repository visibility; removing data from the current file does not remove it from earlier commits.
- Make a license decision before inviting reuse or redistribution.

## Periodic maintenance

At least quarterly, or after a major repository change:

- Review repository permissions and branch protection.
- Review Dependabot alerts and dependency update pull requests.
- Review workflow permissions and third-party actions.
- Check broken links and Markdown quality.
- Revisit project statuses and remove stale claims.
- Review the release checklist and privacy exposure across current files and Git history.

## Current verification record

The Markdown quality workflow has been configured and a successful run has been observed. Other settings listed above remain unverified until checked in GitHub repository settings.
