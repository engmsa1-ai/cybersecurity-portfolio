# GitHub Main Branch Protection Baseline

## Status

This document is the repository-specific configuration target for the `main` branch. It is not proof that a GitHub ruleset is enabled. The repository was last inspected on 2026-12-23 and the `main` branch reported `protected: false` with no enabled branch protection.

## Target ruleset

Create a repository ruleset in **Settings → Rules → Rulesets → New branch ruleset** with these values:

| Setting | Required value |
| --- | --- |
| Ruleset name | `Protect main` |
| Enforcement status | `Active` |
| Target branches | Include the default branch (`main`) |
| Bypass list | Empty; do not add routine administrators or automation |
| Require a pull request before merging | Enabled |
| Required approvals | 0 while the repository has one active maintainer; raise to 1 when an independent trusted reviewer is available |
| Dismiss stale approvals | Enabled when approvals are required |
| Require conversation resolution | Enabled |
| Require status checks to pass | Enabled; add the five exact job names listed below |
| Require branches to be up to date | Enabled |
| Block force pushes | Enabled |
| Restrict deletions | Enabled |

Do not require signed commits or linear history until the team has verified its signing and merge workflows. Avoid rules that cannot be satisfied by the repository's current maintainer model.

## Required pull-request status checks

Use the exact GitHub Actions job names, not workflow display names:

1. `Documentation and defensive artifact validation`
2. `Rust backend build and test validation`
3. `PostgreSQL migration and tenant RLS integration`
4. `Portal frontend build validation`
5. `Scan all Git refs and reachable history`

Both workflows are configured for `pull_request` targeting `main`. The names above were observed in successful main-branch workflow runs on 2026-12-23. If GitHub does not offer one of these checks in the ruleset selector, first open a test pull request and allow its workflow run to finish; do not guess a check name.

## Safe activation procedure

1. Confirm the default branch is `main`.
2. Open the ruleset editor and enter the values above.
3. Select each required check from GitHub's available check list.
4. Save the ruleset as **Active**.
5. Re-fetch the branch metadata and confirm protection is enabled.
6. Open a small documentation-only test pull request and verify that all five checks appear and that merging is blocked until they pass.
7. Record the ruleset URL, activation time, and verification pull-request URL in the release evidence.

If the repository plan or permissions do not expose rulesets, use **Settings → Branches → Add classic branch protection rule** for `main` and configure the equivalent pull-request, status-check, conversation-resolution, force-push, and deletion controls. Record any unavailable control as a limitation.

## Operational notes

- Keep Actions workflow permissions read-only unless a workflow has a documented need for write access.
- Keep deployment credentials in the hosting provider's secret store or GitHub environment secrets; never commit them or paste them into issues.
- Use a protected GitHub Environment with required reviewers for any future production deployment workflow.
- Do not treat successful CI, a release-candidate artifact, or an active branch ruleset as production deployment approval.
- Re-check this policy quarterly and after material changes to workflow job names.

## Verification record

| Item | Observed value |
| --- | --- |
| Inspection date | 2026-12-23 |
| Main branch commit at inspection | `7ce33e52781a5bff13b78576ab3fff5c2baec97c` |
| Branch protection at inspection | Disabled |
| Rulesets returned by GitHub API at inspection | None |
| Required check names | Observed from successful main-branch CI run `51416668575` and secret-scan run `51416668697` |
| Activation state | Pending repository-owner configuration and verification |
