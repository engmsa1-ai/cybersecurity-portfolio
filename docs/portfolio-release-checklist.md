# Portfolio Release Checklist

Use this checklist before presenting or making the repository public.

## Accuracy
- [ ] Confirm all biography details and credentials are accurate and current.
- [ ] Verify certification names, tracks, dates, and status before listing them as active.
- [ ] Ensure every project status matches its actual implementation state.
- [ ] Remove unsupported claims of deployment, testing, or certification.

## Technical evidence
- [ ] State lab platform, versions, and scope.
- [ ] Include reproducible benign test cases.
- [ ] Include genuine, sanitized evidence for each validation claim.
- [ ] Document findings, remediation, and retest outcomes.
- [ ] Label templates and design-only artifacts clearly.

## Privacy and security
- [ ] Search for secrets, tokens, private keys, and credentials.
- [ ] Remove personal, customer, employer, and confidential data.
- [ ] Sanitize screenshots, logs, hostnames, and configuration excerpts.
- [ ] Confirm .gitignore covers local artifacts and secret files.
- [ ] Review GitHub security features and repository permissions.
- [ ] Review all historical commits for removed personal data and secrets; current-file cleanup alone is insufficient.
- [ ] Verify branch protection and required status checks in repository settings.
- [ ] Verify Dependabot alerts, secret scanning, push protection, and private vulnerability reporting availability.

## Repository quality
- [ ] Root README links to all important project documents.
- [ ] Relative links resolve correctly.
- [ ] Contribution and security policies are present.
- [ ] A license decision has been made before permitting reuse.
- [ ] Default branch and repository visibility are intentional.

## Release decision
- [ ] Review this checklist.
- [ ] Record release date and commit.
- [ ] Do not describe the portfolio as fully lab-validated while implementation evidence is pending.
