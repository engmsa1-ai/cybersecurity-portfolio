# Release hardening checklist

This checklist is a release gate, not a declaration that the platform is production-ready. Mark an item complete only when the named evidence exists and has been reviewed.

## 1. Build and code quality
- [ ] Backend TypeScript type-check and production build pass in GitHub Actions.
- [ ] Portal public OIDC configuration schema check and production build pass in GitHub Actions; real issuer, audience, client ID, and API URL are configured before deployment.
- [ ] All repository validators pass; failures are investigated rather than bypassed.
- [ ] Dependency review and vulnerability triage are recorded for backend and portal.
- [ ] Container image build succeeds; image is scanned and reviewed before deployment.
- [ ] Release-candidate workflow builds backend and portal, validates the portal OIDC config schema, packages the container image and generated dependency lockfiles, records the source commit, and emits CycloneDX SBOMs plus SHA-256 checksums.
- [ ] Release bundle is downloaded, checksum-verified, inspected, and tested in staging before promotion.
- [ ] No unpinned runtime dependency, install script, or unreviewed third-party action is introduced.

## 2. Identity and access
- [ ] Production OIDC issuer, audience, JWKS, redirect URIs, and key rotation are verified.
- [ ] MFA and account recovery policies are enabled at the identity provider.
- [ ] Tenant membership provisioning, revocation, and last-administrator recovery are tested.
- [ ] Negative authorization tests cover every role and every tenant-owned object route.
- [ ] Cross-tenant access attempts are denied at both API and PostgreSQL RLS layers.
- [ ] Reviewer separation-of-duties is tested for control and report workflows.

## 3. Data and infrastructure
- [ ] Database migrations are reviewed and executed against a disposable PostgreSQL instance in CI.
- [ ] Backup, restore, retention, and disaster-recovery procedures are tested.
- [ ] Production database TLS certificate verification is enabled and verified.
- [ ] Secrets are held in a managed secret store; no secrets are placed in browser configuration.
- [ ] Production CORS is restricted to the exact portal origin.
- [ ] HTTPS, security headers, CSP, rate limits, request limits, and monitoring are verified.

## 4. Evidence and reporting
- [ ] Private object storage is provisioned with tenant isolation and encryption.
- [ ] Upload authorization, file type/size validation, malware scanning, quarantine, and clean-release transitions are tested.
- [ ] Evidence access is authorized and audited; no public object URLs are issued.
- [ ] Report snapshots are immutable and include versioned source references.
- [ ] PDF output, including Persian/RTL shaping, is visually validated.
- [ ] Report archive access, retention, integrity, and delivery are tested.
- [ ] Digital signatures are not claimed unless a real signing service and validation procedure are deployed.

## 5. Operational readiness
- [ ] Incident response, security contact, escalation, and vulnerability handling are assigned.
- [ ] Logs exclude credentials, tokens, and sensitive evidence content.
- [ ] Audit events cover successful and denied sensitive actions and are protected from alteration.
- [ ] Service health, alerting, capacity, and recovery objectives are documented and exercised.
- [ ] Privacy notice, data processing terms, and customer-facing limitations are approved.
- [ ] A named owner signs the release record and links the exact CI run, commit, and test evidence.

## 6. Explicit non-claims
Until the evidence above exists, do not describe the system as deployed, certified, independently audited, penetration-tested, or production-ready. Passing CI validates only the checks actually run. The current repository still requires a configured OIDC provider, managed production infrastructure, private evidence storage, malware scanning, immutable report archiving, and full authorization/integration testing.

## Historical CI evidence (2026-12-23)

The following results were observed for an earlier candidate commit
`857828a4c130b1b5e719c528ed0c45b09faa8847` on the release-hardening pull request. Later commits have additional CI runs; consult the pull request for the latest evidence.

- [Repository quality workflow](https://github.com/engmsa1-ai/cybersecurity-portfolio/actions/runs/51315778546): **success** — backend type-check/build/container build, portal build, PostgreSQL migration and tenant RLS smoke test, and documentation/static validators.
- [Dependency and supply-chain checks](https://github.com/engmsa1-ai/cybersecurity-portfolio/actions/runs/51315778432): **success** — backend and portal dependency audits.
- [Full Git history secret scan](https://github.com/engmsa1-ai/cybersecurity-portfolio/actions/runs/51315778566): **success**.

These results apply only to the recorded commit and checks. They do not satisfy the external identity-provider, production infrastructure, object storage, malware scanning, report archive, monitoring, privacy, and complete authorization test gates listed above. Re-run CI after any subsequent change.

## Release record
- Candidate commit:
- CI run URL:
- Environment:
- Reviewer:
- Date:
- Open risks accepted by:
- Decision: NOT APPROVED / APPROVED

## Release candidate packaging

The `.github/workflows/release-candidate.yml` workflow runs for pull requests, can be started manually, and runs when a version tag matching `v*` is pushed. It performs clean npm installs and generates lockfiles for the candidate run, runs high-severity dependency audits, type-checks and builds the backend, builds the portal, builds the backend container image, and uploads a 14-day release-candidate artifact containing:

- backend compiled output and lockfiles;
- portal production build;
- backend container image archive;
- source commit/ref and workflow metadata;
- CycloneDX SBOMs for backend and portal dependencies;
- SHA-256 checksum manifest.

The workflow does **not** publish to a container registry, deploy to a hosting provider, configure secrets/OIDC, or promote to production. Verify the checksum manifest and test the exact bundle in an isolated staging environment before any production promotion. A successful packaging run is evidence of a build artifact, not production readiness.
