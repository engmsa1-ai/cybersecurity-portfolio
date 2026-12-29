# Release hardening checklist

This checklist is a release gate, not a declaration that the platform is production-ready. Mark an item complete only when the named evidence exists and has been reviewed.

## 1. Build and code quality
- [ ] Rust formatting, Clippy, unit tests, and integration tests pass in GitHub Actions.
- [ ] Portal public OIDC configuration schema check and production build pass; real issuer, audience, client ID, and API URL are configured before deployment.
- [ ] All repository validators pass; failures are investigated rather than bypassed.
- [ ] Dependency review and vulnerability triage are recorded for Rust and portal dependencies.
- [ ] Rust container image build succeeds; image is scanned and reviewed before deployment.
- [ ] Release workflow packages the Rust image and Cargo lockfile, portal build, source metadata, CycloneDX SBOMs, and SHA-256 checksums.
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

Until the evidence above exists, do not describe the system as deployed, certified, independently audited, penetration-tested, or production-ready. Passing CI validates only the checks actually run. Production identity, managed infrastructure, private evidence storage, malware scanning, immutable report archiving, monitoring, privacy, and complete authorization testing remain release gates.

## Release record
- Candidate commit:
- CI run URL:
- Environment:
- Reviewer:
- Date:
- Open risks accepted by:
- Decision: NOT APPROVED / APPROVED

## Release candidate packaging

The release workflow runs for pull requests, manual dispatch, and version tags. It builds the Rust API and portal, audits dependencies, builds the Rust container image, and uploads a release-candidate artifact with source metadata, SBOMs, and checksums. It does not publish to a registry, deploy to a hosting provider, configure secrets/OIDC, or promote to production. Verify the checksum manifest and test the exact bundle in isolated staging before promotion.
