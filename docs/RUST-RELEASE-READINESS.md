# Rust Release Readiness

**Product:** Global Line Enterprise Assessment API  
**Implementation:** Rust workspace  
**Release track:** Candidate only  
**Production status:** Not deployed  
**Decision:** **NO-GO for Production** until every P0 gate below has verified evidence.

## Verified candidate baseline

The following GitHub Actions run completed successfully before the supply-chain gate update:

- Workflow: Rust release candidate
- Run: [52136533853](https://github.com/engmsa1-ai/cybersecurity-portfolio/actions/runs/52136533853)
- Source commit: `4f85d4dc7e66066bdbf269fc80f6ca1ac375b06f`
- Rust formatting, Clippy with warnings denied, workspace tests, compilation and optimized API build: passed.
- Ordered PostgreSQL migrations, runtime-grant template checks, RLS smoke tests and authenticated API authorization test: passed.
- Non-root container build, candidate bundle assembly and SHA-256 verification: passed.

This run predates the SBOM and container-scanning workflow changes in this branch. Those new gates are not considered passed until a new workflow run completes successfully.

## Supply-chain gates added in this branch

The release workflow now requires:

1. CycloneDX JSON SBOM generation using Syft.
2. Vulnerability scanning of the exact saved container image using Trivy.
3. A blocking failure for CRITICAL or HIGH container vulnerabilities.
4. Inclusion of the SBOM and scanner report in the candidate bundle.
5. SHA-256 checksums generated after the SBOM and scan report are present.
6. A release summary that explicitly retains the Production NO-GO decision while staging and external gates remain open.

Tool versions are fixed in the workflow, but their container image references are version tags, not immutable registry digests. This is not equivalent to digest pinning.

## P0 Production blockers

| Gate | Required evidence | State |
|---|---|---|
| Entra identity | Live isolated-staging sign-in; audience, scope, expiry, revocation and cross-tenant negative tests | Open |
| Tenant bootstrap | Audited, idempotent tenant and first-admin provisioning with recovery | Open |
| Membership lifecycle | Invitation, acceptance, expiry, revoke, suspend, reactivate and audit tests | Open |
| Evidence storage | Private object storage, short-lived scoped transfer, checksum, limits, quarantine and retention | Open |
| Malware scanning | Authenticated worker/provider integration; clean, malicious, timeout and failure fixtures; block unscanned downloads | Open |
| Report integrity | Immutable archived snapshot, signing/key custody, verification, retention and restore tests | Open |
| Authorization | Full route/role/tenant/assignment matrix and pooled-connection context isolation | Open |
| Runtime database | Isolated non-owner/non-superuser/non-BYPASSRLS identity, TLS verification and backup/restore rehearsal | Open |
| Reproducible release | Committed Cargo.lock, pinned base-image digests, SBOM, provenance/attestation, upgrade and rollback rehearsal | Open |
| Staging acceptance | Independent end-to-end acceptance, operational telemetry, alert delivery, incident runbook and sign-off | Open |

## P1 readiness items

- Manager-scoped assignment and member-selection workflow.
- Licensed Unicode font support and Persian/English PDF visual regression.
- Operational audit visibility, alerting, retention and recovery exercises.

## Required release sequence

1. Run the updated Rust release workflow and retain the new SBOM, vulnerability report and checksums.
2. Resolve every CRITICAL/HIGH finding or document a formally approved, time-bounded exception with compensating controls.
3. Commit and enforce the Rust workspace Cargo.lock; verify clean, repeatable builds.
4. Pin every container base image to a verified immutable digest and rerun the image build and scan.
5. Complete Entra, tenant/member lifecycle, evidence, malware scanning and immutable report integrations in isolated staging.
6. Complete authorization matrix tests using the actual restricted runtime database identity.
7. Rehearse installation, migration, backup/restore, upgrade and rollback in staging.
8. Obtain independent security and product acceptance.
9. Only after all P0 evidence is complete, review the release decision and request explicit authorization for merge and Production deployment.

## Safety and release policy

- A successful CI run is not proof of live Entra, object-storage, malware-scanning or production database integration.
- A candidate artifact is not a production release.
- Do not publish a GitHub Release, create a production tag, merge to `main`, or deploy Production while any P0 gate is open.
- Keep real credentials, tenant secrets, private evidence and production data out of repository files and CI logs.
