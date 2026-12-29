# Deployment Readiness and Release Gates

## Current status

The repository contains a Rust/Axum API, PostgreSQL schema migrations and row-level-security checks, a static browser portal, and a non-root Rust container build. CI compiles and tests the Rust API, validates database migrations/RLS, and builds the portal. This is a deployable foundation, not a production service. No production identity tenant, managed database, private evidence bucket, malware scanner, domain, TLS endpoint, or production secrets are established by repository CI.

**Release decision: NO-GO until all gates below are evidenced and approved.**

## Required gates

### Identity and access

- Configure Microsoft Entra issuer, audience, SPA client, redirect URIs, delegated scope, and key rotation.
- Test valid, expired, malformed, wrong-tenant, wrong-audience, and insufficient-scope credentials.
- Verify every role against every tenant-owned API resource.
- Prove PostgreSQL row-level security using the exact least-privilege runtime identity.

### Data and evidence

- Provision managed PostgreSQL with TLS verification, backups, restore tests, and reviewed grants.
- Provision private tenant-isolated object storage.
- Implement scoped upload/download, checksum verification, quarantine, malware scanning, and retention.
- Keep file transfer disabled until every control is operational.

### Reports and localization

- Implement immutable report snapshots, private archive storage, integrity checks, and retention.
- Validate Persian/RTL fonts, shaping, pagination, and output integrity.
- Keep publication fail-closed until archive controls are verified.

### Operations

- Configure HTTPS, exact-origin CORS, secrets management, monitoring, alerting, and log redaction.
- Exercise incident response, backup restoration, capacity, and rollback.
- Run full integration tests in isolated staging using synthetic data.
- Record the exact source commit, artifact digest, CI runs, reviewer, and written approval.

## Release candidate workflow

The release workflow builds the Rust API and browser portal, validates portal configuration, audits dependencies, packages the Rust image, and emits SBOMs and checksums. It does not deploy to a hosting provider or promote to production.

## Promotion procedure

1. Verify every required CI job for the exact candidate commit.
2. Inspect the artifact, SBOMs, dependency audit, and checksum manifest.
3. Deploy the exact artifact to isolated staging with synthetic data.
4. Run identity, role, tenant-isolation, evidence, report, backup, monitoring, and rollback tests.
5. Obtain written approval and promote only the exact tested artifact digest.

A successful build or test workflow alone is not production readiness. Production deployment remains blocked until all P0 gates are closed.
