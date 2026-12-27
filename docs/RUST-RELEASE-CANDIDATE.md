# Rust release-candidate packaging

## Verified candidate

The Rust release-candidate workflow builds the `global-line-assessment-api` workspace crate, runs formatting, Clippy, unit/integration tests and workspace checks, applies database migrations to an isolated PostgreSQL service, runs the RLS smoke test and authenticated HTTP authorization test, and assembles a checksum-verified candidate bundle.

The candidate is not a production release. A successful GitHub Actions run proves only the checks executed by that workflow against its disposable CI environment.

## Container build

Build from the repository root after generating the workspace lockfile:

```sh
cargo generate-lockfile
docker build --pull --file backend-rust/Dockerfile --tag global-line-assessment-api:candidate .
```

The image uses a multi-stage build, a Debian runtime stage, CA certificates for outbound HTTPS, a dedicated non-root UID/GID, and the Rust API binary. It does not contain source credentials or application secrets. The container binds to `0.0.0.0:8080`; the runtime must supply `DATABASE_URL` and the required Microsoft Entra configuration through an approved secret manager.

The image does not run database migrations. Apply reviewed migrations separately with the controlled migration identity. The API process must use only the least-privilege runtime database role.

## Mandatory gates before production

- Commit and review the generated `Cargo.lock`; do not rely on a lockfile generated only during a CI run for long-term reproducibility.
- Pin builder and runtime base images by reviewed immutable digest and scan the resulting image for OS and application vulnerabilities.
- Complete route-by-route Rust/OpenAPI parity and the full role/tenant authorization matrix.
- Configure and verify a real Microsoft Entra tenant, issuer, audience, JWKS, approved SPA client, delegated scope and MFA policy in isolated staging.
- Provision managed PostgreSQL with verified TLS, least-privilege runtime credentials, backup retention and a successful restore drill.
- Implement private evidence storage, quarantine, malware scanning, integrity verification, retention and audited downloads before accepting customer files.
- Keep report publication disabled until immutable private artifact storage, signed integrity metadata, verification, retention and approval controls are implemented.
- Complete staging acceptance, observability, incident response, capacity testing and rollback rehearsal.
- Obtain independent security review and explicit release approval.

No staging or production deployment is performed by this workflow. Do not treat the candidate artifact as customer-ready.
