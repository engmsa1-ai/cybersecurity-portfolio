# Rust API Engineering and Release Plan

## Objective

Maintain a single Rust/Axum backend with a separately built browser portal. All backend runtime, authorization, database access, and HTTP route behavior belong to the Rust workspace.

## Engineering workstreams

1. **Runtime:** graceful shutdown, configuration validation, health/readiness, request limits, timeouts, CORS, security headers, and structured redacted logging.
2. **Identity:** Microsoft Entra delegated-token validation, issuer/audience/scope checks, signing-key rotation, and session failure handling.
3. **Data isolation:** PostgreSQL transaction-local tenant context, least-privilege runtime role, row-level security, and pooled-connection reset tests.
4. **API contracts:** complete request/response validation for identity, memberships, engagements, assignments, findings, remediation, controls, evidence, reports, audit, tenants, and scope.
5. **Evidence:** private object storage, short-lived scoped transfer, checksums, quarantine, malware scanning, and retention.
6. **Reports:** immutable snapshots, private archive, integrity verification, signed artifacts where configured, and Persian/RTL PDF rendering.
7. **Operations:** staging deployment, telemetry, backup/restore, incident response, dependency provenance, and rollback rehearsal.

## Completion criteria

Each workstream requires implementation evidence, positive and negative automated tests, review of the exact CI commit, and staging evidence where external services are involved. Keep the release candidate in draft until every required gate is accepted.

## Release safety

No production deployment is authorized by this plan. Do not promote an artifact until all P0 security and operational blockers are closed and written release approval is recorded.
