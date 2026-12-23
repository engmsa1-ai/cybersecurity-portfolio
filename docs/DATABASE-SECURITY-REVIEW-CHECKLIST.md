# Database security review checklist

Use this checklist before approving any PostgreSQL deployment.

## Identity and authorization
- [ ] OIDC issuer and subject are validated by the API.
- [ ] No local password hashes are stored unless a separately approved identity design requires them.
- [ ] Membership status and role are checked server-side on every protected request.
- [ ] Role changes and membership revocations take effect promptly.
- [ ] Client-supplied tenant identifiers are treated only as selectors and independently authorized.

## Tenant isolation
- [ ] Every tenant-owned table has a non-null tenant identifier.
- [ ] Child relationships use tenant-scoped composite foreign keys where applicable.
- [ ] RLS is enabled and forced on tenant-owned tables.
- [ ] Runtime role is not table owner and has no BYPASSRLS.
- [ ] Missing tenant context denies access.
- [ ] Connection pool cannot leak tenant context between requests.
- [ ] Cross-tenant read, write, update, delete, and foreign-key negative tests pass.
- [ ] API object-level authorization is independently tested.

## Evidence and reporting
- [ ] Object storage is private by default.
- [ ] Object keys are opaque and tenant-scoped.
- [ ] Upload size/type validation and malware scanning are enforced.
- [ ] Access uses short-lived authorization and is audited.
- [ ] Evidence integrity, provenance, sensitivity, review, and retention are recorded.
- [ ] Reports are versioned and approval transitions are authorized.

## Database operations
- [ ] Separate migration, runtime, and read-only reporting roles exist.
- [ ] Secrets are held in an approved secrets manager, not source control.
- [ ] TLS is required for database connections.
- [ ] Encryption at rest and backup encryption are enabled.
- [ ] Audit events are protected from runtime modification/deletion.
- [ ] Monitoring covers failed logins, privilege changes, policy changes, and unusual access.
- [ ] Backup restore, point-in-time recovery, retention, and key rotation are tested.
- [ ] Migration rollback and schema compatibility are reviewed.

## Evidence and release
- [ ] Migration is tested in a disposable environment matching the target PostgreSQL major version.
- [ ] Test outputs are sanitized and contain no secrets or customer data.
- [ ] Findings have owners and remediation dates.
- [ ] Security and data owners approve the release.
