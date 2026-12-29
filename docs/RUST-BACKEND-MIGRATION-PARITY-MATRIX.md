# Rust API Contract and Security Verification Matrix

## Scope

Rust/Axum is the sole backend implementation. This matrix records the API behavior and security properties that must be verified before a production release. Route presence is not proof of correct behavior.

## Required contract coverage

| Capability | Rust implementation | Required verification |
|---|---|---|
| Identity and memberships | `routes/identity.rs`, `routes/membership_directory.rs`, `routes/memberships.rs` | Nullable fields, omitted fields, role/status patch semantics, last-admin protection |
| Engagements and assignments | `routes/engagements.rs`, `routes/assignments.rs` | Tenant membership, role delegation, create/list/revoke response contracts |
| Findings and remediation | `routes/findings.rs`, `routes/remediation.rs` | Strict request schemas, date validation, null/omitted behavior, transition rules |
| Control assessments | `routes/control_assessments.rs` | Engagement scope, separation of duties, review transitions |
| Evidence | `routes/evidence.rs` | Metadata schema, media-type allowlist, filename validation, upload/download fail-closed behavior |
| Reports | `routes/reports.rs` | Draft, submit, approve, publish authorization; viewer visibility; safe PDF failure behavior |
| Audit | `routes/audit.rs` | Append-only guarantees, pagination, retention, request correlation |
| Tenant and scope | `routes/tenants.rs`, `routes/scope_items.rs` | Cross-tenant denial and engagement-scope enforcement |

## Security verification

1. Test every route with each supported role and with no membership, inactive membership, and unknown role.
2. Verify PostgreSQL RLS using the exact least-privilege runtime role, including pooled-connection context reset.
3. Validate signed identity tokens for malformed credentials, signature failure, issuer, audience, expiry, not-before, tenant, delegated scope, and signing-key rotation.
4. Test object identifiers from another tenant against every read and write route.
5. Verify evidence remains unavailable until private storage, malware scanning, checksum, and retention controls are configured.
6. Verify report publication remains disabled until immutable archive and integrity controls are configured.
7. Test audit completeness for successful and denied sensitive operations.

## Release exit criteria

- [ ] Every OpenAPI route and method has positive and negative contract tests.
- [ ] Status codes, response fields, validation, pagination, and error envelopes are asserted.
- [ ] Tenant isolation and role boundaries are proven with PostgreSQL integration tests.
- [ ] Identity-provider integration is tested in isolated staging.
- [ ] Evidence and report workflows fail closed when external controls are absent.
- [ ] Persian/RTL PDF output is visually validated with licensed fonts.
- [ ] All required CI workflows pass for the exact candidate commit.
- [ ] Staging acceptance, backup/restore, observability, and rollback evidence are reviewed.

Do not merge or deploy a production release solely because the application compiles or route handlers exist.
