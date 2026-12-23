# PostgreSQL implementation plan — draft

## Status

This is an implementation-ready design review pack, not a deployed database or an executed migration. The SQL migration is intentionally subject to review before use. No database has been provisioned and no customer data is present.

## Decisions

- PostgreSQL is the target relational database.
- Authentication is delegated to an OIDC identity provider. The database stores the issuer/subject pair, not user passwords.
- Tenant membership and role are explicit records.
- Tenant-owned records carry `tenant_id`; child relationships use composite tenant-scoped foreign keys to reduce cross-tenant reference mistakes.
- Evidence and report files live in a private object store. The database stores opaque object keys and metadata, never public download URLs.
- Row-level security (RLS) is defense in depth. The API must still enforce object-level authorization and tenant membership on every request.
- All tenant context must be derived server-side from authenticated identity and active membership, never trusted from a client-supplied tenant identifier.

## Migration review required

Before execution, a database engineer must:

1. Review every constraint and relationship against the approved logical model.
2. Remove the clearly marked placeholder constraint in `001_initial_schema.sql`; it is a deliberate review sentinel and makes the draft non-executable as committed.
3. Review RLS policy coverage, transaction-local tenant context, connection-pool reset behavior, and behavior when tenant context is absent or malformed.
4. Confirm the migration role, runtime role, ownership, grants, and `BYPASSRLS` privileges.
5. Add explicit policies for global reference tables only if required; do not expose them by default.
6. Decide whether user deactivation, membership revocation, and tenant closure require soft-delete or archival workflows.
7. Add immutable audit controls, including restricted update/delete privileges and a tamper-evident export strategy.
8. Review retention, legal hold, evidence deletion, backup, restore, and key rotation requirements.
9. Test migration up/down strategy and rollback in a disposable PostgreSQL instance.
10. Run negative tests for missing tenant context, invalid tenant context, cross-tenant foreign keys, cross-tenant reads, cross-tenant writes, and role escalation.

## Release gates

- **DB-01 — Schema review:** all tables, indexes, constraints, and lifecycle semantics approved.
- **DB-02 — Tenant isolation:** automated negative tests prove tenant A cannot read or mutate tenant B records.
- **DB-03 — Privileges:** runtime role cannot bypass RLS or modify schema; audit records are append-only for the runtime role.
- **DB-04 — Evidence storage:** private storage, malware scanning, signed short-lived access, encryption, retention, and deletion are tested.
- **DB-05 — Recovery:** backup restoration and disaster-recovery objectives are tested and recorded.

## Operational safeguards

- Use synthetic fixtures for development and CI.
- Do not place credentials, production connection strings, customer records, raw evidence, or sensitive configuration in this public repository.
- Do not run this draft against production or a personal workstation database.
- Do not claim a migration is applied until the exact migration version and test evidence are recorded.
