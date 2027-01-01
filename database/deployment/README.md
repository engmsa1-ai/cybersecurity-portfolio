# Production database role provisioning

This procedure is a controlled deployment task. It is not run automatically against a production database by CI.

## Required identities

- **Migration owner:** separate, time-bound administrative identity used only to apply reviewed migrations and grants.
- **API login:** a dedicated managed secret-backed login identity. It must not own application tables, create roles, create databases, be superuser, or have `BYPASSRLS`.
- **API group role:** `assessment_api_runtime`, created by `production-runtime-grants.sql`. It is `NOLOGIN` and receives only the API table privileges listed in that script.
- **Membership executor:** `membership_executor`, a separate `NOLOGIN`, `NOBYPASSRLS` function-owner role. It receives only the table privileges needed by two tenant-scoped `SECURITY DEFINER` functions; the API runtime must never inherit or assume this role.
- **Portal session runtime:** `portal_session_runtime`, a separate `NOLOGIN` role created by migration 011. It may execute only the four portal session `SECURITY DEFINER` functions and must not inherit `portal_session_executor` or receive direct table privileges.
- **Evidence scanner:** `evidence_scanner`, a separate `NOLOGIN` role with narrowly scoped evidence lifecycle update privileges. It must not be granted to the API login.
- **Break-glass DBA:** separately controlled, MFA-protected, time-limited, and audited. Never use this identity for application connections.

## Provisioning sequence

1. Create an isolated staging database with the same PostgreSQL major version and security extensions as the intended production service.
2. Apply all reviewed files in `database/migrations/` in lexical order using the migration owner.
3. Review and apply `database/deployment/production-runtime-grants.sql` as a DBA. The script creates the API group role and grants no audit mutation, evidence lifecycle mutation, or direct membership mutation privileges. Membership creation and updates use the two narrowly scoped functions in migration 013.
4. Provision the API login role through the managed database/secret-management process. Do not put a password in source control, a migration, an issue, or a chat message.
5. Grant the API login membership in `assessment_api_runtime`. If Entra browser sessions are enabled, separately grant membership in `portal_session_runtime` so the application can `SET ROLE` on its dedicated session pool. Do not grant table ownership, `BYPASSRLS`, `CREATEROLE`, or `SUPERUSER`.
6. Configure the application connection to use only that API login and require verified TLS. Keep the migration owner and scanner identity out of the API environment.
7. Run `database/tests/migration_smoke.sql`, `database/tests/membership_lifecycle_functions.sql`, the RLS smoke tests, and the full API security test plan using the exact staging role memberships and tenant context.
8. Capture the effective role attributes, table privileges, sequence privileges, table owners, RLS policies, and trigger state as release evidence. Review them before any production change.

## Required assertions

The API login must inherit only the privileges of `assessment_api_runtime` for business-data operations. The separate session pool must `SET ROLE portal_session_runtime` and receive only the four session-function EXECUTE grants:

- It can read and perform the required inserts/updates for business tables.
- It cannot insert, update, delete, or truncate memberships directly; membership writes are allowed only through the tenant-scoped lifecycle functions.
- It cannot update, delete, or truncate audit events.
- It cannot update/delete evidence lifecycle metadata.
- It cannot own RLS-protected tables, bypass RLS, or assume the migration/scanner roles.
- Tenant isolation remains effective with pooled connections and transaction-local tenant context.
- The portal session runtime cannot read or write `portal_sessions` directly and cannot assume `portal_session_executor`.

The database trigger on `audit_events` is a second control, not a substitute for least-privilege grants. Superuser/owner break-glass access can defeat database controls and therefore requires independent governance.

## Rollback and change control

- Never remove the append-only audit trigger as a routine rollback.
- If a grant is incorrect, revoke the specific grant and redeploy with a reviewed grant file.
- If a migration fails, stop and restore the disposable staging database from a known snapshot; do not manually edit migration history.
- Production rollout requires an approved change ticket, a verified backup, a tested restore path, a named operator, and a rollback decision point.
- Record migration checksums and the exact application commit in the change record.

## Current limitation

The SQL baseline and CI role simulation are repository artifacts. No real managed database, production login role, cloud secret manager, backup target, or restore drill has been configured or verified. This document is not evidence that production controls are active.

## Engagement assignment migration

Apply `database/migrations/006_engagement_assignments.sql` after the existing schema and audit/evidence/report integrity migrations. The migration creates the assignment table, revocation metadata, manager-only assignment write policies, and RLS helper functions. The production runtime grant script grants only the execution and table privileges needed by the API; the API login must not own these objects. CI exercises same-tenant cross-engagement read and write denial using a non-admin assessor. Do not enable client-viewer API routes until assignment lifecycle endpoints, transaction-bound audit events, role compatibility checks, and OIDC-backed staging tests are complete.


## Tenant membership lifecycle

Migration 013 creates two SECURITY DEFINER functions owned by the restricted `membership_executor` role. The API group role receives EXECUTE only and loses direct membership INSERT/UPDATE privileges. Both functions validate transaction-local tenant and actor context, recheck active tenant-administrator authority, serialize lifecycle changes with the tenant membership advisory lock, and append audit events in the same transaction. The update function prevents demotion or suspension/revocation of the final active tenant administrator. CI exercises create, duplicate rejection, non-administrator denial, cross-tenant denial, invalid-role rejection, and last-administrator protection under SET ROLE assessment_api_runtime.

This CI SQL integration test is not a concurrency stress test and does not replace an independent review or staging acceptance. Production role provisioning and live database behavior remain unverified.
