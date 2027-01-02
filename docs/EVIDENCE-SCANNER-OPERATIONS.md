# Evidence Scanner Operations

## Database identity and role assumption

Migration `004_evidence_scan_integrity.sql` intentionally creates
`evidence_scanner` as `NOLOGIN`. The Rust scanner pool must therefore
authenticate with a separate, dedicated login role that is a member of
`evidence_scanner`. For each tenant transaction, the repository executes
`SET LOCAL ROLE evidence_scanner` and verifies `current_user` before setting
the transaction-local tenant context.

Do not grant `evidence_scanner` membership to `app_runtime`, the API runtime,
or a shared application login. Use a unique credential for the scanner service
and store its password in the deployment secret manager, never in source
control, migration files, container images, or logs.

A database administrator can provision the role using the following pattern
(after confirming the role does not already exist):

```sql
CREATE ROLE evidence_scanner_worker
  LOGIN
  NOSUPERUSER
  NOCREATEDB
  NOCREATEROLE
  NOINHERIT;

GRANT evidence_scanner TO evidence_scanner_worker;
```

Set the login credential through the approved secret-management process.
Grant database CONNECT only on the intended database. Do not grant ownership,
superuser, BYPASSRLS, broad table privileges, or membership in unrelated roles.

Verify the effective grants before enabling the worker:

```sql
SELECT
  pg_has_role('evidence_scanner_worker', 'evidence_scanner', 'MEMBER')
    AS can_assume_scanner_role,
  pg_has_role('app_runtime', 'evidence_scanner', 'MEMBER')
    AS app_runtime_can_assume_scanner_role;
```

Expected results: `can_assume_scanner_role = true` and
`app_runtime_can_assume_scanner_role = false`. Also verify that the scanner
login is not a member of any role that grants broader application access.

## Runtime requirements

- Configure the scanner's dedicated database URL from a secret manager.
- Keep the API's `app_runtime` pool separate from the scanner pool.
- Supply tenant IDs from trusted service configuration; never discover tenants
  through an unscoped query.
- Keep object-store credentials server-side and scoped to read-only access for
  the evidence bucket/container.
- Use immutable object version identifiers where the provider supports them.
- Run the malware engine with CPU, memory, wall-clock, and archive-expansion
  limits; treat unavailable or inconclusive results as non-clean.
- Do not mark evidence available unless verification and malware scanning both
  complete and the exact lease fencing token is successfully finalized.
- Monitor lease-renewal failures, stale finalizations, item errors, queue age,
  and scanner timeouts without logging object keys, file contents, or secrets.

## Current implementation boundary

The Rust repository now assumes the NOLOGIN `evidence_scanner` role inside each
transaction. A concrete production login, object-store provider adapter,
immutable-version pinning, malware engine adapter, service supervisor, and
deployment secrets are environment-specific integrations and are not supplied
by this provider-neutral library. Do not enable production scanning until those
integrations and the database-role checks above are verified in staging.
