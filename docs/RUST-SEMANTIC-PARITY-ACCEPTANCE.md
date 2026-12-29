# Rust Semantic Parity Acceptance Plan

## Purpose

Define the evidence required before the legacy TypeScript API can be retired. Matching route names or HTTP methods is not sufficient: both implementations must produce equivalent externally observable behavior for the supported portal contract.

This is an acceptance plan, not a claim that parity has already been achieved.

## Migration policy

- Rust is the canonical release backend.
- TypeScript remains a compatibility implementation until the gates below pass.
- Do not remove legacy routes, schemas, or tests solely because a Rust route exists.
- Do not merge or deploy solely because CI is green.
- Use isolated PostgreSQL databases and deterministic synthetic fixtures only.

## Required comparison dimensions

For every route and supported role, compare:

1. HTTP method, path, status code, and content type.
2. JSON field names, nullability, defaults, timestamp format, and deterministic ordering.
3. Request validation: unknown fields, whitespace, boundary values, UUIDs, and date/time formats.
4. Authentication and active-account requirements.
5. Tenant membership, role permissions, engagement scope, and assignment checks.
6. Transaction commit/rollback and absence of partial writes.
7. Audit events: exact count, actor, tenant, action, resource, and request correlation.
8. Safe error mapping without leaking SQL, tokens, or internal exception details.

## Route-family acceptance matrix

| Domain | Operations | Required negative cases |
|---|---|---|
| Findings | List, create, update | Cross-tenant ID, wrong engagement, viewer write, inactive/unassigned owner, unknown field, invalid severity/status/range, empty update |
| Remediation | List, create, update | Finding outside tenant, unauthorized role, inactive/unassigned owner, invalid date-only value, unknown field, empty update |
| Evidence metadata | List, detail, create | Cross-tenant ID, wrong engagement, invalid control assessment, unsafe filename, unsupported media type, zero/oversize payload, invalid retention timestamp, unknown field |
| Reports | List, create, submit, approve, reject, preview, PDF export, publication gate | Client visibility of unpublished report, creator self-approval, unassigned reviewer, invalid rejection reason, cross-tenant report, publication before archive configuration |
| Shared authorization | Every protected route | Missing/invalid token, inactive user/membership, wrong tenant, insufficient role, missing engagement assignment |

Update this matrix whenever either implementation changes its supported routes.

## Deterministic fixtures

Use synthetic tenants A and B, separate engagements, users for each supported role, active/inactive memberships, active/inactive engagement assignments, and representative findings, remediation actions, evidence metadata, and reports.

Prove both directions of isolation. A principal in tenant A must not read or mutate tenant B resources, and vice versa. Run tests using the least-privilege runtime database role, never a table owner or RLS-bypass role.

Reset fixtures between implementation runs. Do not compare implementations against shared mutable state.

## Differential test procedure

1. Send the same normalized request to the TypeScript compatibility API and Rust API.
2. Capture status, content type, parsed response, database state, and audit state.
3. Normalize only documented nondeterministic fields such as generated IDs and timestamps. Never normalize away authorization, validation, nullability, ordering, or error differences.
4. Fail on every unexplained difference.
5. Repeat negative cases and verify protected data remains unchanged.
6. Preserve sanitized CI output; never include credentials, customer data, or production tokens.

Route inventory and request-schema unit tests are useful but do not satisfy differential integration testing.

## Audit acceptance

For each mutation, assert the exact expected audit-event count and values. Cover create, update, workflow transitions, rejected transitions, and denied cross-tenant attempts according to the documented audit policy. Failed requests must not leave partial records or misleading success events.

## Special gates

### Evidence

Evidence metadata is not file storage. Keep uploads unavailable until private object storage, scoped authorization, quarantine, malware scanning, clean-scan release, retention, and deletion are implemented and independently tested. Metadata must never imply that a file was received or scanned.

### Reports and PDF

Approval is not publication. Keep publication disabled until immutable snapshot generation, private archive storage, integrity verification, retention, and authorization are implemented. Test PDF Unicode glyph coverage, Persian shaping, RTL ordering, pagination, and safe response headers before customer use.

### Identity and operations

Validate Microsoft Entra ID in isolated staging, including issuer, audience, JWKS, MFA policy, account lifecycle, logout, and recovery. Require TLS verification, managed secrets, backup/restore drills, monitoring, incident response, and rollback evidence before production.

## Exit criteria for TypeScript retirement

- Every supported route has differential integration coverage.
- Supported roles and negative authorization cases pass with a least-privilege PostgreSQL role.
- Response and validation differences are eliminated or approved as versioned contract changes.
- Audit behavior and transaction rollback are verified.
- The portal is tested against Rust without TypeScript-only behavior.
- Cargo.lock is committed and CI uses reviewed locked builds.
- Security review findings are resolved or formally accepted by the responsible owner.
- Staging verification and rollback evidence exist.

Until then, keep the compatibility implementation and label migration incomplete.

## Release safety

Passing CI proves only that the configured checks passed for the exact tested commit. It does not prove production readiness, security certification, identity configuration, evidence storage readiness, or customer acceptance. This document does not authorize production deployment.
