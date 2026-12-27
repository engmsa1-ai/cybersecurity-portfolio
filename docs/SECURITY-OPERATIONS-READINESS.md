# Security Operations Readiness — Assessment Portal

This document is an execution checklist for the isolated staging rollout. It is not a production approval or a claim that the service is operational.

## Current verified baseline

- Repository: `engmsa1-ai/cybersecurity-portfolio`
- Working branch: `hardening/portal-release-gates`
- Pull request: #18, targeting `main`
- Latest verified CI commit: `92f5d4fb2523f56e2ea7bd3bda6f5237a02e1ad4`
- The four workflows on that exact commit completed successfully: repository quality, portal quality gate, full Git history secret scan, and release-candidate build. The repository quality workflow included PostgreSQL migration and tenant RLS integration, portal frontend build, documentation validation, and backend TypeScript build. The portal validator also passed after rejecting loopback and local-only API hosts.
- The static role-policy validator was aligned with the explicit report workflow allowlists (submit: tenant administrator/engagement manager; approve: reviewer/tenant administrator; publish: tenant administrator only). All four workflows passed again on the updated candidate commit `92f5d4fb2523f56e2ea7bd3bda6f5237a02e1ad4`.
- A successful static build does not prove live identity integration, tenant isolation against a real database, or secure evidence handling.

## Stage 0 — Change and environment controls

- [ ] Keep the hardening branch and PR separate from `main` until reviewed.
- [ ] Require successful checks on the exact candidate commit; ignore checks from superseded commits.
- [ ] Do not merge, create a Production deployment, change Production aliases, or alter Production environment variables as part of staging preparation.
- [ ] Create a dedicated Vercel custom environment named `staging` in the dashboard and record its immutable environment identifier.
- [ ] Confirm SSO deployment protection is enabled and no Production domain or alias is attached.
- [ ] Use synthetic test data only. Do not copy customer, employee, or other personal data into staging.

## Stage 1 — Microsoft Entra ID

Create two app registrations in one tenant:

### SPA registration
- [ ] Single-tenant account type.
- [ ] Platform: Single-page application.
- [ ] Authorization Code with PKCE (S256).
- [ ] Exact staging redirect URI and exact post-logout redirect URI; no wildcards.
- [ ] No client secret, certificate private key, or credential embedded in browser assets.
- [ ] Delegated permission to the API's `access_as_user` scope with required admin consent.

### API registration
- [ ] Expose delegated scope `access_as_user`.
- [ ] Record the API Application (client) ID as the expected API audience.
- [ ] Restrict access to the intended tenant and approved SPA client.
- [ ] Configure tenant-specific v2 issuer and tenant-specific JWKS endpoint.

### Values to record (identifiers only)
- [ ] Directory (tenant) ID.
- [ ] SPA Application (client) ID.
- [ ] API Application (client) ID.
- [ ] Exact staging portal origin and redirect URIs.
- [ ] Exact HTTPS API base URL ending in `/api/v1`.

Do not put client secrets, private keys, access tokens, refresh tokens, or passwords in this checklist, Git, issues, or chat. Store any server-side credentials only in an approved secret manager.

## Stage 2 — Backend and database

- [ ] Provision a disposable PostgreSQL staging database with TLS certificate verification.
- [ ] Apply reviewed migrations from a clean database and verify rollback/restore procedure.
- [ ] Use a least-privilege database role; application runtime must not own schemas or bypass row-level security.
- [ ] Verify RLS is enabled and forced where appropriate for every tenant-owned table.
- [ ] Set tenant context transaction-locally; never reuse pooled connection tenant context across requests.
- [ ] Add negative integration tests: Tenant A cannot read, update, delete, export, or infer Tenant B records.
- [ ] Test revoked memberships, disabled accounts, missing tenant mapping, and role downgrade.
- [ ] Verify audit events for authentication, membership changes, authorization denials, exports, and administrative actions.
- [ ] Test backup restore into an isolated database and document retention.

## Stage 3 — Evidence and report safety

- [ ] Keep upload endpoints disabled until private object storage and quarantine are configured. While disabled, verify that upload requests are rejected, no object is persisted, and the portal clearly reports that upload is unavailable; retain the test result with commit SHA and timestamp.
- [ ] Use private buckets/containers; public ACLs and anonymous object access must be denied.
- [ ] Validate file size, extension, MIME type, and file signature; do not trust client-provided MIME.
- [ ] Generate opaque object keys; never use user filenames as storage paths.
- [ ] Malware-scan quarantined uploads before making them available to reviewers.
- [ ] Serve downloads only through short-lived authorization-checked URLs or an authenticated streaming endpoint.
- [ ] Verify cross-tenant download denial and audit every download.
- [ ] Keep report publication blocked until immutable archive, integrity verification, retention, and restore tests pass.

## Stage 4 — Security verification

- [ ] JWT negative tests reject wrong signature, wrong issuer, wrong audience, wrong tenant, expired/not-yet-valid token, v1 token, wrong `azp`, missing delegated scope, and app-only token.
- [ ] Confirm API rejects ID tokens used as bearer access tokens.
- [ ] Confirm CORS allows only the exact staging portal origin; no wildcard origin with credentials.
- [ ] Verify CSRF posture for any cookie-authenticated routes and security headers for the portal.
- [ ] Verify rate limits and bounded request/body sizes on authentication and sensitive endpoints.
- [ ] Check dependency advisories and lockfile integrity.
- [ ] Run static analysis and dynamic tests against the staging API; retain reports with commit SHA and timestamp.
- [ ] Review logs for accidental tokens, secrets, personal data, and uploaded file contents.

## Stage 5 — Staging acceptance record

Record the following before accepting staging:

| Evidence | Required value |
|---|---|
| Candidate commit | Exact full Git SHA |
| CI | All required workflows successful on that SHA |
| Entra tenant | Tenant ID (identifier only) |
| SPA/API registration | Client IDs (identifiers only) |
| Portal origin | Exact HTTPS origin |
| API endpoint | Exact HTTPS base URL |
| Database | Staging instance identifier; no password |
| RLS tests | Test report and pass/fail |
| Evidence storage | Private/quarantine/scanner test report when enabled; otherwise a test record proving upload is disabled and no object is persisted |
| Vercel environment | Custom environment ID and SSO confirmation |
| Reviewer | Named authorized reviewer and date |

Acceptance is blocked if any item is missing, if any security test fails, or if the deployment target cannot be proven to be the dedicated custom staging environment.

## Production remains out of scope

Production requires a separate explicit authorization, independent review, change window, backup/restore evidence, monitoring and incident-response readiness, and a reviewed rollback plan. Nothing in this document authorizes a merge or Production deployment.
