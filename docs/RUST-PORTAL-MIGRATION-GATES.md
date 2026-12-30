# Rust portal migration: authentication and feature-parity gates

## Purpose

This document is the implementation contract for replacing the existing browser portal with the Rust/Axum server-rendered portal. A successful Rust build or a passing API test suite is not proof that the portal replacement is complete.

## Current verified boundary

- `portal-rust` currently renders a Persian RTL navigation shell, serves a local stylesheet, applies response security headers, limits request bodies, enforces a request timeout, and exposes a liveness endpoint.
- `backend-rust` validates Microsoft Entra access tokens on API requests and applies tenant membership and role checks in its API handlers.
- The existing `portal/` is a browser-based OIDC client. It stores OIDC user state in browser session storage and sends bearer access tokens to the API.
- The Rust API now implements the Entra Authorization Code + PKCE callback, consumes one-time OIDC transactions, validates the signed ID token and nonce, resolves an active local account, and issues an opaque server-side session with Secure host-only session and CSRF cookies.
- The Rust portal still does not validate those session cookies on page/API requests, enforce CSRF on state-changing routes, implement logout, or provide a tenant-aware backend-for-frontend and the existing business workflows.
- Consequently, the current Rust portal is a migration foundation, not a functional replacement.

## Required authentication architecture

The target is a confidential server-side web application using Microsoft Entra ID Authorization Code flow with PKCE.

1. **Start login**: create a cryptographically random, single-use `state`, `nonce`, and PKCE verifier/challenge. Bind the transaction to a short-lived pre-authentication cookie with `Secure`, `HttpOnly`, and an appropriate `SameSite` value. Never accept a client-supplied redirect destination.
2. **Callback validation**: compare and consume `state` exactly once; validate the authorization response; exchange the code only from the server; validate issuer, tenant, audience, signature, expiry, nonce, and token claims using trusted Entra metadata/JWKS. Reject replayed or expired transactions.
3. **Session creation**: create a new opaque random session identifier after successful authentication. Store only a cryptographic hash of the identifier in PostgreSQL; keep access/refresh tokens server-side and encrypted at rest if token persistence is required. Do not put tokens in HTML, URLs, browser storage, or logs.
4. **Cookie policy**: issue a host-only session cookie with `Secure`, `HttpOnly`, `SameSite=Lax` (or stricter when compatible), and `Path=/`; do not set a broad `Domain`. Rotate the session identifier at login and privilege changes.
5. **CSRF**: require a session-bound anti-CSRF token on every state-changing request and validate `Origin` against the configured exact public origin. SameSite cookies and Origin checks are defense-in-depth, not a replacement for a CSRF token.
6. **Authorization**: resolve the authenticated account and active tenant memberships from PostgreSQL on the server. Re-check membership and role on every protected operation; never trust tenant IDs, role names, or user IDs supplied by browser state.
7. **Logout**: revoke/clear the server-side session, expire the cookie, and use a fixed allowlisted Entra post-logout redirect. Session expiry and revocation must take effect across application instances.
8. **Operations**: redact authorization codes, tokens, cookies, PKCE values, and session identifiers from logs and traces. Apply bounded request sizes, timeouts, rate limits, and explicit cache prevention to authentication endpoints.

The portal must not implement a home-grown cryptographic protocol. Use maintained libraries and standards-compliant primitives, and validate the exact Entra app registration and redirect URI configuration in a non-production environment.

## Server-side route contract

| Route | Method | Required behavior |
| --- | --- | --- |
| `/auth/entra/start` | GET | Create a one-time OIDC transaction and redirect to the fixed Entra authority |
| `/auth/entra/callback` | GET | Validate and consume transaction, exchange code server-side, validate ID token, create session |
| `/auth/logout` | POST | CSRF-protected logout and server-side session revocation |
| `/auth/session` | GET | Return minimal display identity and permitted tenant memberships; never return tokens |
| `/` and `/portal/{section}` | GET | Render only after session validation; anonymous requests redirect to login |
| `/portal/tenant` | POST | CSRF-protected tenant selection; verify active membership server-side |

All callback and authentication responses must use `Cache-Control: no-store`. Error responses must not disclose whether an account, tenant, or session exists.

## Feature-parity checklist

| Existing portal capability | Rust replacement requirement |
| --- | --- |
| OIDC login/logout | Server-side Entra authorization-code flow, PKCE, secure session, CSRF, logout |
| Tenant selector | Membership-backed tenant selection, server-side authorization on every request |
| Engagements | List, create, select, and show correct empty/error states |
| Findings | List, create, severity display, remediation-action creation |
| Controls | List definitions and assessments, create assessment, independent review |
| Evidence | Register and list metadata; do not expose upload until private storage and malware scanning are operational |
| Reports | Draft creation, preview, PDF download, submit/review/approve workflow with separation of duties |
| Audit | Tenant-scoped audit event listing with role checks |
| Members | Admin-only listing, role/status updates, last-admin protection |
| Assignments | List, create, and revoke assignments with tenant/engagement authorization |
| Accessibility | RTL semantics, keyboard navigation, focus management, form labels, error announcements, reduced motion |
| Security | CSP compatible with server rendering, no token exposure, CSRF, session fixation protection, tenant isolation, safe logging |

## Acceptance gates before deleting the existing portal

- Automated OIDC tests cover invalid state, replay, nonce mismatch, issuer/audience mismatch, expired code, key rotation, and provider outage.
- Session tests cover cookie flags, session rotation, expiry, revocation, concurrent requests, and multi-instance persistence.
- CSRF tests prove state-changing requests fail without a valid token and fail for an untrusted Origin.
- Authorization tests cover every role and cross-tenant access, including direct URL requests.
- Contract tests compare all required API request/response shapes with the current portal behavior.
- End-to-end tests cover all rows in the feature-parity table, including failure and empty states.
- Accessibility checks include keyboard-only operation and automated semantic checks.
- Release candidate scans, Rust lint/tests, PostgreSQL/RLS integration tests, dependency audits, and artifact checks all pass on the exact candidate commit.
- The Rust workspace has a reviewed and committed `Cargo.lock`; release and audit workflows use that exact lockfile without resolving a fresh dependency graph during each run.
- The repository toolchain file, CI-installed Rust compiler/Cargo, and pinned Rust container builder images use the same Rust `1.94.1` patch release; CI asserts the compiler and Cargo versions before compilation.
- The manual lockfile refresh workflow regenerates the workspace lock twice against the same registry snapshot, compares the results, validates locked metadata and compilation, then commits the reviewed candidate lockfile to the selected branch.
- Portal startup configuration rejects invalid addresses, zero/invalid ports, unsupported environments, and non-container-accessible production binds; SIGTERM and SIGINT complete graceful shutdown.
- Every portal route and static asset is verified to receive the restrictive CSP and anti-cache/security headers.
- The Rust portal container builds from the committed Dockerfile, runs as UID/GID `10001:10001` in a `scratch` image, and passes an HTTP smoke test for liveness, RTL rendering, CSP, and frame protection.
- Both runtime images expose OCI source and exact source-revision labels and declare SIGTERM as their stop signal; the release workflow verifies portal image provenance against the candidate commit.
- Docker build contexts exclude local secrets, private keys/certificates, Git metadata, and generated build/dependency directories.
- Portal container smoke tests cover the static CSS content type/security headers and an explicit HTTP 404 for unknown routes.
- Portal container smoke tests run with a read-only root filesystem, all Linux capabilities dropped, `no-new-privileges`, and explicit PID, memory, and CPU limits; CI inspects and verifies those runtime settings.
- Staging validation confirms real Entra registration, HTTPS cookie behavior, database migrations, backups, monitoring, and incident procedures.

Until every gate is evidenced, retain the existing portal and keep the Rust portal clearly labelled as an incomplete migration foundation. No production deployment is authorized by this document.
