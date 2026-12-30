# Rust Portal ↔ API BFF Integration Contract

Status: engineering design; implementation and runtime validation are not yet complete.
Scope: PR #61, Rust-native portal and Rust/Axum API. This document is not evidence of deployment.

## Decision

Use the Rust portal as a same-origin backend-for-frontend (BFF) for the existing API. The browser talks only to the portal origin. The portal forwards a narrowly allowlisted set of authentication and API requests to a separately configured, trusted API origin. The API remains the sole authority for identity, session validity, tenant membership, role authorization, and row-level security.

This avoids exposing API credentials to browser JavaScript and makes the API's host-only `__Host-gl_session` and readable CSRF cookie belong to the browser-visible portal origin. Do not implement browser-side cross-origin cookie sharing or weaken cookie prefixes/attributes.

## Required request flow

1. Browser navigates to the portal's same-origin login route.
2. Portal forwards the request to API `GET /auth/entra/start`, without following redirects, and relays the API's Entra `Location` and each `Set-Cookie` header unchanged.
3. Entra redirects the browser to the API callback URI registered in Entra. The callback endpoint remains owned by the API.
4. API validates browser-bound state and nonce, consumes the OIDC transaction once, performs PKCE token exchange, validates the signed ID token, resolves an active local account, and creates the opaque server-side session.
5. API redirects to the configured portal origin and returns the session and CSRF cookies. The portal BFF relays all cookie headers without combining or rewriting them.
6. Browser sends same-origin portal requests. The BFF forwards the session cookie, exact browser Origin, and CSRF header to the API. The API validates the session, CSRF digest, active local identity, tenant membership, role, and RLS context.
7. Logout is forwarded to API `POST /auth/entra/logout` with Cookie, Origin, and `x-csrf-token`. API revokes the session and returns cookie-expiration headers, which the BFF relays unchanged.

## BFF implementation constraints

- Configure one explicit `PORTAL_API_BASE_URL`; never derive it from Host, Forwarded, X-Forwarded-Host, query parameters, or user input.
- Parse and validate the base URL at startup. Reject credentials, query, fragment, unsupported schemes, and unexpected path components. Require HTTPS in production; permit loopback HTTP only in development/test.
- Disable automatic redirect following in the upstream HTTP client. Redirects are part of the OIDC browser protocol and must be relayed to the browser.
- Expose only exact routes for Entra start, callback if required by the deployment topology, logout, and the known `/api/v1/*` API prefix. Never create a general-purpose URL proxy.
- Forward only an explicit header allowlist: Cookie, Origin, Accept, Content-Type, Authorization (only if the API contract requires bearer clients), and x-csrf-token. Do not forward Host, Connection, Transfer-Encoding, arbitrary Forwarded headers, or hop-by-hop headers.
- Preserve multiple Set-Cookie response headers as distinct values. Never join them with commas.
- Bound request and response body sizes and upstream connect/overall timeouts. Do not buffer unbounded bodies.
- Do not log Cookie, Authorization, CSRF, OIDC code, state, nonce, or token-exchange payloads. Redact query strings on authentication routes from tracing.
- Return a generic unavailable response on upstream connection failure; do not expose internal API hostnames or upstream error bodies.
- Keep the portal's restrictive CSP and security headers. Do not add browser JavaScript solely to hold authentication tokens.
- The API must continue enforcing exact Origin, duplicate-header rejection, CSRF, opaque session validation, tenant membership, role checks, and RLS. The BFF is transport, not an authorization layer.

## Required automated tests before claiming integration complete

1. Configuration rejects missing production API URL, credentials, fragments, query strings, invalid schemes, and non-HTTPS production URLs.
2. API URL cannot be overridden by Host, Forwarded, X-Forwarded-Host, path, query, or body input.
3. Login start relays the upstream 302/307 and both OIDC cookies without following the identity-provider redirect.
4. Callback/session response relays each Set-Cookie separately, preserving Secure, HttpOnly, SameSite, Path, Max-Age, and host-only semantics.
5. Browser session cookie is forwarded exactly once; duplicate Cookie headers fail closed.
6. Origin and CSRF headers are forwarded exactly once and unchanged; missing/duplicate values are rejected by the API.
7. Logout relays both cookie-expiration headers and does not claim success if upstream revocation fails.
8. API 401/403/404/429/5xx statuses are handled without leaking upstream response bodies or credentials.
9. Oversized requests and slow/unavailable upstreams are bounded and fail closed.
10. Tenant A cannot read or mutate Tenant B resources through the BFF; role-denial and RLS integration tests remain mandatory.
11. Authentication query parameters and all credential headers are absent from application logs.
12. BFF integration tests run against a local mock upstream; PostgreSQL/RLS tests continue against disposable PostgreSQL.

## Deployment gates

- Confirm the portal's public origin and API callback URI topology with the deployment administrator.
- Confirm the API's configured CORS_ORIGIN equals the browser-visible portal origin.
- Configure the API's registered Entra redirect URI and secret-manager-backed confidential client credentials.
- Use private network connectivity and verified TLS for the production API upstream.
- Validate cookie behavior in a real HTTPS staging environment before production.
- Keep the legacy portal until feature parity and migration evidence are approved.
- No production deployment, DNS change, secret provisioning, PR merge, or release is authorized by this design document.

## Current verified state

The API already implements Entra start/callback/logout, opaque server-side sessions, CSRF validation, and tenant-scoped authorization. The standalone Rust portal currently renders a server-side shell and is not yet wired to these API routes. This document defines the next implementation contract; it does not claim the BFF exists.
