# Rust Portal ↔ API BFF Integration Contract

Status: initial Rust BFF transport implemented; CI and staging validation are pending. Tenant-backed UI workflows and production integration remain incomplete.
Scope: PR #61, Rust-native portal and Rust/Axum API. This document is not evidence of deployment.

## Decision

Use the Rust portal as a same-origin backend-for-frontend (BFF) for the existing API. The browser talks only to the portal origin. The portal forwards a narrowly allowlisted set of authentication and API requests to a separately configured, trusted API origin. The API remains the sole authority for identity, session validity, tenant membership, role authorization, and row-level security.

This avoids exposing API credentials to browser JavaScript and makes the API's host-only `__Host-gl_session` and readable CSRF cookie belong to the browser-visible portal origin. Do not implement browser-side cross-origin cookie sharing or weaken cookie prefixes/attributes.

## Required request flow

1. Browser navigates to the portal's same-origin login route.
2. Portal forwards the request to API `GET /auth/entra/start`, without following redirects, and relays the API's Entra `Location` and each `Set-Cookie` header unchanged.
3. Entra redirects the browser to the portal's same-origin `/auth/entra/callback` route. The BFF forwards the callback query and OIDC transaction cookies to the API callback endpoint; the API's registered `OIDC_REDIRECT_URI` must exactly equal this public portal callback URI.
4. API validates browser-bound state and nonce, consumes the OIDC transaction once, performs PKCE token exchange using that same redirect URI, validates the signed ID token, resolves an active local account, and creates the opaque server-side session.
5. API redirects to `CORS_ORIGIN` (the portal origin) and returns the session and CSRF cookies. The BFF relays each cookie header unchanged, so the browser stores host-only `__Host-` cookies for the portal host.
6. Browser sends same-origin portal requests. The BFF forwards the session cookie, exact browser Origin, and CSRF header to the API. The API validates the session, CSRF digest, active local identity, tenant membership, role, and RLS context.
7. Logout is forwarded to API `POST /auth/entra/logout` with Cookie, Origin, and `x-csrf-token`. API revokes the session and returns cookie-expiration headers, which the BFF relays unchanged.

## BFF implementation constraints

- Configure one explicit `PORTAL_API_BASE_URL`; never derive it from Host, Forwarded, X-Forwarded-Host, query parameters, or user input.
- Parse and validate the base URL at startup. Reject credentials, query, fragment, unsupported schemes, and unexpected path components. Require HTTPS in production; permit loopback HTTP only in development/test.
- Disable automatic redirect following in the upstream HTTP client. Redirects are part of the OIDC browser protocol and must be relayed to the browser.
- Expose only `/auth/entra/start`, `/auth/entra/callback`, `/auth/entra/logout`, and the known `/api/v1/*` API prefix. Never create a general-purpose URL proxy.
- Enforce protocol methods at the BFF boundary: GET for Entra start/callback, POST for logout, and only GET/POST/PATCH/PUT/DELETE for `/api/v1/*`; reject method mismatches before upstream I/O.
- Forward only an explicit header allowlist: Cookie, Origin, Accept, Content-Type, Authorization (only if the API contract requires bearer clients), and x-csrf-token. Do not forward Host, Connection, Transfer-Encoding, arbitrary Forwarded headers, or hop-by-hop headers.
- Preserve multiple Set-Cookie response headers as distinct values. Never join them with commas.
- Bound request and response body sizes and upstream connect/overall timeouts. Do not buffer unbounded bodies. The current transport requires a declared Content-Length for non-empty/non-redirect responses and fails closed when it is absent or inconsistent; confirm this matches the API's response framing before staging.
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
8. API status codes and allowlisted headers are relayed; API-defined 4xx bodies are preserved, while 5xx bodies are replaced with a generic message. Verify that every API 4xx body is safe for browser display.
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

## Current implementation state

The Rust portal now contains a bounded `reqwest` BFF transport with automatic redirects disabled, an explicit request-header allowlist, response-header allowlisting, separate `Set-Cookie` relay, request/response size limits, connection/overall timeouts, and generic upstream 5xx bodies. The BFF also enforces exact Entra route/method combinations and a normalized-path allowlist for upstream targets. The four same-origin route handlers are mounted by the portal executable. The API remains responsible for OIDC, session validation, CSRF, tenant authorization, and RLS. Unit tests cover trusted-origin enforcement, normalized path and method allowlists, request-header filtering, multiple cookie preservation, Entra redirect relay, callback session/CSRF cookie relay, logout session/Origin/CSRF forwarding, oversized request rejection, 401 and 429 client-error pass-through (including Retry-After), and generic 5xx error handling.

The portal reads `PORTAL_API_BASE_URL` at startup. Production requires HTTPS; development/test permits HTTP only for loopback hosts. The release-candidate container smoke test supplies a non-routable HTTPS URL solely to validate startup and static routes. Production requires a real private API origin and the API's `CORS_ORIGIN` to equal the public portal origin. The API's `OIDC_REDIRECT_URI` and Entra app registration must use the public portal callback URL `/auth/entra/callback`, which the BFF forwards to the API callback. This arrangement is required for host-only `__Host-` cookies to be set for the browser-visible portal host.

This is transport integration, not complete product integration: tenant-scoped SSR pages, login/logout user experience, complete API workflow parity, full negative authorization coverage through the BFF, and real HTTPS staging validation remain outstanding. No deployment or release is implied.
