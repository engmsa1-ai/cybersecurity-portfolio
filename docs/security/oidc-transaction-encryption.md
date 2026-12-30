# OIDC transaction verifier encryption

## Implemented primitive

`backend-rust/src/auth/transaction_crypto.rs` implements ChaCha20-Poly1305
authenticated encryption for the short-lived PKCE verifier stored with an OIDC
login transaction.

The binary envelope is:

`12-byte nonce || ciphertext || 16-byte authentication tag`

The verifier is authenticated with additional data containing a fixed
application/domain separator, the non-secret encryption key ID, and the
32-byte SHA-256 digest of the transaction's OIDC state. This prevents an
envelope from being moved to another transaction or interpreted by another
application context. The database stores only the opaque envelope and key ID.

The module validates the verifier against the PKCE syntax before encryption
and after decryption. Decrypted plaintext is returned in a zeroizing string.
The in-memory encryption key is zeroized when the cipher is dropped.

## Key handling contract

- Generate a fresh, cryptographically random 256-bit key outside the application.
- Store the unpadded base64url representation in the deployment secret manager.
- Pass the key and its non-secret key ID to `TransactionCipher::from_base64url`.
- Never commit key material, put it in migration SQL, log it, or return it to a browser.
- Use a unique key ID for every key version.
- Retain retired keys only for the maximum lifetime of transactions encrypted by
  them, plus a small operational safety window; then securely retire them.
- Do not reuse this key for cookies, JWT signing, database encryption, or other
  cryptographic purposes.

## Current limitations / release gates

The cipher and an in-memory keyring are implemented as cryptographic primitives, not an activated login flow. The keyring encrypts with the configured active key and decrypts only with the exact retained key ID. The keyring is not yet wired to a deployment secret manager. Migration 010 provisions a NOLOGIN/NOBYPASSRLS executor and runtime role, an executor-only RLS policy, and two narrowly granted SECURITY DEFINER functions. The runtime role has function EXECUTE only and no direct table privileges. The Rust SQLx repository now calls these functions using the restricted runtime role. A browser-binding cookie primitive is also implemented in the portal token module, but the authorization and callback routes do not yet use it. Login must remain disabled until secret-manager integration, routes, and end-to-end tests are complete.

Migration 010 implements creation and atomic one-time consumption using a conditional UPDATE ... RETURNING matched on both state and nonce digests and unexpired/unconsumed status. A disposable-PostgreSQL integration test exercises wrong-nonce rejection and replay rejection under the restricted runtime role. A Rust integration test also covers PKCE redemption and concurrent one-time consumption. CI must pass on the latest HEAD before these results are treated as release evidence. Before enabling the flow, wire key loading from the deployment secret manager and test operational rotation and retirement. The callback must validate state, expiry, single-use
consumption, PKCE, nonce, issuer, audience, and signature before creating a
session.

## Rust repository integration

`backend-rust/src/auth/transaction_repository.rs` calls only the two
restricted PostgreSQL functions. It hashes state and nonce before database
access, creates an RFC 7636 PKCE pair, encrypts the verifier before insert,
and returns only the S256 challenge to the authorization-request caller.
The callback path consumes by both digests, then decrypts the verifier using
the exact key ID returned by PostgreSQL. A replay, expiry, or nonce mismatch
returns no transaction. Decryption failure is fail-closed after consumption.

`connect_runtime` creates a bounded SQLx pool and executes
`SET ROLE oidc_transaction_runtime` for each connection. Deployment must
grant the application's dedicated database login membership in that role;
the login must not own the transaction table or have RLS bypass privileges.

The PostgreSQL migration workflow now provisions a disposable, restricted
login and runs `backend-rust/tests/oidc_transaction_repository.rs` against
the migrated database. The integration test checks PKCE redemption, wrong
nonce rejection, replay rejection, and two concurrent consume attempts.
The workflow result is the authority for whether these checks pass.

## Browser binding cookie primitive

`portal-rust/src/session_tokens.rs` now provides a short-lived
`__Host-gl_oidc_state` cookie with `Path=/`, `Secure`, `HttpOnly`, and
`SameSite=Lax`. Lax permits the identity provider's top-level GET callback
navigation; the cookie is host-only due to the `__Host-` prefix. Lifetime is
bounded to 600 seconds. Parsing rejects malformed or duplicate cookie names,
and `oidc_state_matches` validates canonical state tokens and compares the
callback parameter to the cookie using constant-time equality.

These are primitives only. The start-login and callback HTTP routes must still
set and clear the cookie, consume the transaction, validate the complete OIDC
response, and create the server-side session.

## Entra authorization URL builder

`backend-rust/src/auth/authorization_request.rs` builds the Microsoft Entra
v2 authorization-code URL with `response_mode=query`, a fixed OIDC scope set,
state, nonce, and PKCE S256 challenge. Tenant and client identifiers must be
UUID-shaped. Redirect URI validation requires HTTPS, a host, no userinfo,
query, or fragment, a bounded length, and an exact parse/serialization match.
The builder does not perform code exchange or callback validation and is not
yet mounted on an HTTP route. Unit tests cover parameter construction and
malformed/ambiguous redirect rejection.

## Entra authorization-code token exchange

`backend-rust/src/auth/token_exchange.rs` adds a tenant-pinned confidential
client for the v2 token endpoint. The client secret is supplied by the caller
as a zeroizing value; it is not loaded from a plain configuration file or
logged. The HTTP client disables redirects, requires HTTPS, uses a ten-second
timeout, and bounds the response body to 64 KiB and the ID token to 16 KiB.
The exchange sends the exact configured redirect URI and the transaction's
PKCE verifier. It returns only a zeroizing ID-token value for immediate
validation. The client is not yet wired to a callback route or a production
secret manager.

## ID-token validation

`OidcVerifier::verify_id_token` is separate from the existing access-token
verifier. It uses the pinned tenant JWKS and RS256 key checks, validates the
tenant-specific issuer, web-client audience, expiration, not-before and
issued-at bounds, tenant ID, token version, and exact transaction nonce using
constant-time comparison. It enforces `azp` when present and requires the
configured client ID as `azp` for multiple audiences. It deliberately does
not require delegated API scopes on an ID token. Tests cover a valid token,
nonce mismatch/missing nonce, wrong audience, wrong `azp`, and multiple
audiences without `azp`.

## Browser-bound nonce cookie

The portal now has a dedicated `__Host-gl_oidc_nonce` cookie primitive in addition to the state cookie. It is host-only, `Secure`, `HttpOnly`, `SameSite=Lax`, and limited to the same ten-minute OIDC window. The parser rejects duplicate or non-canonical values, and the matcher uses constant-time comparison. This gives the callback a browser-bound nonce value to pass to the atomic transaction consume operation; HTTP route wiring and cookie issuance/clearing remain outstanding.

## Strict authorization callback query parser

`portal-rust/src/oidc_callback.rs` adds a dependency-free parser for the
Entra `response_mode=query` callback. It enforces an 8 KiB query bound and a
small field-count bound, rejects duplicate and unknown parameters, treats
provider error responses as a generic failure, validates the authorization
code shape and canonical 256-bit state token, and rejects malformed percent
encoding and invalid UTF-8. The optional `session_state` field is bounded.
The parser does not authenticate the user and does not consume a transaction.
The HTTP callback must still compare the state cookie, compare the nonce
cookie with the transaction nonce, atomically consume the transaction, redeem
the code using PKCE, validate the signed ID token, and only then create a
local session. Dedicated unit tests cover normal, duplicate, malformed,
oversized, provider-error, and unsupported-parameter cases.
