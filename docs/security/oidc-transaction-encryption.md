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

The cipher and an in-memory keyring are implemented as cryptographic primitives, not an activated login flow. The keyring encrypts with the configured active key and decrypts only with the exact retained key ID. Neither is yet wired to a deployment secret manager, PostgreSQL transaction repository, atomic consume operation, browser binding cookie, authorization URL, or Entra callback. Migration 010 now provisions a NOLOGIN/NOBYPASSRLS executor and runtime role, an executor-only RLS policy, and two narrowly granted SECURITY DEFINER functions. The runtime role has function EXECUTE only and no direct table privileges. The Rust application is not yet connected to these functions. Login must remain disabled
until those components and their integration tests are complete.

Migration 010 implements creation and atomic one-time consumption using a conditional UPDATE ... RETURNING matched on both state and nonce digests and unexpired/unconsumed status. A disposable-PostgreSQL integration test now exercises wrong-nonce rejection and replay rejection under the restricted runtime role. CI execution remains pending. Before enabling the flow, wire key loading from the deployment secret manager and connect the Rust repository to these functions; test operational rotation and retirement. The callback must validate state, expiry, single-use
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
