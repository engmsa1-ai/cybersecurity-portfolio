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

The cipher and an in-memory keyring are implemented as cryptographic primitives, not an activated login flow. The keyring encrypts with the configured active key and decrypts only with the exact retained key ID. Neither is yet wired to a deployment secret manager, PostgreSQL transaction repository, atomic consume operation, browser binding cookie, authorization URL, or Entra callback. No runtime database privileges or RLS
policies have been added for the transaction table. Login must remain disabled
until those components and their integration tests are complete.

Before enabling the flow, wire key loading from the deployment secret manager, test operational rotation and retirement, and perform create/consume in a single PostgreSQL transaction with row locking or an atomic conditional UPDATE ... RETURNING. The callback must validate state, expiry, single-use
consumption, PKCE, nonce, issuer, audience, and signature before creating a
session.
