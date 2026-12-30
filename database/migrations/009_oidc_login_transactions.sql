-- One-time server-side OIDC authorization transactions.
-- State and nonce are stored only as SHA-256 digests. The PKCE verifier must
-- be encrypted by the application with an independently managed AEAD key;
-- this table deliberately stores only the opaque encrypted envelope.
-- No runtime grants are issued here. RLS is enabled and forced with no
-- policies, so access remains denied until reviewed runtime functions/roles exist.
BEGIN;

CREATE TABLE oidc_login_transactions (
  state_hash bytea PRIMARY KEY,
  nonce_hash bytea NOT NULL,
  pkce_verifier_envelope bytea NOT NULL,
  encryption_key_id text NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  consumed_at timestamptz,
  CONSTRAINT oidc_login_state_hash_length
    CHECK (octet_length(state_hash) = 32),
  CONSTRAINT oidc_login_nonce_hash_length
    CHECK (octet_length(nonce_hash) = 32),
  CONSTRAINT oidc_login_pkce_envelope_minimum_length
    CHECK (octet_length(pkce_verifier_envelope) >= 71),
  CONSTRAINT oidc_login_encryption_key_id_length
    CHECK (length(encryption_key_id) BETWEEN 1 AND 64),
  CONSTRAINT oidc_login_expiry_after_creation
    CHECK (expires_at > created_at),
  CONSTRAINT oidc_login_maximum_lifetime
    CHECK (expires_at <= created_at + interval '10 minutes'),
  CONSTRAINT oidc_login_consumption_after_creation
    CHECK (consumed_at IS NULL OR consumed_at >= created_at),
  CONSTRAINT oidc_login_consumption_before_expiry
    CHECK (consumed_at IS NULL OR consumed_at < expires_at)
);

CREATE INDEX oidc_login_transactions_expiry_idx
  ON oidc_login_transactions (expires_at);

ALTER TABLE oidc_login_transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE oidc_login_transactions FORCE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE oidc_login_transactions FROM PUBLIC;

COMMENT ON TABLE oidc_login_transactions IS
  'Short-lived one-time OIDC login transactions. State and nonce are SHA-256 digests; the PKCE verifier must be stored only as an application-encrypted AEAD envelope. RLS is forced and no policies or runtime grants are provisioned by this migration.';
COMMENT ON COLUMN oidc_login_transactions.pkce_verifier_envelope IS
  'Application-encrypted AEAD envelope containing nonce || ciphertext || authentication tag; never store a plaintext PKCE verifier.';
COMMENT ON COLUMN oidc_login_transactions.encryption_key_id IS
  'Non-secret key identifier used to select the active server-side AEAD key; never store key material here.';

COMMIT;
