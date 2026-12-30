//! PostgreSQL-backed storage for one-time OIDC authorization transactions.
//!
//! This repository calls only the narrowly granted database functions from
//! migration 010. The configured database connection must authenticate as a
//! member of `oidc_transaction_runtime`; it must not own or bypass RLS.

use std::sync::Arc;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use sqlx::{PgPool, postgres::PgPoolOptions};
use zeroize::Zeroizing;

use super::{
    pkce::{self, PkceError},
    transaction_crypto::{TransactionCryptoError, TransactionKeyring},
};

const DEFAULT_TRANSACTION_LIFETIME_SECONDS: i32 = 300;
const MAX_TRANSACTION_LIFETIME_SECONDS: i32 = 600;

#[derive(Debug, thiserror::Error)]
pub enum OidcTransactionRepositoryError {
    #[error("invalid OIDC state or nonce")]
    InvalidToken,
    #[error("OIDC transaction lifetime must be between 1 and 600 seconds")]
    InvalidLifetime,
    #[error("OIDC transaction PKCE generation failed")]
    Pkce(#[from] PkceError),
    #[error("OIDC transaction cryptographic operation failed")]
    Crypto(#[from] TransactionCryptoError),
    #[error("OIDC transaction database operation failed")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug)]
pub struct CreatedOidcTransaction {
    /// Public S256 challenge to include in the Entra authorization request.
    pub pkce_challenge: String,
}

#[derive(Debug)]
pub struct ConsumedOidcTransaction {
    pub key_id: String,
    pub verifier: Zeroizing<String>,
}

#[derive(Clone)]
pub struct OidcTransactionRepository {
    pool: PgPool,
    keyring: Arc<TransactionKeyring>,
}

impl OidcTransactionRepository {
    pub fn new(pool: PgPool, keyring: Arc<TransactionKeyring>) -> Self {
        Self { pool, keyring }
    }

    /// Persist a short-lived transaction. Only SHA-256 digests of state and
    /// nonce are sent to PostgreSQL; the PKCE verifier is AEAD-encrypted first.
    pub async fn create(
        &self,
        state: &str,
        nonce: &str,
    ) -> Result<CreatedOidcTransaction, OidcTransactionRepositoryError> {
        self.create_with_lifetime(
            state,
            nonce,
            DEFAULT_TRANSACTION_LIFETIME_SECONDS,
        )
        .await
    }

    pub async fn create_with_lifetime(
        &self,
        state: &str,
        nonce: &str,
        lifetime_seconds: i32,
    ) -> Result<CreatedOidcTransaction, OidcTransactionRepositoryError> {
        validate_token(state)?;
        validate_token(nonce)?;
        if !(1..=MAX_TRANSACTION_LIFETIME_SECONDS).contains(&lifetime_seconds) {
            return Err(OidcTransactionRepositoryError::InvalidLifetime);
        }

        let state_hash = digest(state);
        let nonce_hash = digest(nonce);
        let mut pair = pkce::generate()?;
        let verifier = Zeroizing::new(std::mem::take(&mut pair.verifier));
        let (key_id, envelope) = self.keyring.encrypt(&state_hash, &verifier)?;

        sqlx::query(
            "SELECT public.oidc_create_login_transaction($1, $2, $3, $4, $5)",
        )
        .bind(state_hash.as_slice())
        .bind(nonce_hash.as_slice())
        .bind(envelope)
        .bind(key_id)
        .bind(lifetime_seconds)
        .execute(&self.pool)
        .await?;

        Ok(CreatedOidcTransaction {
            pkce_challenge: pair.challenge,
        })
    }

    /// Atomically consume a transaction. A replay, expired transaction, or
    /// mismatched nonce returns Ok(None). Decryption failure is fail-closed:
    /// the database transaction remains consumed and no verifier is returned.
    pub async fn consume(
        &self,
        state: &str,
        nonce: &str,
    ) -> Result<Option<ConsumedOidcTransaction>, OidcTransactionRepositoryError> {
        validate_token(state)?;
        validate_token(nonce)?;

        let state_hash = digest(state);
        let nonce_hash = digest(nonce);

        let stored = sqlx::query_as::<_, (String, Vec<u8>)>(
            "SELECT encryption_key_id, pkce_verifier_envelope \
             FROM public.oidc_consume_login_transaction($1, $2)",
        )
        .bind(state_hash.as_slice())
        .bind(nonce_hash.as_slice())
        .fetch_optional(&self.pool)
        .await?;

        let Some((key_id, envelope)) = stored else {
            return Ok(None);
        };

        let verifier = self.keyring.decrypt(&key_id, &state_hash, &envelope)?;
        Ok(Some(ConsumedOidcTransaction { key_id, verifier }))
    }

    /// Build a bounded pool that sets the runtime role for every connection.
    /// The login role must be explicitly granted membership in
    /// oidc_transaction_runtime by database provisioning.
    pub async fn connect_runtime(
        database_url: &str,
        keyring: Arc<TransactionKeyring>,
    ) -> Result<Self, OidcTransactionRepositoryError> {
        let pool = PgPoolOptions::new()
            .max_connections(5)
            .min_connections(0)
            .acquire_timeout(std::time::Duration::from_secs(5))
            .after_connect(|connection, _meta| {
                Box::pin(async move {
                    sqlx::query("SET ROLE oidc_transaction_runtime")
                        .execute(connection)
                        .await?;
                    Ok(())
                })
            })
            .connect(database_url)
            .await?;

        Ok(Self::new(pool, keyring))
    }
}

fn validate_token(token: &str) -> Result<(), OidcTransactionRepositoryError> {
    // OIDC state and nonce are generated as 32 random bytes encoded with
    // unpadded base64url. Reject non-canonical values before database access.
    if token.len() != 43 || !token.is_ascii() {
        return Err(OidcTransactionRepositoryError::InvalidToken);
    }

    let decoded = URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| OidcTransactionRepositoryError::InvalidToken)?;
    if decoded.len() != 32 || URL_SAFE_NO_PAD.encode(decoded) != token {
        return Err(OidcTransactionRepositoryError::InvalidToken);
    }

    Ok(())
}

fn digest(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_tokens_without_retaining_plaintext() {
        let token = "a".repeat(43);
        let hash = digest(&token);
        assert_eq!(hash.len(), 32);
        assert_ne!(hash.as_slice(), token.as_bytes());
    }

    #[test]
    fn accepts_only_canonical_32_byte_base64url_tokens() {
        // Canonical base64url encoding of 32 bytes, each equal to 0x01.
        let valid = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        assert!(validate_token(valid).is_ok());

        for invalid in [
            "too-short".to_owned(),
            "a".repeat(42),
            "a".repeat(44),
            format!("{valid}="),
            format!("{valid}."),
            format!("{}+", "a".repeat(42)),
            format!("{}B", "A".repeat(42)),
        ] {
            assert!(
                validate_token(&invalid).is_err(),
                "non-canonical OIDC token was accepted: {invalid}"
            );
        }
    }

    #[test]
    fn generated_pkce_pair_has_valid_challenge() {
        let pair = pkce::generate().expect("secure random PKCE pair");
        assert!((43..=128).contains(&pair.verifier.len()));
        assert!(pkce::verify(&pair.verifier, &pair.challenge));
    }
}
