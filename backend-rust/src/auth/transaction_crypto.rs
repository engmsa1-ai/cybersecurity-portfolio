//! Authenticated encryption for short-lived OIDC PKCE verifier envelopes.
//!
//! The key is supplied by the deployment secret manager as a canonical
//! unpadded base64url-encoded 256-bit key. This module does not read process
//! environment variables and never persists key material.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chacha20poly1305::{
    ChaCha20Poly1305, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use std::collections::HashMap;

use zeroize::{Zeroize, Zeroizing};

use super::pkce;

const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 12;
const TAG_BYTES: usize = 16;
const MIN_ENVELOPE_BYTES: usize = NONCE_BYTES + 43 + TAG_BYTES;
const AAD_DOMAIN: &[u8] = b"global-line:oidc-login-transaction:v1:";

pub struct TransactionCipher {
    key_id: String,
    key: [u8; KEY_BYTES],
}

impl Drop for TransactionCipher {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TransactionCryptoError {
    #[error("invalid encryption key encoding or length")]
    InvalidKey,
    #[error("invalid encryption key identifier")]
    InvalidKeyId,
    #[error("invalid PKCE verifier")]
    InvalidVerifier,
    #[error("invalid OIDC transaction binding")]
    InvalidBinding,
    #[error("cryptographically secure random generation failed")]
    RandomGenerationFailed,
    #[error("authenticated encryption failed")]
    EncryptionFailed,
    #[error("authenticated decryption failed")]
    DecryptionFailed,
    #[error("invalid encryption keyring configuration")]
    InvalidKeyring,
    #[error("unknown encryption key identifier")]
    UnknownKeyId,
}

impl TransactionCipher {
    /// Construct a cipher from a canonical unpadded base64url 256-bit key.
    /// The caller must obtain the encoded key from a secret manager, not source control.
    pub fn from_base64url(
        key_id: impl Into<String>,
        encoded_key: &str,
    ) -> Result<Self, TransactionCryptoError> {
        let key_id = key_id.into();
        if !valid_key_id(&key_id) {
            return Err(TransactionCryptoError::InvalidKeyId);
        }

        if encoded_key.len() != 43 || !encoded_key.bytes().all(is_base64url_ascii) {
            return Err(TransactionCryptoError::InvalidKey);
        }

        let mut decoded = URL_SAFE_NO_PAD
            .decode(encoded_key)
            .map_err(|_| TransactionCryptoError::InvalidKey)?;
        if decoded.len() != KEY_BYTES || URL_SAFE_NO_PAD.encode(&decoded) != encoded_key {
            decoded.zeroize();
            return Err(TransactionCryptoError::InvalidKey);
        }

        let mut key = [0_u8; KEY_BYTES];
        key.copy_from_slice(&decoded);
        decoded.zeroize();

        Ok(Self { key_id, key })
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Encrypt a valid PKCE verifier, binding it to the 32-byte state digest.
    /// Envelope format: 12-byte nonce || ciphertext || 16-byte Poly1305 tag.
    pub fn encrypt(
        &self,
        state_hash: &[u8],
        verifier: &str,
    ) -> Result<Vec<u8>, TransactionCryptoError> {
        validate_binding(state_hash)?;
        if pkce::challenge_for_verifier(verifier).is_none() {
            return Err(TransactionCryptoError::InvalidVerifier);
        }

        let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
            .map_err(|_| TransactionCryptoError::InvalidKey)?;
        let mut nonce_bytes = [0_u8; NONCE_BYTES];
        getrandom::getrandom(&mut nonce_bytes)
            .map_err(|_| TransactionCryptoError::RandomGenerationFailed)?;

        let aad = self.aad(state_hash);
        let ciphertext = cipher
            .encrypt(
                Nonce::from_slice(&nonce_bytes),
                Payload {
                    msg: verifier.as_bytes(),
                    aad: &aad,
                },
            )
            .map_err(|_| TransactionCryptoError::EncryptionFailed)?;

        let mut envelope = Vec::with_capacity(NONCE_BYTES + ciphertext.len());
        envelope.extend_from_slice(&nonce_bytes);
        envelope.extend_from_slice(&ciphertext);
        nonce_bytes.zeroize();
        Ok(envelope)
    }

    /// Decrypt only when key id and state digest match the values stored for this transaction.
    /// The returned plaintext is zeroized when dropped.
    pub fn decrypt(
        &self,
        stored_key_id: &str,
        state_hash: &[u8],
        envelope: &[u8],
    ) -> Result<Zeroizing<String>, TransactionCryptoError> {
        validate_binding(state_hash)?;
        if stored_key_id != self.key_id {
            return Err(TransactionCryptoError::DecryptionFailed);
        }
        if envelope.len() < MIN_ENVELOPE_BYTES {
            return Err(TransactionCryptoError::DecryptionFailed);
        }

        let (nonce_bytes, ciphertext) = envelope.split_at(NONCE_BYTES);
        let cipher = ChaCha20Poly1305::new_from_slice(&self.key)
            .map_err(|_| TransactionCryptoError::InvalidKey)?;
        let aad = self.aad(state_hash);
        let plaintext = cipher
            .decrypt(
                Nonce::from_slice(nonce_bytes),
                Payload {
                    msg: ciphertext,
                    aad: &aad,
                },
            )
            .map_err(|_| TransactionCryptoError::DecryptionFailed)?;

        let plaintext = Zeroizing::new(plaintext);
        let verifier = std::str::from_utf8(&plaintext)
            .map_err(|_| TransactionCryptoError::DecryptionFailed)?;
        if pkce::challenge_for_verifier(verifier).is_none() {
            return Err(TransactionCryptoError::DecryptionFailed);
        }

        let owned = String::from_utf8(plaintext.to_vec())
            .map_err(|_| TransactionCryptoError::DecryptionFailed)?;
        Ok(Zeroizing::new(owned))
    }

    fn aad(&self, state_hash: &[u8]) -> Vec<u8> {
        let mut aad =
            Vec::with_capacity(AAD_DOMAIN.len() + self.key_id.len() + 1 + state_hash.len());
        aad.extend_from_slice(AAD_DOMAIN);
        aad.extend_from_slice(self.key_id.as_bytes());
        aad.push(b':');
        aad.extend_from_slice(state_hash);
        aad
    }
}

/// In-memory keyring supporting decrypt-with-old-key / encrypt-with-active-key rotation.
pub struct TransactionKeyring {
    active_key_id: String,
    keys: HashMap<String, TransactionCipher>,
}

impl TransactionKeyring {
    /// Build a keyring from active and retained historical keys.
    /// Key IDs must be unique and the active key must be present.
    pub fn new(
        active_key_id: impl Into<String>,
        ciphers: impl IntoIterator<Item = TransactionCipher>,
    ) -> Result<Self, TransactionCryptoError> {
        let active_key_id = active_key_id.into();
        if !valid_key_id(&active_key_id) {
            return Err(TransactionCryptoError::InvalidKeyring);
        }

        let mut keys = HashMap::new();
        for cipher in ciphers {
            let key_id = cipher.key_id().to_owned();
            if keys.insert(key_id, cipher).is_some() {
                return Err(TransactionCryptoError::InvalidKeyring);
            }
        }

        if !keys.contains_key(&active_key_id) {
            return Err(TransactionCryptoError::InvalidKeyring);
        }

        Ok(Self {
            active_key_id,
            keys,
        })
    }

    /// Load an explicitly provisioned keyring from process environment.
    ///
    /// OIDC_TRANSACTION_ACTIVE_KEY_ID selects the encryption key for new
    /// transactions. OIDC_TRANSACTION_KEYS is a comma-separated list of
    /// key-id:canonical-base64url-256-bit-key entries. Values must come from
    /// the deployment secret manager; never commit them to source control.
    pub fn from_env() -> Result<Self, TransactionCryptoError> {
        let active_key_id = std::env::var("OIDC_TRANSACTION_ACTIVE_KEY_ID")
            .map_err(|_| TransactionCryptoError::InvalidKeyring)?;
        let encoded_keys = std::env::var("OIDC_TRANSACTION_KEYS")
            .map_err(|_| TransactionCryptoError::InvalidKeyring)?;
        Self::from_encoded_keys(&active_key_id, &encoded_keys)
    }

    /// Parse the bounded keyring payload supplied by deployment configuration.
    pub fn from_encoded_keys(
        active_key_id: &str,
        encoded_keys: &str,
    ) -> Result<Self, TransactionCryptoError> {
        if encoded_keys.is_empty() || encoded_keys.len() > 16_384 {
            return Err(TransactionCryptoError::InvalidKeyring);
        }

        let mut ciphers = Vec::new();
        for entry in encoded_keys.split(',') {
            let (key_id, encoded_key) = entry
                .split_once(':')
                .ok_or(TransactionCryptoError::InvalidKeyring)?;
            if key_id.is_empty() || encoded_key.is_empty() {
                return Err(TransactionCryptoError::InvalidKeyring);
            }
            ciphers.push(TransactionCipher::from_base64url(key_id, encoded_key)?);
            if ciphers.len() > 8 {
                return Err(TransactionCryptoError::InvalidKeyring);
            }
        }

        Self::new(active_key_id, ciphers)
    }

    pub fn active_key_id(&self) -> &str {
        &self.active_key_id
    }

    /// Always encrypt new transactions with the active key.
    pub fn encrypt(
        &self,
        state_hash: &[u8],
        verifier: &str,
    ) -> Result<(String, Vec<u8>), TransactionCryptoError> {
        let cipher = self
            .keys
            .get(&self.active_key_id)
            .ok_or(TransactionCryptoError::InvalidKeyring)?;
        let envelope = cipher.encrypt(state_hash, verifier)?;
        Ok((self.active_key_id.clone(), envelope))
    }

    /// Decrypt using only the exact key version recorded with the transaction.
    pub fn decrypt(
        &self,
        stored_key_id: &str,
        state_hash: &[u8],
        envelope: &[u8],
    ) -> Result<Zeroizing<String>, TransactionCryptoError> {
        let cipher = self
            .keys
            .get(stored_key_id)
            .ok_or(TransactionCryptoError::UnknownKeyId)?;
        cipher.decrypt(stored_key_id, state_hash, envelope)
    }
}

fn validate_binding(state_hash: &[u8]) -> Result<(), TransactionCryptoError> {
    if state_hash.len() != 32 {
        return Err(TransactionCryptoError::InvalidBinding);
    }
    Ok(())
}

fn valid_key_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn is_base64url_ascii(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cipher() -> TransactionCipher {
        let key = [0x42_u8; KEY_BYTES];
        TransactionCipher::from_base64url("test-key-v1", &URL_SAFE_NO_PAD.encode(key))
            .expect("valid test key")
    }

    fn verifier() -> &'static str {
        "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    }

    #[test]
    fn encrypts_and_decrypts_verifier_with_state_binding() {
        let cipher = test_cipher();
        let state_hash = [0x11_u8; 32];
        let envelope = cipher.encrypt(&state_hash, verifier()).expect("encrypt");
        assert_eq!(envelope.len(), MIN_ENVELOPE_BYTES);
        let plaintext = cipher
            .decrypt(cipher.key_id(), &state_hash, &envelope)
            .expect("decrypt");
        assert_eq!(&*plaintext, verifier());
    }

    #[test]
    fn rejects_ciphertext_tampering_and_wrong_state_binding() {
        let cipher = test_cipher();
        let state_hash = [0x22_u8; 32];
        let envelope = cipher.encrypt(&state_hash, verifier()).expect("encrypt");

        let mut tampered = envelope.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert_eq!(
            cipher
                .decrypt(cipher.key_id(), &state_hash, &tampered)
                .err(),
            Some(TransactionCryptoError::DecryptionFailed)
        );

        let other_state = [0x23_u8; 32];
        assert_eq!(
            cipher
                .decrypt(cipher.key_id(), &other_state, &envelope)
                .err(),
            Some(TransactionCryptoError::DecryptionFailed)
        );
    }

    #[test]
    fn rejects_wrong_key_id_short_envelope_and_invalid_state_hash() {
        let cipher = test_cipher();
        let state_hash = [0x33_u8; 32];
        let envelope = cipher.encrypt(&state_hash, verifier()).expect("encrypt");

        assert_eq!(
            cipher.decrypt("retired-key", &state_hash, &envelope).err(),
            Some(TransactionCryptoError::DecryptionFailed)
        );
        assert_eq!(
            cipher
                .decrypt(cipher.key_id(), &state_hash, &[0_u8; 70])
                .err(),
            Some(TransactionCryptoError::DecryptionFailed)
        );
        assert_eq!(
            cipher.encrypt(&[0_u8; 31], verifier()),
            Err(TransactionCryptoError::InvalidBinding)
        );
    }

    #[test]
    fn keyring_encrypts_with_active_key_and_decrypts_retained_key_versions() {
        let old = test_cipher();
        let new_key = [0x24_u8; KEY_BYTES];
        let new_cipher =
            TransactionCipher::from_base64url("test-key-v2", &URL_SAFE_NO_PAD.encode(new_key))
                .expect("valid rotated key");
        let old_keyring = TransactionKeyring::new("test-key-v1", [old]).expect("valid old keyring");
        let new_keyring = TransactionKeyring::new("test-key-v2", [test_cipher(), new_cipher])
            .expect("valid rotated keyring");

        let state_hash = [0x55_u8; 32];
        let (old_id, old_envelope) = old_keyring
            .encrypt(&state_hash, verifier())
            .expect("encrypt with old active key");
        let (new_id, new_envelope) = new_keyring
            .encrypt(&state_hash, verifier())
            .expect("encrypt with new active key");

        assert_eq!(old_id, "test-key-v1");
        assert_eq!(new_id, "test-key-v2");
        assert_eq!(
            &*new_keyring
                .decrypt(&old_id, &state_hash, &old_envelope)
                .expect("decrypt retained key"),
            verifier()
        );
        assert_eq!(
            &*new_keyring
                .decrypt(&new_id, &state_hash, &new_envelope)
                .expect("decrypt active key"),
            verifier()
        );
        assert_eq!(
            new_keyring
                .decrypt("unknown-key", &state_hash, &new_envelope)
                .err(),
            Some(TransactionCryptoError::UnknownKeyId)
        );
    }

    #[test]
    fn encoded_keyring_parser_requires_unique_keys_and_active_key() {
        let key_one = URL_SAFE_NO_PAD.encode([0x11_u8; KEY_BYTES]);
        let key_two = URL_SAFE_NO_PAD.encode([0x22_u8; KEY_BYTES]);
        let valid = format!("key-v1:{key_one},key-v2:{key_two}");
        let ring = TransactionKeyring::from_encoded_keys("key-v2", &valid)
            .expect("valid active and retained keys");
        assert_eq!(ring.active_key_id(), "key-v2");

        assert_eq!(
            TransactionKeyring::from_encoded_keys("missing", &valid).err(),
            Some(TransactionCryptoError::InvalidKeyring)
        );
        assert_eq!(
            TransactionKeyring::from_encoded_keys(
                "key-v1",
                &format!("key-v1:{key_one},key-v1:{key_two}")
            )
            .err(),
            Some(TransactionCryptoError::InvalidKeyring)
        );
        assert_eq!(
            TransactionKeyring::from_encoded_keys("key-v1", &format!("key-v1:{key_one},broken"))
                .err(),
            Some(TransactionCryptoError::InvalidKeyring)
        );
        assert_eq!(
            TransactionKeyring::from_encoded_keys("key-v1", "").err(),
            Some(TransactionCryptoError::InvalidKeyring)
        );
    }

    #[test]
    fn keyring_rejects_missing_active_or_duplicate_key_ids() {
        assert_eq!(
            TransactionKeyring::new("missing-key", [test_cipher()]).err(),
            Some(TransactionCryptoError::InvalidKeyring)
        );
        assert_eq!(
            TransactionKeyring::new("test-key-v1", [test_cipher(), test_cipher()]).err(),
            Some(TransactionCryptoError::InvalidKeyring)
        );
    }

    #[test]
    fn rejects_noncanonical_keys_and_invalid_verifiers() {
        assert_eq!(
            TransactionCipher::from_base64url("test-key", "not-a-key").err(),
            Some(TransactionCryptoError::InvalidKey)
        );
        assert_eq!(
            TransactionCipher::from_base64url("bad key", &URL_SAFE_NO_PAD.encode([0_u8; 32])).err(),
            Some(TransactionCryptoError::InvalidKeyId)
        );
        assert_eq!(
            test_cipher().encrypt(&[0_u8; 32], "short"),
            Err(TransactionCryptoError::InvalidVerifier)
        );
    }
}
