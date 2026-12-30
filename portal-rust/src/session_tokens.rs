//! Opaque token primitives for server-side portal sessions.
//!
//! Raw tokens are intended to be delivered only in secure cookies or CSRF
//! response channels. Persist only their SHA-256 digests. This module does not
//! implement authentication, session persistence, or authorization.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};

const TOKEN_BYTES: usize = 32;
const TOKEN_ENCODED_LEN: usize = 43;

/// Generate a cryptographically random 256-bit opaque token.
pub fn generate_token() -> Result<String, getrandom::Error> {
    let mut bytes = [0_u8; TOKEN_BYTES];
    getrandom::getrandom(&mut bytes)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

/// Validate the canonical token representation and return its SHA-256 digest.
///
/// The caller should persist this digest, never the raw token. Invalid token
/// encodings are rejected before a database lookup.
pub fn token_digest(token: &str) -> Option<[u8; 32]> {
    if token.len() != TOKEN_ENCODED_LEN || !token.is_ascii() {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(token).ok()?;
    if decoded.len() != TOKEN_BYTES || URL_SAFE_NO_PAD.encode(&decoded) != token {
        return None;
    }
    Some(Sha256::digest(token.as_bytes()).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_tokens_are_canonical_256_bit_values() {
        let token = generate_token().expect("operating system CSPRNG available");
        assert_eq!(token.len(), TOKEN_ENCODED_LEN);
        assert!(URL_SAFE_NO_PAD.decode(&token).is_ok_and(|bytes| bytes.len() == TOKEN_BYTES));
    }

    #[test]
    fn generated_tokens_are_independent() {
        let first = generate_token().expect("CSPRNG");
        let second = generate_token().expect("CSPRNG");
        assert_ne!(first, second);
        assert_ne!(token_digest(&first), token_digest(&second));
    }

    #[test]
    fn digest_is_deterministic_for_valid_token() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(token_digest(token), token_digest(token));
        assert!(token_digest(token).is_some());
    }

    #[test]
    fn rejects_malformed_tokens() {
        assert!(token_digest("").is_none());
        assert!(token_digest("short").is_none());
        assert!(token_digest(&"a".repeat(43)).is_none());
        assert!(token_digest(&"x".repeat(44)).is_none());
        assert!(token_digest("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!").is_none());
        assert!(token_digest("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB").is_none());
    }
}
