//! PKCE S256 primitives for the Microsoft Entra authorization-code flow.
//!
//! The verifier is a secret: callers must keep it only in the short-lived
//! server-side login transaction and must never log or expose it to the browser.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

#[derive(Clone, PartialEq, Eq)]
pub struct PkcePair {
    /// Keep server-side until the authorization code is redeemed.
    pub verifier: String,
    /// Safe to include in the authorization request.
    pub challenge: String,
}

#[derive(Debug, thiserror::Error)]
pub enum PkceError {
    #[error("cryptographically secure random generation failed")]
    RandomGenerationFailed,
}

/// Generate a 256-bit verifier and its RFC 7636 S256 challenge.
pub fn generate() -> Result<PkcePair, PkceError> {
    let mut random = [0_u8; 32];
    getrandom::getrandom(&mut random).map_err(|_| PkceError::RandomGenerationFailed)?;
    let verifier = URL_SAFE_NO_PAD.encode(random);
    let challenge = challenge_for_verifier(&verifier)
        .ok_or(PkceError::RandomGenerationFailed)?;

    Ok(PkcePair {
        verifier,
        challenge,
    })
}

/// Return the S256 challenge for a syntactically valid RFC 7636 verifier.
pub fn challenge_for_verifier(verifier: &str) -> Option<String> {
    if !(43..=128).contains(&verifier.len())
        || !verifier.bytes().all(is_unreserved_ascii)
    {
        return None;
    }

    let digest = Sha256::digest(verifier.as_bytes());
    Some(URL_SAFE_NO_PAD.encode(digest))
}

/// Validate a callback verifier against the challenge stored in the login transaction.
/// Both values are syntax-checked before a constant-time comparison.
pub fn verify(verifier: &str, expected_challenge: &str) -> bool {
    if expected_challenge.len() != 43
        || !expected_challenge.bytes().all(is_base64url_ascii)
    {
        return false;
    }

    let Some(decoded) = URL_SAFE_NO_PAD.decode(expected_challenge).ok() else {
        return false;
    };
    if decoded.len() != 32 || URL_SAFE_NO_PAD.encode(&decoded) != expected_challenge {
        return false;
    }

    let Some(actual_challenge) = challenge_for_verifier(verifier) else {
        return false;
    };

    bool::from(
        actual_challenge
            .as_bytes()
            .ct_eq(expected_challenge.as_bytes()),
    )
}

fn is_unreserved_ascii(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~')
}

fn is_base64url_ascii(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_rfc_7636_s256_test_vector() {
        let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
        let expected = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

        assert_eq!(challenge_for_verifier(verifier).as_deref(), Some(expected));
        assert!(verify(verifier, expected));
    }

    #[test]
    fn generated_pair_has_rfc_compatible_lengths_and_verifies() {
        let pair = generate().expect("operating system CSPRNG should be available");

        assert!((43..=128).contains(&pair.verifier.len()));
        assert_eq!(pair.challenge.len(), 43);
        assert!(verify(&pair.verifier, &pair.challenge));
    }

    #[test]
    fn rejects_tampered_or_malformed_verifiers_and_challenges() {
        let pair = generate().expect("operating system CSPRNG should be available");
        let mut tampered = pair.verifier.clone();
        tampered.replace_range(0..1, if &tampered[0..1] == "A" { "B" } else { "A" });

        assert!(!verify(&tampered, &pair.challenge));
        assert!(!verify("short", &pair.challenge));
        assert!(!verify(&pair.verifier, "not-a-challenge"));
        assert!(challenge_for_verifier(&"a".repeat(129)).is_none());
        assert!(challenge_for_verifier(&"a".repeat(42)).is_none());
        let invalid_character = format!("{} ", "a".repeat(42));
        assert!(challenge_for_verifier(&invalid_character).is_none());
    }
}
