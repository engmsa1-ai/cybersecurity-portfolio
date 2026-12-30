//! Opaque token primitives for server-side portal sessions.
//!
//! Raw tokens are intended to be delivered only in secure cookies or CSRF
//! response channels. Persist only their SHA-256 digests. This module does not
//! implement authentication, session persistence, or authorization.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const TOKEN_BYTES: usize = 32;
const TOKEN_ENCODED_LEN: usize = 43;
const MAX_COOKIE_HEADER_BYTES: usize = 8 * 1024;
const MAX_SESSION_AGE_SECONDS: u64 = 12 * 60 * 60;
const MAX_OIDC_STATE_AGE_SECONDS: u64 = 10 * 60;

/// HTTP request header used to carry the session-bound CSRF token.
pub const CSRF_HEADER_NAME: &str = "x-csrf-token";

/// Build a production cookie for an already-generated opaque session token.
///
/// The __Host- prefix requires Secure, Path=/, and no Domain attribute.
/// HTTPS termination must be configured before this cookie is used in production.
pub fn session_cookie(token: &str, max_age_seconds: u64) -> Option<String> {
    if max_age_seconds == 0 || max_age_seconds > MAX_SESSION_AGE_SECONDS {
        return None;
    }
    token_digest(token)?;
    Some(format!(
        "__Host-gl_session={token}; Path=/; Max-Age={max_age_seconds}; Secure; HttpOnly; SameSite=Strict"
    ))
}

/// Expire the host-only session cookie using the same security attributes.
pub fn clear_session_cookie() -> &'static str {
    "__Host-gl_session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"
}

/// Build the readable double-submit CSRF cookie. The raw token is intentionally
/// available to same-origin browser code, but is never an authentication credential.
pub fn csrf_cookie(token: &str, max_age_seconds: u64) -> Option<String> {
    if max_age_seconds == 0 || max_age_seconds > MAX_SESSION_AGE_SECONDS {
        return None;
    }
    token_digest(token)?;
    Some(format!(
        "__Host-gl_csrf={token}; Path=/; Max-Age={max_age_seconds}; Secure; SameSite=Strict"
    ))
}

/// Expire the CSRF cookie using the same host-only and SameSite attributes.
pub fn clear_csrf_cookie() -> &'static str {
    "__Host-gl_csrf=; Path=/; Max-Age=0; Secure; SameSite=Strict"
}

/// Build the short-lived browser-binding cookie for an Entra OIDC request.
///
/// SameSite=Lax is intentional: the identity provider returns through a
/// top-level GET navigation. The cookie remains host-only, Secure and HttpOnly.
pub fn oidc_state_cookie(state: &str, max_age_seconds: u64) -> Option<String> {
    if max_age_seconds == 0 || max_age_seconds > MAX_OIDC_STATE_AGE_SECONDS {
        return None;
    }
    token_digest(state)?;
    Some(format!(
        "__Host-gl_oidc_state={state}; Path=/; Max-Age={max_age_seconds}; Secure; HttpOnly; SameSite=Lax"
    ))
}

/// Expire the short-lived OIDC browser-binding cookie.
pub fn clear_oidc_state_cookie() -> &'static str {
    "__Host-gl_oidc_state=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
}

/// Build a short-lived HttpOnly cookie carrying the OIDC nonce.
///
/// The nonce is not an authentication credential; keeping it HttpOnly avoids
/// exposing it to browser scripts while allowing the callback to compare it
/// with the signed ID-token claim before accepting the identity.
pub fn oidc_nonce_cookie(nonce: &str, max_age_seconds: u64) -> Option<String> {
    if max_age_seconds == 0 || max_age_seconds > MAX_OIDC_STATE_AGE_SECONDS {
        return None;
    }
    token_digest(nonce)?;
    Some(format!(
        "__Host-gl_oidc_nonce={nonce}; Path=/; Max-Age={max_age_seconds}; Secure; HttpOnly; SameSite=Lax"
    ))
}

/// Expire the short-lived OIDC nonce cookie.
pub fn clear_oidc_nonce_cookie() -> &'static str {
    "__Host-gl_oidc_nonce=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
}

/// Parse one security-sensitive cookie, rejecting duplicate or valueless target names.
/// Unrelated cookie pairs and browser extensions remain ignored.
fn canonical_cookie_token<'a>(cookie_header: &'a str, target_name: &str) -> Option<&'a str> {
    if cookie_header.len() > MAX_COOKIE_HEADER_BYTES {
        return None;
    }

    let mut found = None;
    for part in cookie_header.split(';') {
        let part = part.trim();
        let Some((name, value)) = part.split_once('=') else {
            if part == target_name {
                return None;
            }
            continue;
        };

        if name.trim() == target_name {
            // Whitespace around a security-cookie name is malformed. Do not
            // silently treat it as an unrelated extension cookie.
            if name != target_name || found.is_some() || token_digest(value).is_none() {
                return None;
            }
            found = Some(value);
        }
    }
    found
}

/// Extract exactly one canonical OIDC nonce cookie. Duplicate names fail closed.
pub fn oidc_nonce_from_cookie_header(cookie_header: &str) -> Option<&str> {
    canonical_cookie_token(cookie_header, "__Host-gl_oidc_nonce")
}

/// Constant-time comparison between the nonce cookie and expected transaction nonce.
pub fn oidc_nonce_matches(expected_nonce: &str, cookie_header: &str) -> bool {
    if token_digest(expected_nonce).is_none() {
        return false;
    }
    let Some(cookie_nonce) = oidc_nonce_from_cookie_header(cookie_header) else {
        return false;
    };
    bool::from(expected_nonce.as_bytes().ct_eq(cookie_nonce.as_bytes()))
}

/// Extract exactly one canonical OIDC state cookie. Duplicate names fail closed.
pub fn oidc_state_from_cookie_header(cookie_header: &str) -> Option<&str> {
    canonical_cookie_token(cookie_header, "__Host-gl_oidc_state")
}

/// Constant-time comparison between the callback's state parameter and the
/// state cookie bound to the initiating browser.
pub fn oidc_state_matches(query_state: &str, cookie_header: &str) -> bool {
    if token_digest(query_state).is_none() {
        return false;
    }
    let Some(cookie_state) = oidc_state_from_cookie_header(cookie_header) else {
        return false;
    };
    bool::from(query_state.as_bytes().ct_eq(cookie_state.as_bytes()))
}

/// Detect the exact session-cookie name, including malformed or valueless pairs.
/// Lookalike names and cookie values containing the name do not count.
pub fn has_session_cookie_name(cookie_header: &[u8]) -> bool {
    cookie_header.split(|byte| *byte == b';').any(|part| {
        let part = trim_ascii_whitespace(part);
        match part.iter().position(|byte| *byte == b'=') {
            Some(separator) => cookie_name_matches(&part[..separator]),
            None => cookie_name_matches(part),
        }
    })
}

fn cookie_name_matches(name: &[u8]) -> bool {
    if let Ok(name) = std::str::from_utf8(name) {
        return name.trim() == "__Host-gl_session";
    }
    trim_ascii_whitespace(name) == b"__Host-gl_session"
}

fn trim_ascii_whitespace(mut value: &[u8]) -> &[u8] {
    while value.first().is_some_and(u8::is_ascii_whitespace) {
        value = &value[1..];
    }
    while value.last().is_some_and(u8::is_ascii_whitespace) {
        value = &value[..value.len() - 1];
    }
    value
}

/// Read the opaque session token from a Cookie header without accepting
/// malformed or non-canonical token encodings.
pub fn token_from_cookie_header(cookie_header: &str) -> Option<&str> {
    canonical_cookie_token(cookie_header, "__Host-gl_session")
}

/// Extract exactly one canonical CSRF cookie token. Duplicate names fail closed.
pub fn csrf_token_from_cookie_header(cookie_header: &str) -> Option<&str> {
    canonical_cookie_token(cookie_header, "__Host-gl_csrf")
}

/// Compare the one CSRF header value with the readable CSRF cookie in constant time.
/// This helper does not establish authentication; the caller must first validate
/// the server-side session and then enforce this check on state-changing requests.
pub fn csrf_token_matches(header_values: &[&str], cookie_header: &str) -> bool {
    let Some(header_token) = csrf_token_from_header_values(header_values) else {
        return false;
    };
    let Some(cookie_token) = csrf_token_from_cookie_header(cookie_header) else {
        return false;
    };
    bool::from(header_token.as_bytes().ct_eq(cookie_token.as_bytes()))
}

/// Accept only a canonical opaque token supplied through the CSRF request header.
/// The caller must still verify it against the active server-side session.
pub fn csrf_token_from_header(value: &str) -> Option<&str> {
    token_digest(value)?;
    Some(value)
}

/// Accept exactly one CSRF header value. Callers must pass every value from
/// the HTTP header map so duplicate-header ambiguity cannot be hidden by
/// selecting only the first value.
pub fn csrf_token_from_header_values<'a>(values: &'a [&'a str]) -> Option<&'a str> {
    if values.len() != 1 {
        return None;
    }
    csrf_token_from_header(values[0])
}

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
        assert!(
            URL_SAFE_NO_PAD
                .decode(&token)
                .is_ok_and(|bytes| bytes.len() == TOKEN_BYTES)
        );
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
    fn session_cookie_has_host_only_security_attributes() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let cookie = session_cookie(token, 3600).unwrap();
        assert!(cookie.starts_with("__Host-gl_session="));
        assert!(cookie.contains("; Path=/"));
        assert!(cookie.contains("; Max-Age=3600"));
        assert!(cookie.contains("; Secure"));
        assert!(cookie.contains("; HttpOnly"));
        assert!(cookie.contains("; SameSite=Strict"));
        assert_eq!(
            clear_session_cookie(),
            "__Host-gl_session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict"
        );
    }

    #[test]
    fn session_and_oidc_cookie_builders_reject_noncanonical_tokens() {
        for invalid in ["", "short", "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA!"] {
            assert!(session_cookie(invalid, 60).is_none());
            assert!(oidc_state_cookie(invalid, 60).is_none());
            assert!(oidc_nonce_cookie(invalid, 60).is_none());
        }
    }

    #[test]
    fn session_cookie_rejects_zero_or_excessive_lifetimes() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(session_cookie(token, 0).is_none());
        assert!(session_cookie(token, MAX_SESSION_AGE_SECONDS).is_some());
        assert!(session_cookie(token, MAX_SESSION_AGE_SECONDS + 1).is_none());
    }

    #[test]
    fn csrf_cookie_is_canonical_host_only_and_readable_by_same_origin_code() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let cookie = csrf_cookie(token, 3600).unwrap();
        assert_eq!(
            cookie,
            format!("__Host-gl_csrf={token}; Path=/; Max-Age=3600; Secure; SameSite=Strict")
        );
        assert_eq!(
            clear_csrf_cookie(),
            "__Host-gl_csrf=; Path=/; Max-Age=0; Secure; SameSite=Strict"
        );
        assert!(csrf_cookie("short", 60).is_none());
        assert!(csrf_cookie(token, 0).is_none());
        assert!(csrf_cookie(token, MAX_SESSION_AGE_SECONDS + 1).is_none());
    }

    #[test]
    fn oidc_state_cookie_is_short_lived_and_uses_lax_top_level_navigation() {
        let state = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let cookie = oidc_state_cookie(state, 600).unwrap();
        assert_eq!(
            cookie,
            format!(
                "__Host-gl_oidc_state={state}; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax"
            )
        );
        assert_eq!(
            clear_oidc_state_cookie(),
            "__Host-gl_oidc_state=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
        );
        assert!(oidc_state_cookie(state, 0).is_none());
        assert!(oidc_state_cookie(state, MAX_OIDC_STATE_AGE_SECONDS + 1).is_none());
    }

    #[test]
    fn oidc_nonce_cookie_is_short_lived_host_only_and_http_only() {
        let nonce = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            oidc_nonce_cookie(nonce, 600).unwrap(),
            format!(
                "__Host-gl_oidc_nonce={nonce}; Path=/; Max-Age=600; Secure; HttpOnly; SameSite=Lax"
            )
        );
        assert_eq!(
            clear_oidc_nonce_cookie(),
            "__Host-gl_oidc_nonce=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Lax"
        );
        assert!(oidc_nonce_cookie(nonce, 0).is_none());
        assert!(oidc_nonce_cookie(nonce, 601).is_none());
    }

    #[test]
    fn oidc_nonce_parser_and_matcher_reject_missing_malformed_or_duplicate_values() {
        let nonce = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let header = format!("theme=dark; __Host-gl_oidc_nonce={nonce}");
        assert_eq!(oidc_nonce_from_cookie_header(&header), Some(nonce));
        assert!(oidc_nonce_matches(nonce, &header));
        assert!(!oidc_nonce_matches(
            "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            &header
        ));
        assert!(!oidc_nonce_matches(nonce, "other=value"));
        assert!(oidc_nonce_from_cookie_header("__Host-gl_oidc_nonce=invalid").is_none());
        assert!(
            oidc_nonce_from_cookie_header(&format!(
                "__Host-gl_oidc_nonce={nonce}; __Host-gl_oidc_nonce={nonce}"
            ))
            .is_none()
        );
    }

    #[test]
    fn oidc_state_cookie_parser_rejects_missing_malformed_and_duplicate_values() {
        let state = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            oidc_state_from_cookie_header(&format!("theme=dark; __Host-gl_oidc_state={state}")),
            Some(state)
        );
        assert!(oidc_state_from_cookie_header("theme=dark").is_none());
        assert!(oidc_state_from_cookie_header("__Host-gl_oidc_state=short").is_none());
        assert!(
            oidc_state_from_cookie_header(&format!(
                "__Host-gl_oidc_state={state}; __Host-gl_oidc_state={state}"
            ))
            .is_none()
        );
    }

    #[test]
    fn oidc_state_binding_requires_exact_match() {
        let state = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let header = format!("__Host-gl_oidc_state={state}");
        assert!(oidc_state_matches(state, &header));
        assert!(!oidc_state_matches(
            "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            &header
        ));
        assert!(!oidc_state_matches("invalid", &header));
        assert!(!oidc_state_matches(state, "other=value"));
    }

    #[test]
    fn session_cookie_name_detection_uses_exact_cookie_pair_names() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(has_session_cookie_name(
            format!("__Host-gl_session={token}").as_bytes()
        ));
        assert!(has_session_cookie_name(b"__Host-gl_session=short"));
        assert!(has_session_cookie_name(b"__Host-gl_session"));
        assert!(has_session_cookie_name(b"__Host-gl_session =short"));
        assert!(has_session_cookie_name(
            "\u{00a0}__Host-gl_session=short".as_bytes()
        ));
        assert!(!has_session_cookie_name(
            format!("__Host-gl_session_extra={token}").as_bytes()
        ));
        assert!(!has_session_cookie_name(
            format!("other=__Host-gl_session={token}").as_bytes()
        ));
        assert!(!has_session_cookie_name(b"theme=dark"));
        assert!(has_session_cookie_name(b"__Host-gl_session=\xff"));
        let oversized = format!("__Host-gl_session={token}; x={}", "a".repeat(9000));
        assert!(has_session_cookie_name(oversized.as_bytes()));
    }

    #[test]
    fn cookie_parser_only_accepts_canonical_session_tokens() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            token_from_cookie_header(&format!("theme=dark; __Host-gl_session={token}")),
            Some(token)
        );
        assert!(token_from_cookie_header("theme=dark").is_none());
        assert!(token_from_cookie_header("__Host-gl_session=short").is_none());
        assert!(token_from_cookie_header("__Host-gl_session=bad!").is_none());
        assert!(
            token_from_cookie_header(&format!(
                "__Host-gl_session={token}; __Host-gl_session={token}"
            ))
            .is_none()
        );
        assert!(
            token_from_cookie_header(&format!(
                "__Host-gl_session=short; __Host-gl_session={token}"
            ))
            .is_none()
        );
    }

    #[test]
    fn security_cookie_parsers_accept_whitespace_only_at_cookie_pair_boundaries() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            token_from_cookie_header(&format!(
                " theme=dark ; __Host-gl_session={token} ; lang=fa "
            )),
            Some(token)
        );
        assert_eq!(
            oidc_state_from_cookie_header(&format!(" theme=dark ; __Host-gl_oidc_state={token} ")),
            Some(token)
        );
        assert_eq!(
            oidc_nonce_from_cookie_header(&format!(" theme=dark ; __Host-gl_oidc_nonce={token} ")),
            Some(token)
        );
    }

    #[test]
    fn security_cookie_parsers_reject_valueless_target_cookie_names() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(
            token_from_cookie_header(&format!("__Host-gl_session; __Host-gl_session={token}"))
                .is_none()
        );
        assert!(
            oidc_state_from_cookie_header(&format!(
                "__Host-gl_oidc_state; __Host-gl_oidc_state={token}"
            ))
            .is_none()
        );
        assert!(
            oidc_nonce_from_cookie_header(&format!(
                "__Host-gl_oidc_nonce; __Host-gl_oidc_nonce={token}"
            ))
            .is_none()
        );
    }

    #[test]
    fn security_cookie_parsers_reject_whitespace_mutated_target_names() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(token_from_cookie_header(&format!("__Host-gl_session ={token}")).is_none());
        assert!(oidc_state_from_cookie_header(&format!("__Host-gl_oidc_state ={token}")).is_none());
        assert!(oidc_nonce_from_cookie_header(&format!("__Host-gl_oidc_nonce ={token}")).is_none());
        assert!(
            token_from_cookie_header(&format!("__Host-gl_session=; __Host-gl_session={token}"))
                .is_none()
        );
    }

    #[test]
    fn security_cookie_parsers_ignore_unrelated_malformed_and_lookalike_names() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            token_from_cookie_header(&format!(
                "extension; __Host-gl_session_extra={token}; __Host-gl_session={token}"
            )),
            Some(token)
        );
        assert_eq!(
            oidc_state_from_cookie_header(&format!(
                "broken; __Host-gl_oidc_state_extra={token}; __Host-gl_oidc_state={token}"
            )),
            Some(token)
        );
        assert_eq!(
            oidc_nonce_from_cookie_header(&format!(
                "extension; __Host-gl_oidc_nonce_extra={token}; __Host-gl_oidc_nonce={token}"
            )),
            Some(token)
        );
    }

    #[test]
    fn cookie_parsers_reject_headers_over_the_size_limit() {
        let oversized = "x".repeat(MAX_COOKIE_HEADER_BYTES + 1);
        assert!(oidc_nonce_from_cookie_header(&oversized).is_none());
        assert!(oidc_state_from_cookie_header(&oversized).is_none());
        assert!(token_from_cookie_header(&oversized).is_none());
    }

    #[test]
    fn csrf_cookie_parser_rejects_missing_malformed_duplicate_and_mutated_names() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(
            csrf_token_from_cookie_header(&format!("theme=dark; __Host-gl_csrf={token}")),
            Some(token)
        );
        assert!(csrf_token_from_cookie_header("theme=dark").is_none());
        assert!(csrf_token_from_cookie_header("__Host-gl_csrf=short").is_none());
        assert!(
            csrf_token_from_cookie_header(&format!(
                "__Host-gl_csrf={token}; __Host-gl_csrf={token}"
            ))
            .is_none()
        );
        assert!(csrf_token_from_cookie_header(&format!("__Host-gl_csrf ={token}")).is_none());
    }

    #[test]
    fn csrf_double_submit_requires_one_matching_canonical_header_and_cookie() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let cookie = format!("__Host-gl_csrf={token}");
        assert!(csrf_token_matches(&[token], &cookie));
        assert!(!csrf_token_matches(&[], &cookie));
        assert!(!csrf_token_matches(&[token, token], &cookie));
        assert!(!csrf_token_matches(
            &["BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"],
            &cookie
        ));
        assert!(!csrf_token_matches(&[token], "__Host-gl_csrf=short"));
        assert!(!csrf_token_matches(&[token], "theme=dark"));
    }

    #[test]
    fn csrf_header_rejects_missing_or_duplicate_header_values() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(csrf_token_from_header_values(&[token]), Some(token));
        assert!(csrf_token_from_header_values(&[]).is_none());
        assert!(csrf_token_from_header_values(&[token, token]).is_none());
        assert!(csrf_token_from_header_values(&[token, "short"]).is_none());
    }

    #[test]
    fn csrf_header_accepts_only_canonical_opaque_tokens() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert_eq!(csrf_token_from_header(token), Some(token));
        assert!(csrf_token_from_header("").is_none());
        assert!(csrf_token_from_header("short").is_none());
        assert!(csrf_token_from_header(&format!("{token} ")).is_none());
        assert!(csrf_token_from_header("not-a-token").is_none());
        assert_eq!(CSRF_HEADER_NAME, "x-csrf-token");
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

    #[test]
    fn cookie_header_size_limit_is_consistent_for_session_state_and_nonce() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let cases = [
            (
                format!("__Host-gl_session={token}; x="),
                token_from_cookie_header as fn(&str) -> Option<&str>,
            ),
            (
                format!("__Host-gl_oidc_state={token}; x="),
                oidc_state_from_cookie_header as fn(&str) -> Option<&str>,
            ),
            (
                format!("__Host-gl_oidc_nonce={token}; x="),
                oidc_nonce_from_cookie_header as fn(&str) -> Option<&str>,
            ),
            (
                format!("__Host-gl_csrf={token}; x="),
                csrf_token_from_cookie_header as fn(&str) -> Option<&str>,
            ),
        ];

        for (prefix, parser) in cases {
            let exact = format!(
                "{prefix}{}",
                "a".repeat(MAX_COOKIE_HEADER_BYTES - prefix.len())
            );
            assert_eq!(exact.len(), MAX_COOKIE_HEADER_BYTES);
            assert_eq!(parser(&exact), Some(token));

            let oversized = format!("{exact}a");
            assert_eq!(oversized.len(), MAX_COOKIE_HEADER_BYTES + 1);
            assert!(parser(&oversized).is_none());
        }
    }
}
