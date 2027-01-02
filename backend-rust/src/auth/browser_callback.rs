//! Strict parsing of Microsoft Entra authorization-code callback parameters.
//!
//! This module validates the untrusted query string only. A successful parse
//! is not authentication: the caller must still bind the browser cookies,
//! atomically consume the database transaction, redeem the code with PKCE,
//! validate the signed ID token, and create a local session.

use std::collections::HashSet;

use subtle::ConstantTimeEq;

fn token_digest(token: &str) -> Option<[u8; 32]> {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use sha2::{Digest, Sha256};
    if token.len() != 43 || !token.is_ascii() {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(token).ok()?;
    if decoded.len() != 32 || URL_SAFE_NO_PAD.encode(&decoded) != token {
        return None;
    }
    Some(Sha256::digest(token.as_bytes()).into())
}

fn cookie_value<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    let mut found = None;
    for part in header.split(';') {
        let Some((key, value)) = part.trim().split_once('=') else {
            continue;
        };
        if key == name {
            if found.is_some() || token_digest(value).is_none() {
                return None;
            }
            found = Some(value);
        }
    }
    found
}

fn oidc_state_matches(state: &str, cookies: &str) -> bool {
    cookie_value(cookies, "__Host-gl_oidc_state")
        .is_some_and(|value| bool::from(value.as_bytes().ct_eq(state.as_bytes())))
}

fn oidc_nonce_from_cookie_header(cookies: &str) -> Option<&str> {
    cookie_value(cookies, "__Host-gl_oidc_nonce")
}

const MAX_CALLBACK_QUERY_BYTES: usize = 8 * 1024;
const MAX_CALLBACK_COOKIE_BYTES: usize = 8 * 1024;
const MAX_CALLBACK_FIELDS: usize = 8;
const MAX_AUTHORIZATION_CODE_BYTES: usize = 4096;
const MAX_SESSION_STATE_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizationCallback {
    pub code: String,
    pub state: String,
    pub session_state: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CallbackQueryError {
    #[error("callback query is missing or exceeds the allowed size")]
    InvalidQuery,
    #[error("callback contains duplicate or unsupported parameters")]
    DuplicateOrUnsupportedParameter,
    #[error("identity provider returned an authorization error")]
    ProviderRejected,
    #[error("authorization code or state is invalid")]
    InvalidProtocolValue,
    #[error("OIDC browser binding cookie is missing, malformed, or mismatched")]
    InvalidBrowserBinding,
}

/// Parse an Entra response_mode=query callback without accepting duplicate
/// parameters, provider error responses, or ambiguous extra values.
pub fn parse_authorization_callback(
    raw_query: Option<&str>,
) -> Result<AuthorizationCallback, CallbackQueryError> {
    let raw_query = raw_query.ok_or(CallbackQueryError::InvalidQuery)?;
    if raw_query.is_empty() || raw_query.len() > MAX_CALLBACK_QUERY_BYTES {
        return Err(CallbackQueryError::InvalidQuery);
    }

    let mut seen = HashSet::with_capacity(4);
    let mut code = None;
    let mut state = None;
    let mut session_state = None;
    let mut field_count = 0usize;

    for field in raw_query.split('&') {
        field_count += 1;
        if field_count > MAX_CALLBACK_FIELDS {
            return Err(CallbackQueryError::DuplicateOrUnsupportedParameter);
        }
        let (raw_key, raw_value) = field.split_once('=').unwrap_or((field, ""));
        let key = decode_form_component(raw_key).ok_or(CallbackQueryError::InvalidQuery)?;
        let value = decode_form_component(raw_value).ok_or(CallbackQueryError::InvalidQuery)?;
        if !seen.insert(key.clone()) {
            return Err(CallbackQueryError::DuplicateOrUnsupportedParameter);
        }

        match key.as_str() {
            "error" | "error_description" | "error_uri" => {
                return Err(CallbackQueryError::ProviderRejected);
            }
            "code" => code = Some(value),
            "state" => state = Some(value),
            "session_state" => session_state = Some(value),
            _ => return Err(CallbackQueryError::DuplicateOrUnsupportedParameter),
        }
    }

    let code = code.ok_or(CallbackQueryError::InvalidProtocolValue)?;
    let state = state.ok_or(CallbackQueryError::InvalidProtocolValue)?;

    if code.is_empty()
        || code.len() > MAX_AUTHORIZATION_CODE_BYTES
        || !code.is_ascii()
        || code
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
        || token_digest(&state).is_none()
    {
        return Err(CallbackQueryError::InvalidProtocolValue);
    }

    if session_state.as_ref().is_some_and(|value| {
        value.is_empty()
            || value.len() > MAX_SESSION_STATE_BYTES
            || !value.is_ascii()
            || value.bytes().any(|byte| byte.is_ascii_control())
    }) {
        return Err(CallbackQueryError::InvalidProtocolValue);
    }

    Ok(AuthorizationCallback {
        code,
        state,
        session_state,
    })
}

/// Parse the callback and bind it to the initiating browser before any
/// database consume or token exchange operation is attempted.
///
/// The nonce cookie is returned only as a borrowed value for the caller to
/// compare against the nonce transaction. It must never be logged or reflected.
pub fn parse_and_validate_browser_binding<'a>(
    raw_query: Option<&str>,
    cookie_header: &'a str,
) -> Result<(AuthorizationCallback, &'a str), CallbackQueryError> {
    if cookie_header.len() > MAX_CALLBACK_COOKIE_BYTES {
        return Err(CallbackQueryError::InvalidBrowserBinding);
    }
    let callback = parse_authorization_callback(raw_query)?;
    if !oidc_state_matches(&callback.state, cookie_header) {
        return Err(CallbackQueryError::InvalidBrowserBinding);
    }
    let nonce = oidc_nonce_from_cookie_header(cookie_header)
        .ok_or(CallbackQueryError::InvalidBrowserBinding)?;
    Ok((callback, nonce))
}

/// Decode one application/x-www-form-urlencoded component while rejecting
/// malformed percent escapes and invalid UTF-8.
fn decode_form_component(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0usize;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' => {
                let high = *bytes.get(index + 1)?;
                let low = *bytes.get(index + 2)?;
                decoded.push((hex_value(high)? << 4) | hex_value(low)?);
                index += 3;
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8(decoded).ok()
}

fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const STATE: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn rejects_malformed_percent_encoding_and_invalid_utf8() {
        assert_eq!(
            parse_authorization_callback(Some(
                "code=%GG&state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            )),
            Err(CallbackQueryError::InvalidQuery)
        );
        assert_eq!(
            parse_authorization_callback(Some(
                "code=%FF&state=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
            )),
            Err(CallbackQueryError::InvalidQuery)
        );
    }

    #[test]
    fn parses_valid_code_state_and_optional_session_state() {
        let parsed = parse_authorization_callback(Some(&format!(
            "code=authorization-code-123&state={STATE}&session_state=provider-session"
        )))
        .unwrap();

        assert_eq!(parsed.code, "authorization-code-123");
        assert_eq!(parsed.state, STATE);
        assert_eq!(parsed.session_state.as_deref(), Some("provider-session"));
    }

    #[test]
    fn rejects_missing_empty_and_oversized_queries() {
        assert_eq!(
            parse_authorization_callback(None),
            Err(CallbackQueryError::InvalidQuery)
        );
        assert_eq!(
            parse_authorization_callback(Some("")),
            Err(CallbackQueryError::InvalidQuery)
        );
        assert_eq!(
            parse_authorization_callback(Some(&"x".repeat(MAX_CALLBACK_QUERY_BYTES + 1))),
            Err(CallbackQueryError::InvalidQuery)
        );
    }

    #[test]
    fn rejects_duplicate_parameters_even_when_values_match() {
        assert_eq!(
            parse_authorization_callback(Some(&format!("code=first&code=second&state={STATE}"))),
            Err(CallbackQueryError::DuplicateOrUnsupportedParameter)
        );
        assert_eq!(
            parse_authorization_callback(Some(&format!("code=first&state={STATE}&state={STATE}"))),
            Err(CallbackQueryError::DuplicateOrUnsupportedParameter)
        );
    }

    #[test]
    fn rejects_provider_error_responses_without_echoing_provider_text() {
        assert_eq!(
            parse_authorization_callback(Some(
                "error=access_denied&error_description=private+details"
            )),
            Err(CallbackQueryError::ProviderRejected)
        );
    }

    #[test]
    fn rejects_unknown_parameters_malformed_state_and_invalid_code() {
        assert_eq!(
            parse_authorization_callback(Some(&format!(
                "code=abc&state={STATE}&redirect=https%3A%2F%2Fevil.test"
            ))),
            Err(CallbackQueryError::DuplicateOrUnsupportedParameter)
        );
        assert_eq!(
            parse_authorization_callback(Some("code=abc&state=not-a-token")),
            Err(CallbackQueryError::InvalidProtocolValue)
        );
        assert_eq!(
            parse_authorization_callback(Some(&format!("code=contains%20space&state={STATE}"))),
            Err(CallbackQueryError::InvalidProtocolValue)
        );
        assert_eq!(
            parse_authorization_callback(Some(&format!("code=abc&state={STATE}&session_state="))),
            Err(CallbackQueryError::InvalidProtocolValue)
        );
    }

    #[test]
    fn rejects_excessive_field_count() {
        let query = format!("code=abc&state={STATE}&a=1&b=2&c=3&d=4&e=5&f=6&g=7");
        assert_eq!(
            parse_authorization_callback(Some(&query)),
            Err(CallbackQueryError::DuplicateOrUnsupportedParameter)
        );
    }

    #[test]
    fn callback_requires_matching_state_and_one_canonical_nonce_cookie() {
        let nonce = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        let query = format!("code=authorization-code-123&state={STATE}");
        let cookies = format!("__Host-gl_oidc_state={STATE}; __Host-gl_oidc_nonce={nonce}");

        let (callback, returned_nonce) =
            parse_and_validate_browser_binding(Some(&query), &cookies).unwrap();
        assert_eq!(callback.state, STATE);
        assert_eq!(returned_nonce, nonce);
    }

    #[test]
    fn callback_rejects_oversized_cookie_headers_before_parsing() {
        let query = format!("code=authorization-code-123&state={STATE}");
        let cookies = "x".repeat(MAX_CALLBACK_COOKIE_BYTES + 1);
        assert_eq!(
            parse_and_validate_browser_binding(Some(&query), &cookies),
            Err(CallbackQueryError::InvalidBrowserBinding)
        );
    }

    #[test]
    fn callback_rejects_missing_mismatched_and_duplicate_state_or_nonce_cookies() {
        let nonce = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        let query = format!("code=authorization-code-123&state={STATE}");

        assert_eq!(
            parse_and_validate_browser_binding(Some(&query), ""),
            Err(CallbackQueryError::InvalidBrowserBinding)
        );
        assert_eq!(
            parse_and_validate_browser_binding(
                Some(&query),
                &format!("__Host-gl_oidc_state={nonce}; __Host-gl_oidc_nonce={nonce}")
            ),
            Err(CallbackQueryError::InvalidBrowserBinding)
        );
        assert_eq!(
            parse_and_validate_browser_binding(
                Some(&query),
                &format!(
                    "__Host-gl_oidc_state={STATE}; __Host-gl_oidc_nonce={nonce}; __Host-gl_oidc_nonce={nonce}"
                )
            ),
            Err(CallbackQueryError::InvalidBrowserBinding)
        );
        assert_eq!(
            parse_and_validate_browser_binding(
                Some(&query),
                &format!(
                    "__Host-gl_oidc_state={STATE}; __Host-gl_oidc_state={STATE}; __Host-gl_oidc_nonce={nonce}"
                )
            ),
            Err(CallbackQueryError::InvalidBrowserBinding)
        );
        assert_eq!(
            parse_and_validate_browser_binding(
                Some(&query),
                &format!("__Host-gl_oidc_state={STATE}; __Host-gl_oidc_nonce=malformed")
            ),
            Err(CallbackQueryError::InvalidBrowserBinding)
        );
    }

    #[test]
    fn rejects_duplicate_parameter_names_after_form_decoding() {
        assert_eq!(
            parse_authorization_callback(Some(&format!("code=first&%63ode=second&state={STATE}"))),
            Err(CallbackQueryError::DuplicateOrUnsupportedParameter)
        );
        assert_eq!(
            parse_authorization_callback(Some(&format!(
                "code=first&state={STATE}&%73tate={STATE}"
            ))),
            Err(CallbackQueryError::DuplicateOrUnsupportedParameter)
        );
    }

    #[test]
    fn rejects_encoded_control_characters_in_protocol_values() {
        assert_eq!(
            parse_authorization_callback(Some(&format!("code=abc%0Ddef&state={STATE}"))),
            Err(CallbackQueryError::InvalidProtocolValue)
        );
        assert_eq!(
            parse_authorization_callback(Some(&format!(
                "code=abc&state={STATE}&session_state=provider%00state"
            ))),
            Err(CallbackQueryError::InvalidProtocolValue)
        );
    }

    #[test]
    fn accepts_form_encoded_authorization_code_without_decoding_ambiguity() {
        let parsed = parse_authorization_callback(Some(&format!(
            "code=opaque%2Fauthorization%2Bcode&state={STATE}"
        )))
        .unwrap();
        assert_eq!(parsed.code, "opaque/authorization+code");
        assert_eq!(parsed.state, STATE);
    }

    #[test]
    fn rejects_cookie_name_lookalikes_and_malformed_cookie_pairs() {
        let nonce = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
        let query = format!("code=authorization-code-123&state={STATE}");
        assert_eq!(
            parse_and_validate_browser_binding(
                Some(&query),
                &format!("__Host-gl_oidc_state_extra={STATE}; __Host-gl_oidc_nonce={nonce}")
            ),
            Err(CallbackQueryError::InvalidBrowserBinding)
        );
        assert_eq!(
            parse_and_validate_browser_binding(
                Some(&query),
                &format!("__Host-gl_oidc_state={STATE}; __Host-gl_oidc_nonce")
            ),
            Err(CallbackQueryError::InvalidBrowserBinding)
        );
    }
}
