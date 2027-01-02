//! Strict Microsoft Entra authorization-request construction.
//!
//! This module creates only the authorization URL. It does not exchange codes,
//! validate callback claims, or create sessions.

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use url::Url;

const OIDC_AUTHORIZE_BASE: &str = "https://login.microsoftonline.com";
const MAX_REDIRECT_URI_BYTES: usize = 2048;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum AuthorizationRequestError {
    #[error("invalid Entra tenant or client identifier")]
    InvalidIdentifier,
    #[error(
        "redirect URI must be an exact HTTPS callback URI without credentials, query, or fragment"
    )]
    InvalidRedirectUri,
    #[error("state, nonce, or PKCE challenge is malformed")]
    InvalidProtocolValue,
    #[error("authorization endpoint construction failed")]
    EndpointConstruction,
}

/// Build an Entra v2 authorization URL only when the callback URI exactly
/// matches one of the deployment's registered redirect URIs.
///
/// Keep the allowlist in trusted server configuration. Do not populate it from
/// request parameters or browser-controlled input.
pub fn build_authorization_url_for_registered_redirect(
    tenant_id: &str,
    client_id: &str,
    redirect_uri: &str,
    registered_redirect_uris: &[&str],
    state: &str,
    nonce: &str,
    code_challenge: &str,
) -> Result<Url, AuthorizationRequestError> {
    if !registered_redirect_uris.contains(&redirect_uri) {
        return Err(AuthorizationRequestError::InvalidRedirectUri);
    }

    build_authorization_url(
        tenant_id,
        client_id,
        redirect_uri,
        state,
        nonce,
        code_challenge,
    )
}

/// Parse a comma-separated deployment-owned redirect URI allowlist.
/// Empty entries, duplicates, malformed URIs, and oversized lists fail closed.
pub fn parse_registered_redirect_uris(
    value: &str,
) -> Result<Vec<String>, AuthorizationRequestError> {
    if value.is_empty() || value.len() > 16_384 {
        return Err(AuthorizationRequestError::InvalidRedirectUri);
    }

    let mut redirects: Vec<String> = Vec::new();
    for entry in value.split(',') {
        let redirect = entry.trim();
        validate_redirect_uri(redirect)?;
        if redirects
            .iter()
            .any(|existing| existing.as_str() == redirect)
        {
            return Err(AuthorizationRequestError::InvalidRedirectUri);
        }
        redirects.push(redirect.to_owned());
        if redirects.len() > 16 {
            return Err(AuthorizationRequestError::InvalidRedirectUri);
        }
    }

    if redirects.is_empty() {
        return Err(AuthorizationRequestError::InvalidRedirectUri);
    }
    Ok(redirects)
}

/// Build an Entra v2 authorization URL using authorization code + PKCE S256.
///
/// The caller must persist the state/nonce/PKCE verifier before redirecting the
/// browser, and must bind state to a short-lived host-only browser cookie.
pub fn build_authorization_url(
    tenant_id: &str,
    client_id: &str,
    redirect_uri: &str,
    state: &str,
    nonce: &str,
    code_challenge: &str,
) -> Result<Url, AuthorizationRequestError> {
    if !is_uuid(tenant_id) || !is_uuid(client_id) {
        return Err(AuthorizationRequestError::InvalidIdentifier);
    }
    validate_redirect_uri(redirect_uri)?;
    if !is_canonical_token(state)
        || !is_canonical_token(nonce)
        || !is_canonical_token(code_challenge)
    {
        return Err(AuthorizationRequestError::InvalidProtocolValue);
    }

    let endpoint = format!("{OIDC_AUTHORIZE_BASE}/{tenant_id}/oauth2/v2.0/authorize");
    let mut url =
        Url::parse(&endpoint).map_err(|_| AuthorizationRequestError::EndpointConstruction)?;
    url.query_pairs_mut()
        .append_pair("client_id", client_id)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", redirect_uri)
        .append_pair("response_mode", "query")
        .append_pair("scope", "openid profile email")
        .append_pair("state", state)
        .append_pair("nonce", nonce)
        .append_pair("code_challenge", code_challenge)
        .append_pair("code_challenge_method", "S256");

    Ok(url)
}

fn validate_redirect_uri(value: &str) -> Result<(), AuthorizationRequestError> {
    if value.is_empty() || value.len() > MAX_REDIRECT_URI_BYTES {
        return Err(AuthorizationRequestError::InvalidRedirectUri);
    }
    let parsed = Url::parse(value).map_err(|_| AuthorizationRequestError::InvalidRedirectUri)?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || (parsed.path().len() > 1 && parsed.path().ends_with('/'))
        || parsed.as_str() != value
    {
        return Err(AuthorizationRequestError::InvalidRedirectUri);
    }
    Ok(())
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.chars().enumerate().all(|(index, character)| {
            if [8, 13, 18, 23].contains(&index) {
                character == '-'
            } else {
                character.is_ascii_hexdigit()
            }
        })
}

fn is_canonical_token(value: &str) -> bool {
    if value.len() != 43 || !value.is_ascii() {
        return false;
    }
    URL_SAFE_NO_PAD
        .decode(value)
        .is_ok_and(|bytes| bytes.len() == 32 && URL_SAFE_NO_PAD.encode(bytes) == value)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: &str = "11111111-1111-4111-8111-111111111111";
    const CLIENT: &str = "22222222-2222-4222-8222-222222222222";
    const REDIRECT: &str = "https://portal.company.net/auth/callback";
    const TOKEN: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn builds_exact_entra_v2_code_flow_with_pkce() {
        let url = build_authorization_url(TENANT, CLIENT, REDIRECT, TOKEN, TOKEN, TOKEN).unwrap();
        assert_eq!(
            url.as_str().split('?').next().unwrap(),
            format!("{OIDC_AUTHORIZE_BASE}/{TENANT}/oauth2/v2.0/authorize")
        );
        let query: std::collections::HashMap<_, _> = url
            .query_pairs()
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        assert_eq!(query.get("client_id").map(String::as_str), Some(CLIENT));
        assert_eq!(query.get("response_type").map(String::as_str), Some("code"));
        assert_eq!(
            query.get("response_mode").map(String::as_str),
            Some("query")
        );
        assert_eq!(
            query.get("redirect_uri").map(String::as_str),
            Some(REDIRECT)
        );
        assert_eq!(
            query.get("scope").map(String::as_str),
            Some("openid profile email")
        );
        assert_eq!(query.get("state").map(String::as_str), Some(TOKEN));
        assert_eq!(query.get("nonce").map(String::as_str), Some(TOKEN));
        assert_eq!(query.get("code_challenge").map(String::as_str), Some(TOKEN));
        assert_eq!(
            query.get("code_challenge_method").map(String::as_str),
            Some("S256")
        );
    }

    // A different valid hostname is not inherently malformed: the redirect URI
    // is trusted configuration and must also be registered exactly in Entra.
    // This unit test covers URI syntax; deployment config owns the allowlist.
    #[test]
    fn rejects_non_https_or_ambiguous_redirect_uris() {
        for redirect in [
            "http://portal.company.net/auth/callback",
            "https://user:pass@portal.company.net/auth/callback",
            "https://portal.company.net/auth/callback?next=https://evil.test",
            "https://portal.company.net/auth/callback#fragment",
            "https://portal.company.net/auth/callback/",
            "https://portal.company.net:99999/auth/callback",
        ] {
            assert_eq!(
                validate_redirect_uri(redirect),
                Err(AuthorizationRequestError::InvalidRedirectUri),
                "redirect URI should be rejected: {redirect}"
            );
        }
    }

    #[test]
    fn parses_only_bounded_unique_https_redirect_allowlists() {
        let parsed = parse_registered_redirect_uris(
            "https://portal.company.net/auth/entra/callback, https://admin.company.net/auth/entra/callback",
        ).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0], "https://portal.company.net/auth/entra/callback");

        for invalid in [
            "",
            "https://portal.company.net/auth/entra/callback,",
            "https://portal.company.net/auth/entra/callback,https://portal.company.net/auth/entra/callback",
            "http://portal.company.net/auth/entra/callback",
            "https://user:pass@portal.company.net/auth/entra/callback",
            "https://portal.company.net/auth/entra/callback?next=/",
        ] {
            assert!(
                parse_registered_redirect_uris(invalid).is_err(),
                "accepted: {invalid}"
            );
        }
    }

    #[test]
    fn registered_redirect_uri_must_match_exactly() {
        let allowlist = [REDIRECT];

        assert!(
            build_authorization_url_for_registered_redirect(
                TENANT, CLIENT, REDIRECT, &allowlist, TOKEN, TOKEN, TOKEN,
            )
            .is_ok()
        );

        for unregistered in [
            "https://attacker.example/auth/callback",
            "https://portal.company.net/auth/other",
            "https://portal.company.net/auth/callback/",
            "https://portal.company.net/auth/callback?next=/",
        ] {
            assert_eq!(
                build_authorization_url_for_registered_redirect(
                    TENANT,
                    CLIENT,
                    unregistered,
                    &allowlist,
                    TOKEN,
                    TOKEN,
                    TOKEN,
                ),
                Err(AuthorizationRequestError::InvalidRedirectUri),
                "unregistered redirect URI was accepted: {unregistered}"
            );
        }
    }

    #[test]
    fn rejects_bad_identifiers_and_protocol_values() {
        assert_eq!(
            build_authorization_url("common", CLIENT, REDIRECT, TOKEN, TOKEN, TOKEN),
            Err(AuthorizationRequestError::InvalidIdentifier)
        );
        assert_eq!(
            build_authorization_url(TENANT, "not-a-client", REDIRECT, TOKEN, TOKEN, TOKEN),
            Err(AuthorizationRequestError::InvalidIdentifier)
        );
        assert_eq!(
            build_authorization_url(TENANT, CLIENT, REDIRECT, "bad", TOKEN, TOKEN),
            Err(AuthorizationRequestError::InvalidProtocolValue)
        );
    }
}
