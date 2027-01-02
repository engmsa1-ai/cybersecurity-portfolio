//! Confidential-client authorization-code exchange for Microsoft Entra.
//!
//! The client secret is injected by the deployment secret manager and held in
//! zeroizing memory. Redirects are disabled, the endpoint is tenant-pinned,
//! response size/time are bounded, and provider error bodies are never logged.

use std::time::Duration;

use reqwest::{Client, redirect::Policy};
use serde::Deserialize;
use url::Url;
use zeroize::Zeroizing;

use super::pkce;

const ENTRA_TOKEN_BASE: &str = "https://login.microsoftonline.com";
const MAX_AUTHORIZATION_CODE_BYTES: usize = 4096;
const MAX_TOKEN_RESPONSE_BYTES: usize = 64 * 1024;
const MAX_ID_TOKEN_BYTES: usize = 16 * 1024;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TokenExchangeError {
    #[error("invalid Entra token exchange configuration")]
    InvalidConfiguration,
    #[error("authorization code or PKCE verifier is invalid")]
    InvalidRequest,
    #[error("Entra token endpoint is unavailable or returned an invalid response")]
    ProviderUnavailable,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}

pub struct TokenExchangeClient {
    client: Client,
    endpoint: Url,
    client_id: String,
    redirect_uri: String,
    client_secret: Zeroizing<String>,
}

pub struct ExchangedTokens {
    /// Keep only until ID-token validation has completed; never log or return it.
    pub id_token: Zeroizing<String>,
}

impl TokenExchangeClient {
    /// Construct a tenant-specific confidential-client exchange client.
    /// The caller must obtain client_secret from a managed secret source.
    pub fn new(
        tenant_id: &str,
        client_id: &str,
        redirect_uri: &str,
        registered_redirect_uris: &[&str],
        client_secret: Zeroizing<String>,
    ) -> Result<Self, TokenExchangeError> {
        if !registered_redirect_uris.contains(&redirect_uri) {
            return Err(TokenExchangeError::InvalidConfiguration);
        }
        if !is_uuid(tenant_id)
            || !is_uuid(client_id)
            || client_secret.is_empty()
            || client_secret.len() > 4096
            || client_secret.chars().any(char::is_control)
        {
            return Err(TokenExchangeError::InvalidConfiguration);
        }

        let redirect =
            Url::parse(redirect_uri).map_err(|_| TokenExchangeError::InvalidConfiguration)?;
        if redirect.scheme() != "https"
            || redirect.host_str().is_none()
            || !redirect.username().is_empty()
            || redirect.password().is_some()
            || redirect.query().is_some()
            || redirect.fragment().is_some()
            || redirect.as_str() != redirect_uri
            || redirect_uri.len() > 2048
        {
            return Err(TokenExchangeError::InvalidConfiguration);
        }

        let endpoint = Url::parse(&format!("{ENTRA_TOKEN_BASE}/{tenant_id}/oauth2/v2.0/token"))
            .map_err(|_| TokenExchangeError::InvalidConfiguration)?;

        let client = Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(10))
            .https_only(true)
            .build()
            .map_err(|_| TokenExchangeError::InvalidConfiguration)?;

        Ok(Self {
            client,
            endpoint,
            client_id: client_id.to_owned(),
            redirect_uri: redirect_uri.to_owned(),
            client_secret,
        })
    }

    /// Redeem an authorization code with the exact redirect URI and PKCE verifier.
    /// This method intentionally returns only the ID token needed for subsequent
    /// signature/issuer/audience/nonce validation.
    pub async fn exchange_code(
        &self,
        authorization_code: &str,
        code_verifier: &str,
    ) -> Result<ExchangedTokens, TokenExchangeError> {
        if authorization_code.is_empty()
            || authorization_code.len() > MAX_AUTHORIZATION_CODE_BYTES
            || !authorization_code.is_ascii()
            || authorization_code
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte.is_ascii_whitespace())
            || pkce::challenge_for_verifier(code_verifier).is_none()
        {
            return Err(TokenExchangeError::InvalidRequest);
        }

        let response = self
            .client
            .post(self.endpoint.clone())
            .form(&[
                ("client_id", self.client_id.as_str()),
                ("client_secret", self.client_secret.as_str()),
                ("grant_type", "authorization_code"),
                ("code", authorization_code),
                ("redirect_uri", self.redirect_uri.as_str()),
                ("code_verifier", code_verifier),
                ("scope", "openid profile email"),
            ])
            .send()
            .await
            .map_err(|_| TokenExchangeError::ProviderUnavailable)?;

        let is_json_response = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(is_json_content_type);
        if !response.status().is_success()
            || !is_json_response
            || response
                .content_length()
                .is_some_and(|length| length > MAX_TOKEN_RESPONSE_BYTES as u64)
        {
            return Err(TokenExchangeError::ProviderUnavailable);
        }

        let mut body = Zeroizing::new(Vec::with_capacity(
            response
                .content_length()
                .unwrap_or_default()
                .min(MAX_TOKEN_RESPONSE_BYTES as u64) as usize,
        ));
        let mut response = response;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| TokenExchangeError::ProviderUnavailable)?
        {
            if body.len().saturating_add(chunk.len()) > MAX_TOKEN_RESPONSE_BYTES {
                return Err(TokenExchangeError::ProviderUnavailable);
            }
            body.extend_from_slice(&chunk);
        }

        let parsed: TokenResponse =
            serde_json::from_slice(&body).map_err(|_| TokenExchangeError::ProviderUnavailable)?;
        let id_token = Zeroizing::new(parsed.id_token);
        if id_token.is_empty() || id_token.len() > MAX_ID_TOKEN_BYTES {
            return Err(TokenExchangeError::ProviderUnavailable);
        }

        Ok(ExchangedTokens { id_token })
    }
}

fn is_json_content_type(value: &str) -> bool {
    value
        .split(';')
        .next()
        .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"))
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

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: &str = "11111111-1111-4111-8111-111111111111";
    const CLIENT: &str = "22222222-2222-4222-8222-222222222222";
    const REDIRECT: &str = "https://portal.company.net/auth/entra/callback";

    fn client(secret: &str) -> Result<TokenExchangeClient, TokenExchangeError> {
        TokenExchangeClient::new(
            TENANT,
            CLIENT,
            REDIRECT,
            &[REDIRECT],
            Zeroizing::new(secret.to_owned()),
        )
    }

    #[test]
    fn accepts_only_json_token_response_media_type() {
        for content_type in [
            "application/json",
            "Application/JSON",
            "application/json; charset=utf-8",
        ] {
            assert!(is_json_content_type(content_type), "{content_type}");
        }
        for content_type in [
            "text/html",
            "text/plain",
            "application/jsonp",
            "application/xml",
            "",
        ] {
            assert!(!is_json_content_type(content_type), "{content_type}");
        }
    }

    #[test]
    fn pins_token_endpoint_to_the_configured_tenant() {
        let client = client("synthetic-test-secret").unwrap();
        assert_eq!(
            client.endpoint.as_str(),
            format!("{ENTRA_TOKEN_BASE}/{TENANT}/oauth2/v2.0/token")
        );
    }

    #[test]
    fn rejects_invalid_tenant_client_secret_and_redirect_configuration() {
        assert!(
            TokenExchangeClient::new(
                "common",
                CLIENT,
                REDIRECT,
                &[REDIRECT],
                Zeroizing::new("secret".to_owned())
            )
            .is_err()
        );
        assert!(
            TokenExchangeClient::new(
                TENANT,
                "not-a-guid",
                REDIRECT,
                &[REDIRECT],
                Zeroizing::new("secret".to_owned())
            )
            .is_err()
        );
        assert!(client("").is_err());
        for redirect in [
            "http://portal.company.net/auth/entra/callback",
            "https://user:pass@portal.company.net/auth/entra/callback",
            "https://portal.company.net/auth/entra/callback?next=x",
            "https://portal.company.net/auth/entra/callback#fragment",
        ] {
            assert!(
                TokenExchangeClient::new(
                    TENANT,
                    CLIENT,
                    redirect,
                    &[REDIRECT],
                    Zeroizing::new("secret".to_owned())
                )
                .is_err()
            );
        }
    }

    #[test]
    fn rejects_redirect_uri_not_in_exact_registered_allowlist() {
        for unregistered in [
            "https://attacker.example/auth/entra/callback",
            "https://portal.company.net/auth/other",
            "https://portal.company.net/auth/entra/callback/",
        ] {
            assert!(
                TokenExchangeClient::new(
                    TENANT,
                    CLIENT,
                    unregistered,
                    &[REDIRECT],
                    Zeroizing::new("synthetic-test-secret".to_owned()),
                )
                .is_err()
            );
        }
    }

    #[tokio::test]
    async fn rejects_invalid_code_and_verifier_before_network_access() {
        let client = client("synthetic-test-secret").unwrap();
        assert_eq!(
            client
                .exchange_code("", "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
                .await
                .err(),
            Some(TokenExchangeError::InvalidRequest)
        );
        assert_eq!(
            client
                .exchange_code("synthetic-code", "invalid")
                .await
                .err(),
            Some(TokenExchangeError::InvalidRequest)
        );
    }
}
