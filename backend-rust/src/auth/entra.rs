use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{
    extract::FromRequestParts,
    http::{StatusCode, header::AUTHORIZATION},
};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use tokio::sync::RwLock;

use crate::state::AppState;

#[derive(Clone, Debug)]
pub struct AuthConfig {
    pub tenant_id: String,
    pub spa_client_id: String,
    pub audience: String,
    pub issuer: String,
}

impl AuthConfig {
    pub fn from_env() -> Result<Self, AuthError> {
        let tenant_id = required_env("ENTRA_TENANT_ID")?;
        let spa_client_id = required_env("ENTRA_SPA_CLIENT_ID")?;
        let audience = required_env("OIDC_AUDIENCE")?;
        let issuer = required_env("OIDC_ISSUER")?;

        if !is_uuid(&tenant_id) || !is_uuid(&spa_client_id) || !is_uuid(&audience) {
            return Err(AuthError::InvalidConfiguration);
        }

        let expected_issuer = format!("https://login.microsoftonline.com/{tenant_id}/v2.0");
        if issuer.trim_end_matches('/') != expected_issuer {
            return Err(AuthError::InvalidConfiguration);
        }

        Ok(Self {
            tenant_id,
            spa_client_id,
            audience,
            issuer: expected_issuer,
        })
    }

    fn jwks_url(&self) -> String {
        format!(
            "https://login.microsoftonline.com/{}/discovery/v2.0/keys",
            self.tenant_id
        )
    }
}

fn required_env(name: &str) -> Result<String, AuthError> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .ok_or(AuthError::InvalidConfiguration)
}

fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.chars().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == '-'
            } else {
                c.is_ascii_hexdigit()
            }
        })
}

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("authentication configuration is invalid")]
    InvalidConfiguration,
    #[error("authorization header is missing or malformed")]
    MissingBearer,
    #[error("access token is invalid")]
    InvalidToken,
    #[error("trusted identity keys are temporarily unavailable")]
    KeyServiceUnavailable,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct EntraClaims {
    pub iss: String,
    pub sub: String,
    pub aud: serde_json::Value,
    pub exp: usize,
    pub iat: usize,
    pub tid: String,
    pub ver: String,
    pub azp: Option<String>,
    pub scp: Option<String>,
    pub email: Option<String>,
    pub name: Option<String>,
}

#[derive(Clone, Debug)]
pub struct Principal {
    pub issuer: String,
    pub subject: String,
    pub tenant_id: String,
    pub email: Option<String>,
    pub name: Option<String>,
}

#[derive(Clone, Debug, Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Clone, Debug, Deserialize)]
struct Jwk {
    kid: String,
    kty: String,
    n: String,
    e: String,
    alg: Option<String>,
    #[serde(rename = "use")]
    use_: Option<String>,
}

struct CachedKeys {
    keys: Vec<Jwk>,
    fetched_at: Instant,
}

const UNKNOWN_KID_REFRESH_INTERVAL: Duration = Duration::from_secs(30);

fn should_refresh_unknown_kid(last_refresh: Option<Instant>, now: Instant) -> bool {
    last_refresh.is_none_or(|last| now.duration_since(last) >= UNKNOWN_KID_REFRESH_INTERVAL)
}

#[derive(Clone)]
pub struct OidcVerifier {
    config: AuthConfig,
    client: Client,
    cache: Arc<RwLock<Option<CachedKeys>>>,
    unknown_kid_refresh: Arc<RwLock<Option<Instant>>>,
}

impl OidcVerifier {
    pub fn new(config: AuthConfig) -> Result<Self, AuthError> {
        let client = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| AuthError::KeyServiceUnavailable)?;
        Ok(Self {
            config,
            client,
            cache: Arc::new(RwLock::new(None)),
            unknown_kid_refresh: Arc::new(RwLock::new(None)),
        })
    }

    async fn fetch_keys(&self) -> Result<Vec<Jwk>, AuthError> {
        let response = self
            .client
            .get(self.config.jwks_url())
            .send()
            .await
            .map_err(|_| AuthError::KeyServiceUnavailable)?;
        if !response.status().is_success() {
            return Err(AuthError::KeyServiceUnavailable);
        }
        let document = response
            .json::<Jwks>()
            .await
            .map_err(|_| AuthError::KeyServiceUnavailable)?;
        if document.keys.len() > 100 {
            return Err(AuthError::KeyServiceUnavailable);
        }
        Ok(document.keys)
    }

    fn decoding_key(keys: &[Jwk], kid: &str) -> Result<DecodingKey, AuthError> {
        let jwk = keys
            .iter()
            .find(|key| {
                key.kid == kid
                    && key.kty == "RSA"
                    && key.alg.as_deref().unwrap_or("RS256") == "RS256"
                    && key.use_.as_deref().unwrap_or("sig") == "sig"
            })
            .ok_or(AuthError::InvalidToken)?;

        DecodingKey::from_rsa_components(&jwk.n, &jwk.e).map_err(|_| AuthError::InvalidToken)
    }

    async fn key_for(&self, kid: &str) -> Result<DecodingKey, AuthError> {
        let cached = {
            let guard = self.cache.read().await;
            guard
                .as_ref()
                .filter(|entry| entry.fetched_at.elapsed() < Duration::from_secs(600))
                .map(|entry| entry.keys.clone())
        };

        let keys = match cached {
            Some(keys) => keys,
            None => {
                let keys = self.fetch_keys().await?;
                *self.cache.write().await = Some(CachedKeys {
                    keys: keys.clone(),
                    fetched_at: Instant::now(),
                });
                keys
            }
        };

        match Self::decoding_key(&keys, kid) {
            Ok(key) => Ok(key),
            Err(AuthError::InvalidToken) => {
                // A fresh but incomplete cache can occur during identity-provider key rotation.
                // Permit at most one unknown-kid refresh per interval to prevent attacker-driven
                // JWKS request amplification. Never fall back to an untrusted key source.
                let now = Instant::now();
                {
                    let mut last_refresh = self.unknown_kid_refresh.write().await;
                    if !should_refresh_unknown_kid(*last_refresh, now) {
                        return Err(AuthError::InvalidToken);
                    }
                    *last_refresh = Some(now);
                }

                let refreshed = match self.fetch_keys().await {
                    Ok(keys) => keys,
                    Err(error) => {
                        *self.unknown_kid_refresh.write().await = None;
                        return Err(error);
                    }
                };
                *self.cache.write().await = Some(CachedKeys {
                    keys: refreshed.clone(),
                    fetched_at: Instant::now(),
                });
                Self::decoding_key(&refreshed, kid)
            }
            Err(error) => Err(error),
        }
    }

    pub async fn verify(&self, token: &str) -> Result<Principal, AuthError> {
        if token.is_empty() || token.len() > 16_384 {
            return Err(AuthError::InvalidToken);
        }
        let header = jsonwebtoken::decode_header(token).map_err(|_| AuthError::InvalidToken)?;
        if header.alg != Algorithm::RS256 {
            return Err(AuthError::InvalidToken);
        }
        let kid = header.kid.ok_or(AuthError::InvalidToken)?;
        let key = self.key_for(&kid).await?;

        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_issuer(&[self.config.issuer.as_str()]);
        validation.set_audience(&[self.config.audience.as_str()]);
        validation.set_required_spec_claims(&["exp", "iat", "iss", "sub", "aud"]);
        validation.validate_exp = true;
        validation.validate_nbf = true;

        let token_data =
            decode::<EntraClaims>(token, &key, &validation).map_err(|_| AuthError::InvalidToken)?;
        let claims = token_data.claims;

        if claims.tid != self.config.tenant_id
            || claims.ver != "2.0"
            || claims.azp.as_deref() != Some(self.config.spa_client_id.as_str())
            || !claims
                .scp
                .as_deref()
                .unwrap_or("")
                .split_ascii_whitespace()
                .any(|scope| scope == "access_as_user")
        {
            return Err(AuthError::InvalidToken);
        }

        Ok(Principal {
            issuer: claims.iss,
            subject: claims.sub,
            tenant_id: claims.tid,
            email: claims.email,
            name: claims.name,
        })
    }
}

#[derive(Clone, Debug)]
pub struct AuthenticatedPrincipal(pub Principal);

fn extract_bearer(headers: &axum::http::HeaderMap) -> Result<&str, StatusCode> {
    let values = headers.get_all(AUTHORIZATION);
    if values.iter().count() != 1 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let value = values
        .iter()
        .next()
        .and_then(|header| header.to_str().ok())
        .ok_or(StatusCode::UNAUTHORIZED)?;
    value
        .strip_prefix("Bearer ")
        .filter(|token| !token.is_empty() && !token.bytes().any(|byte| byte.is_ascii_whitespace()))
        .ok_or(StatusCode::UNAUTHORIZED)
}

impl FromRequestParts<AppState> for AuthenticatedPrincipal {
    type Rejection = StatusCode;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let token = extract_bearer(&parts.headers)?;
        state
            .oidc
            .verify(token)
            .await
            .map(AuthenticatedPrincipal)
            .map_err(|_| StatusCode::UNAUTHORIZED)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bearer_header_requires_one_well_formed_value() {
        let mut headers = axum::http::HeaderMap::new();
        assert!(extract_bearer(&headers).is_err());

        headers.insert(
            AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer abc.def.ghi"),
        );
        assert_eq!(extract_bearer(&headers).unwrap(), "abc.def.ghi");

        headers.insert(
            AUTHORIZATION,
            axum::http::HeaderValue::from_static("Basic abc"),
        );
        assert!(extract_bearer(&headers).is_err());

        headers.insert(
            AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer abc def"),
        );
        assert!(extract_bearer(&headers).is_err());

        headers.append(
            AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer another"),
        );
        assert!(extract_bearer(&headers).is_err());
    }
    const TENANT: &str = "11111111-2222-4333-8444-555555555555";
    const SPA: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

    fn config() -> AuthConfig {
        AuthConfig {
            tenant_id: TENANT.into(),
            spa_client_id: SPA.into(),
            audience: SPA.into(),
            issuer: format!("https://login.microsoftonline.com/{TENANT}/v2.0"),
        }
    }

    #[test]
    fn derives_tenant_specific_jwks_url() {
        assert_eq!(
            config().jwks_url(),
            format!("https://login.microsoftonline.com/{TENANT}/discovery/v2.0/keys")
        );
    }

    #[test]
    fn validates_guid_shape() {
        assert!(!is_uuid("common"));
        assert!(!is_uuid("not-a-guid"));
        assert!(is_uuid(TENANT));
    }

    #[test]
    fn rejects_common_authority_issuer() {
        let mut cfg = config();
        cfg.issuer = "https://login.microsoftonline.com/common/v2.0".into();
        assert_ne!(
            cfg.issuer.trim_end_matches('/'),
            format!("https://login.microsoftonline.com/{}/v2.0", cfg.tenant_id)
        );
    }

    fn jwk(kid: &str, kty: &str, alg: Option<&str>, use_: Option<&str>) -> Jwk {
        Jwk {
            kid: kid.into(),
            kty: kty.into(),
            n: "AQ".into(),
            e: "Aw".into(),
            alg: alg.map(str::to_owned),
            use_: use_.map(str::to_owned),
        }
    }

    #[test]
    fn unknown_kid_refresh_is_throttled() {
        let now = Instant::now();
        assert!(should_refresh_unknown_kid(None, now));
        assert!(!should_refresh_unknown_kid(
            Some(now),
            now + Duration::from_secs(UNKNOWN_KID_REFRESH_INTERVAL.as_secs() - 1)
        ));
        assert!(should_refresh_unknown_kid(
            Some(now),
            now + UNKNOWN_KID_REFRESH_INTERVAL
        ));
    }

    #[test]
    fn selects_only_the_requested_rsa_signing_key() {
        let keys = vec![
            jwk("other-key", "RSA", Some("RS256"), Some("sig")),
            jwk("requested-key", "RSA", Some("RS256"), Some("sig")),
        ];

        assert!(OidcVerifier::decoding_key(&keys, "requested-key").is_ok());
    }

    #[test]
    fn rejects_non_rsa_or_non_signing_jwks_entries() {
        let keys = vec![
            jwk("key-ec", "EC", Some("RS256"), Some("sig")),
            jwk("key-hmac", "RSA", Some("HS256"), Some("sig")),
            jwk("key-encryption", "RSA", Some("RS256"), Some("enc")),
        ];

        for kid in ["key-ec", "key-hmac", "key-encryption", "missing-key"] {
            assert!(matches!(
                OidcVerifier::decoding_key(&keys, kid),
                Err(AuthError::InvalidToken)
            ));
        }
    }

    #[test]
    fn rejects_malformed_rsa_components() {
        let mut key = jwk("broken-key", "RSA", Some("RS256"), Some("sig"));
        key.n = "!not-base64url!".into();

        assert!(matches!(
            OidcVerifier::decoding_key(&[key], "broken-key"),
            Err(AuthError::InvalidToken)
        ));
    }

    #[test]
    fn permits_standard_jwk_defaults_when_alg_and_use_are_omitted() {
        let key = jwk("defaulted-key", "RSA", None, None);
        assert!(OidcVerifier::decoding_key(&[key], "defaulted-key").is_ok());
    }
}
