use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use axum::{extract::FromRequestParts, http::header::AUTHORIZATION};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::sync::{Mutex, RwLock};

use crate::{error::ApiError, state::AppState};

#[derive(Clone, Debug)]
pub struct AuthConfig {
    pub tenant_id: String,
    pub spa_client_id: String,
    pub audience: String,
    pub issuer: String,
    pub required_scope: String,
}

impl AuthConfig {
    pub fn from_env() -> Result<Self, AuthError> {
        let tenant_id = required_env("ENTRA_TENANT_ID")?;
        let spa_client_id = required_env("ENTRA_SPA_CLIENT_ID")?;
        let audience = required_env("OIDC_AUDIENCE")?;
        let issuer = required_env("OIDC_ISSUER")?;
        let jwks_url = required_env("OIDC_JWKS_URL")?;
        let required_scope =
            std::env::var("OIDC_REQUIRED_SCOPE").unwrap_or_else(|_| "access_as_user".to_owned());

        let expected_jwks_url =
            format!("https://login.microsoftonline.com/{tenant_id}/discovery/v2.0/keys");
        if jwks_url != expected_jwks_url {
            return Err(AuthError::InvalidConfiguration);
        }
        if std::env::var("NODE_ENV").is_ok_and(|value| value == "production")
            && [
                tenant_id.as_str(),
                spa_client_id.as_str(),
                audience.as_str(),
            ]
            .contains(&"00000000-0000-0000-0000-000000000000")
        {
            return Err(AuthError::InvalidConfiguration);
        }

        let mut config = Self {
            tenant_id,
            spa_client_id,
            audience,
            issuer,
            required_scope,
        };
        config.validate()?;
        config.issuer = format!(
            "https://login.microsoftonline.com/{}/v2.0",
            config.tenant_id
        );
        Ok(config)
    }

    fn validate(&self) -> Result<(), AuthError> {
        if !is_uuid(&self.tenant_id)
            || !is_uuid(&self.spa_client_id)
            || !is_uuid(&self.audience)
            || self.required_scope != "access_as_user"
        {
            return Err(AuthError::InvalidConfiguration);
        }

        let expected_issuer = format!("https://login.microsoftonline.com/{}/v2.0", self.tenant_id);
        if self.issuer.trim_end_matches('/') != expected_issuer {
            return Err(AuthError::InvalidConfiguration);
        }

        Ok(())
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
    #[serde(default)]
    pub nbf: Option<usize>,
    pub tid: String,
    pub ver: String,
    pub azp: Option<String>,
    #[serde(default)]
    pub nonce: Option<String>,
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
    key_ops: Option<Vec<String>>,
}

struct CachedKeys {
    keys: Vec<Jwk>,
    fetched_at: Instant,
}

const UNKNOWN_KID_REFRESH_INTERVAL: Duration = Duration::from_secs(30);
const JWKS_CACHE_TTL: Duration = Duration::from_secs(600);
const MAX_JWKS_DOCUMENT_BYTES: usize = 256 * 1024;
// RSA signing keys larger than 8192 bits are not accepted. Bound the encoded
// modulus before allocating decoded storage or passing it to the crypto library.
const MAX_RSA_MODULUS_BASE64URL_CHARS: usize = 1366;

fn is_jwks_cache_fresh(fetched_at: Instant, now: Instant) -> bool {
    now.saturating_duration_since(fetched_at) < JWKS_CACHE_TTL
}

fn rsa_modulus_bit_length(encoded: &str) -> Option<usize> {
    if encoded.is_empty()
        || encoded.len() > MAX_RSA_MODULUS_BASE64URL_CHARS
        || encoded.contains('=')
        || encoded.len() % 4 == 1
    {
        return None;
    }

    let mut decoded = Vec::with_capacity(encoded.len() * 3 / 4);
    let mut accumulator = 0_u32;
    let mut bit_count = 0_u32;

    for byte in encoded.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };

        accumulator = (accumulator << 6) | u32::from(value);
        bit_count += 6;

        if bit_count >= 8 {
            bit_count -= 8;
            decoded.push((accumulator >> bit_count) as u8);
            accumulator &= (1_u32 << bit_count) - 1;
        }
    }

    // Reject non-canonical encodings with non-zero unused trailing bits.
    if accumulator != 0 {
        return None;
    }

    let first_nonzero = decoded.iter().position(|byte| *byte != 0)?;
    // Base64urlUInt encodes the minimum-length unsigned integer. Leading
    // zero octets are non-canonical and must not create alternate encodings.
    if first_nonzero != 0 {
        return None;
    }
    let first_byte = decoded[first_nonzero];
    let significant_bits = (u8::BITS - first_byte.leading_zeros()) as usize;
    let modulus_bits = (decoded.len() - first_nonzero - 1) * 8 + significant_bits;

    (modulus_bits <= 8192).then_some(modulus_bits)
}

fn should_refresh_unknown_kid(last_refresh: Option<Instant>, now: Instant) -> bool {
    last_refresh.is_none_or(|last| now.duration_since(last) >= UNKNOWN_KID_REFRESH_INTERVAL)
}

const MAX_IAT_CLOCK_SKEW_SECS: u64 = 60;

fn issued_at_is_valid(iat: usize, now_unix_seconds: u64) -> bool {
    u64::try_from(iat).is_ok_and(|issued_at| {
        issued_at <= now_unix_seconds.saturating_add(MAX_IAT_CLOCK_SKEW_SECS)
    })
}

fn has_required_scope(scopes: Option<&str>, required_scope: &str) -> bool {
    scopes.is_some_and(|value| {
        value
            .split_ascii_whitespace()
            .any(|scope| scope == required_scope)
    })
}

#[derive(Clone)]
pub struct OidcVerifier {
    config: AuthConfig,
    client: Client,
    cache: Arc<RwLock<Option<CachedKeys>>>,
    unknown_kid_refresh: Arc<RwLock<Option<Instant>>>,
    jwks_url: String,
    jwks_refresh: Arc<Mutex<()>>,
}

impl OidcVerifier {
    /// Tenant identifier pinned by validated server configuration.
    pub fn tenant_id(&self) -> &str {
        &self.config.tenant_id
    }

    /// Web application client identifier pinned by validated server configuration.
    pub fn client_id(&self) -> &str {
        &self.config.spa_client_id
    }

    pub fn new(config: AuthConfig) -> Result<Self, AuthError> {
        let client = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| AuthError::KeyServiceUnavailable)?;
        let jwks_url = config.jwks_url();
        Ok(Self {
            config,
            client,
            cache: Arc::new(RwLock::new(None)),
            unknown_kid_refresh: Arc::new(RwLock::new(None)),
            jwks_url,
            jwks_refresh: Arc::new(Mutex::new(())),
        })
    }

    #[cfg(test)]
    fn with_jwks_url(config: AuthConfig, jwks_url: String) -> Result<Self, AuthError> {
        Self::with_jwks_url_and_timeout(config, jwks_url, Duration::from_secs(5))
    }

    #[cfg(test)]
    fn with_jwks_url_and_timeout(
        config: AuthConfig,
        jwks_url: String,
        timeout: Duration,
    ) -> Result<Self, AuthError> {
        // Test-only HTTP injection and timeout control: production construction
        // remains HTTPS-only and derives its endpoint from the validated tenant ID.
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(timeout)
            .build()
            .map_err(|_| AuthError::KeyServiceUnavailable)?;
        Ok(Self {
            config,
            client,
            cache: Arc::new(RwLock::new(None)),
            unknown_kid_refresh: Arc::new(RwLock::new(None)),
            jwks_url,
            jwks_refresh: Arc::new(Mutex::new(())),
        })
    }

    fn is_json_content_type(value: &str) -> bool {
        value
            .split(';')
            .next()
            .is_some_and(|media_type| media_type.trim().eq_ignore_ascii_case("application/json"))
    }

    async fn fetch_keys(&self) -> Result<Vec<Jwk>, AuthError> {
        let response = self
            .client
            .get(&self.jwks_url)
            .send()
            .await
            .map_err(|_| AuthError::KeyServiceUnavailable)?;
        let is_json_response = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(Self::is_json_content_type);
        if !response.status().is_success()
            || !is_json_response
            || response
                .content_length()
                .is_some_and(|length| length > MAX_JWKS_DOCUMENT_BYTES as u64)
        {
            return Err(AuthError::KeyServiceUnavailable);
        }

        // Bound both declared and streamed response sizes. A Content-Length check
        // alone is insufficient because an upstream may use chunked transfer encoding.
        let mut body = Vec::with_capacity(
            response
                .content_length()
                .unwrap_or_default()
                .min(MAX_JWKS_DOCUMENT_BYTES as u64) as usize,
        );
        let mut response = response;
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| AuthError::KeyServiceUnavailable)?
        {
            if body.len().saturating_add(chunk.len()) > MAX_JWKS_DOCUMENT_BYTES {
                return Err(AuthError::KeyServiceUnavailable);
            }
            body.extend_from_slice(&chunk);
        }

        let document: Jwks =
            serde_json::from_slice(&body).map_err(|_| AuthError::KeyServiceUnavailable)?;
        if document.keys.len() > 100 {
            return Err(AuthError::KeyServiceUnavailable);
        }

        // A kid must identify exactly one key in a JWKS document. Reject
        // ambiguous documents rather than silently selecting the first match.
        let mut key_ids = std::collections::HashSet::with_capacity(document.keys.len());
        if document
            .keys
            .iter()
            .any(|key| key.kid.trim().is_empty() || !key_ids.insert(key.kid.as_str()))
        {
            return Err(AuthError::KeyServiceUnavailable);
        }

        Ok(document.keys)
    }

    fn decoding_key(keys: &[Jwk], kid: &str) -> Result<DecodingKey, AuthError> {
        if kid.is_empty() {
            return Err(AuthError::InvalidToken);
        }

        // A JWKS document must identify exactly one key for a given kid.
        // Reject ambiguous documents rather than silently selecting whichever
        // duplicate happens to appear first in the provider response.
        let mut matching_keys = keys.iter().filter(|key| key.kid == kid);
        let jwk = matching_keys.next().ok_or(AuthError::InvalidToken)?;
        if matching_keys.next().is_some() {
            return Err(AuthError::InvalidToken);
        }

        if jwk.kty != "RSA"
            || jwk.alg.as_deref().unwrap_or("RS256") != "RS256"
            || jwk.use_.as_deref().unwrap_or("sig") != "sig"
            || jwk
                .key_ops
                .as_ref()
                .is_some_and(|operations| operations.as_slice() != ["verify"])
        {
            return Err(AuthError::InvalidToken);
        }

        // Entra RS256 signing keys use a 2048-bit-or-stronger RSA modulus
        // and the standard public exponent 65537 (base64url: AQAB).
        // Reject undersized or non-standard parameters before constructing
        // a verification key, rather than relying on downstream JWT parsing.
        if rsa_modulus_bit_length(&jwk.n).is_none_or(|bits| bits < 2048) || jwk.e != "AQAB" {
            return Err(AuthError::InvalidToken);
        }

        DecodingKey::from_rsa_components(&jwk.n, &jwk.e).map_err(|_| AuthError::InvalidToken)
    }

    async fn cached_keys(&self) -> Result<Vec<Jwk>, AuthError> {
        if let Some(keys) = self.fresh_cached_keys().await {
            return Ok(keys);
        }

        // Serialize cold-cache and expired-cache fetches. Recheck after acquiring
        // the lock so concurrent requests share the first successful JWKS result.
        let _refresh_guard = self.jwks_refresh.lock().await;
        if let Some(keys) = self.fresh_cached_keys().await {
            return Ok(keys);
        }

        let keys = self.fetch_keys().await?;
        *self.cache.write().await = Some(CachedKeys {
            keys: keys.clone(),
            fetched_at: Instant::now(),
        });
        Ok(keys)
    }

    async fn fresh_cached_keys(&self) -> Option<Vec<Jwk>> {
        let guard = self.cache.read().await;
        let now = Instant::now();
        guard
            .as_ref()
            .filter(|entry| is_jwks_cache_fresh(entry.fetched_at, now))
            .map(|entry| entry.keys.clone())
    }

    async fn key_for(&self, kid: &str) -> Result<DecodingKey, AuthError> {
        let keys = self.cached_keys().await?;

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

                // Use the same single-flight lock as cold/expired-cache fetches.
                // Another request may have refreshed the cache while this request
                // waited, so recheck before making another network request.
                let _refresh_guard = self.jwks_refresh.lock().await;
                if let Some(current_keys) = self.fresh_cached_keys().await
                    && let Ok(key) = Self::decoding_key(&current_keys, kid)
                {
                    return Ok(key);
                }

                let refreshed = match self.fetch_keys().await {
                    Ok(keys) => keys,
                    Err(error) => {
                        *self.unknown_kid_refresh.write().await = None;
                        return Err(error);
                    }
                };
                // Do not let an unknown-kid response evict currently trusted
                // signing keys. A valid JWKS response may be temporarily incomplete
                // during propagation, and replacing the cache with it would let an
                // unauthenticated caller cause avoidable authentication outages.
                let refreshed_key = Self::decoding_key(&refreshed, kid);
                if let Ok(key) = refreshed_key {
                    *self.cache.write().await = Some(CachedKeys {
                        keys: refreshed,
                        fetched_at: Instant::now(),
                    });
                    Ok(key)
                } else {
                    Err(AuthError::InvalidToken)
                }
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
        let now_unix_seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| AuthError::InvalidToken)?
            .as_secs();

        // The JWT library requires iat to be present but does not reject a
        // timestamp materially in the future. Allow only a small clock-skew
        // window so a token with a future issuance time fails closed.
        if !issued_at_is_valid(claims.iat, now_unix_seconds)
            || claims.sub.trim().is_empty()
            || claims.tid != self.config.tenant_id
            || claims.ver != "2.0"
            || claims.azp.as_deref() != Some(self.config.spa_client_id.as_str())
            || !has_required_scope(claims.scp.as_deref(), &self.config.required_scope)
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

    /// Validate an Entra ID token from the authorization-code flow.
    ///
    /// Unlike delegated access-token verification, ID-token validation binds
    /// the audience to the confidential web client and requires the exact
    /// one-time nonce stored in the consumed login transaction.
    pub async fn verify_id_token(
        &self,
        token: &str,
        expected_nonce: &str,
    ) -> Result<Principal, AuthError> {
        if token.is_empty()
            || token.len() > 16_384
            || expected_nonce.len() != 43
            || !expected_nonce.is_ascii()
        {
            return Err(AuthError::InvalidToken);
        }
        let decoded_nonce = URL_SAFE_NO_PAD
            .decode(expected_nonce)
            .map_err(|_| AuthError::InvalidToken)?;
        if decoded_nonce.len() != 32 || URL_SAFE_NO_PAD.encode(&decoded_nonce) != expected_nonce {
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
        validation.set_audience(&[self.config.spa_client_id.as_str()]);
        validation.set_required_spec_claims(&["exp", "iat", "iss", "sub", "aud"]);
        validation.validate_exp = true;
        validation.validate_nbf = true;

        let token_data =
            decode::<EntraClaims>(token, &key, &validation).map_err(|_| AuthError::InvalidToken)?;
        let claims = token_data.claims;
        let now_unix_seconds = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| AuthError::InvalidToken)?
            .as_secs();

        let audience_count = claims.aud.as_array().map_or(1, Vec::len);
        let nonce_matches = claims
            .nonce
            .as_deref()
            .is_some_and(|nonce| bool::from(nonce.as_bytes().ct_eq(expected_nonce.as_bytes())));
        if !issued_at_is_valid(claims.iat, now_unix_seconds)
            || claims.sub.trim().is_empty()
            || claims.tid != self.config.tenant_id
            || claims.ver != "2.0"
            || !nonce_matches
            || claims
                .azp
                .as_deref()
                .is_some_and(|azp| azp != self.config.spa_client_id.as_str())
            || (audience_count > 1
                && claims.azp.as_deref() != Some(self.config.spa_client_id.as_str()))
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

fn extract_bearer(headers: &axum::http::HeaderMap) -> Result<&str, ApiError> {
    let values = headers.get_all(AUTHORIZATION);
    if values.iter().count() != 1 {
        return Err(ApiError::Unauthorized);
    }
    let value = values
        .iter()
        .next()
        .and_then(|header| header.to_str().ok())
        .ok_or(ApiError::Unauthorized)?;
    value
        .strip_prefix("Bearer ")
        .filter(|token| !token.is_empty() && !token.bytes().any(|byte| byte.is_ascii_whitespace()))
        .ok_or(ApiError::Unauthorized)
}

/// Return a browser session token only when exactly one canonical session
/// cookie is present. Mixed bearer/cookie credentials are rejected to avoid
/// principal ambiguity across browser and API authentication paths.
fn extract_session_cookie(headers: &axum::http::HeaderMap) -> Result<Option<&str>, ApiError> {
    let cookie_headers: Vec<_> = headers.get_all(axum::http::header::COOKIE).iter().collect();
    // Detect the exact cookie name even when its value is missing or malformed.
    // Otherwise a valueless session-cookie pair could be mistaken for an absent
    // browser credential and fall through to the bearer-token authentication path.
    let mentions_session = cookie_headers.iter().any(|value| {
        global_line_assessment_portal::session_tokens::has_session_cookie_name(value.as_bytes())
    });
    if !mentions_session {
        return Ok(None);
    }
    if cookie_headers.len() != 1 || headers.contains_key(AUTHORIZATION) {
        return Err(ApiError::Unauthorized);
    }
    let cookie_header = cookie_headers[0]
        .to_str()
        .map_err(|_| ApiError::Unauthorized)?;
    global_line_assessment_portal::session_tokens::token_from_cookie_header(cookie_header)
        .map(Some)
        .ok_or(ApiError::Unauthorized)
}

impl FromRequestParts<AppState> for AuthenticatedPrincipal {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        if let Some(session_token) = extract_session_cookie(&parts.headers)? {
            let session_pool = state
                .portal_session_pool
                .as_ref()
                .ok_or(ApiError::Internal)?;
            let user_id = global_line_assessment_portal::session_store::validate_session(
                session_pool,
                session_token,
            )
            .await
            .map_err(|error| {
                tracing::error!(%error, "browser session validation failed");
                ApiError::Internal
            })?
            .ok_or(ApiError::Unauthorized)?;

            // Resolve the opaque session's local user to the same immutable
            // Entra issuer/subject pair used by bearer-token authentication.
            // The API runtime role already needs this read for load_identity.
            let identity = sqlx::query_as::<_, (String, String)>(
                "SELECT oidc_issuer, oidc_subject
                   FROM app_users
                  WHERE id = $1::uuid
                    AND status = 'active'",
            )
            .bind(&user_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|error| {
                tracing::error!(%error, "browser session identity lookup failed");
                ApiError::Internal
            })?
            .ok_or(ApiError::Unauthorized)?;

            return Ok(AuthenticatedPrincipal(Principal {
                issuer: identity.0,
                subject: identity.1,
                tenant_id: state.oidc.tenant_id().to_owned(),
                email: None,
                name: None,
            }));
        }

        let token = extract_bearer(&parts.headers)?;
        state
            .oidc
            .verify(token)
            .await
            .map(AuthenticatedPrincipal)
            .map_err(|_| ApiError::Unauthorized)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delegated_scope_matching_requires_an_exact_scope_token() {
        assert!(has_required_scope(
            Some("openid profile access_as_user"),
            "access_as_user"
        ));
        assert!(has_required_scope(
            Some(" access_as_user "),
            "access_as_user"
        ));
        assert!(!has_required_scope(
            Some("openid profile"),
            "access_as_user"
        ));
        assert!(!has_required_scope(
            Some("not_access_as_user"),
            "access_as_user"
        ));
        assert!(!has_required_scope(None, "access_as_user"));
        assert!(!has_required_scope(
            Some("access_as_user_extra"),
            "access_as_user"
        ));
    }

    #[test]
    fn session_cookie_extraction_rejects_duplicate_headers_and_mixed_credentials() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_str(&format!("__Host-gl_session={token}")).unwrap(),
        );
        assert_eq!(extract_session_cookie(&headers).unwrap(), Some(token));

        headers.insert(
            AUTHORIZATION,
            axum::http::HeaderValue::from_static("Bearer abc.def.ghi"),
        );
        assert!(extract_session_cookie(&headers).is_err());

        headers.remove(AUTHORIZATION);
        headers.append(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_str(&format!("__Host-gl_session={token}")).unwrap(),
        );
        assert!(extract_session_cookie(&headers).is_err());
    }

    #[test]
    fn session_cookie_extraction_rejects_malformed_values_but_ignores_lookalikes() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_str(&format!("__Host-gl_session_extra={token}")).unwrap(),
        );
        assert_eq!(extract_session_cookie(&headers).unwrap(), None);

        headers.insert(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_static("__Host-gl_session=invalid"),
        );
        assert!(extract_session_cookie(&headers).is_err());
    }

    #[test]
    fn session_cookie_extraction_fails_closed_for_invalid_utf8_and_oversized_headers() {
        let mut headers = axum::http::HeaderMap::new();
        let mut invalid_utf8 = b"__Host-gl_session=".to_vec();
        invalid_utf8.push(0xff);
        headers.insert(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_bytes(&invalid_utf8).unwrap(),
        );
        assert!(extract_session_cookie(&headers).is_err());

        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let oversized = format!("__Host-gl_session={token}; extension={}", "a".repeat(9000));
        headers.insert(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_str(&oversized).unwrap(),
        );
        assert!(extract_session_cookie(&headers).is_err());
    }

    #[test]
    fn malformed_session_cookie_name_cannot_be_used_as_a_bearer_fallback() {
        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_str(&format!("__Host-gl_session_extra={token}")).unwrap(),
        );
        assert_eq!(extract_session_cookie(&headers).unwrap(), None);

        headers.insert(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_static("__Host-gl_session; theme=dark"),
        );
        assert!(extract_session_cookie(&headers).is_err());
    }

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

    #[test]
    fn bearer_header_rejects_noncanonical_scheme_and_token_whitespace() {
        for value in [
            "bearer abc.def.ghi",
            "BEARER abc.def.ghi",
            "Bearer  abc.def.ghi",
            "Bearer abc.def.ghi ",
            "Bearer\tabc.def.ghi",
            "Bearer ",
        ] {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(
                AUTHORIZATION,
                axum::http::HeaderValue::from_bytes(value.as_bytes()).unwrap(),
            );
            assert!(
                extract_bearer(&headers).is_err(),
                "non-canonical bearer value must be rejected: {value:?}"
            );
        }
    }
    const TENANT: &str = "11111111-2222-4333-8444-555555555555";
    const SPA: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

    fn config() -> AuthConfig {
        AuthConfig {
            tenant_id: TENANT.into(),
            spa_client_id: SPA.into(),
            audience: SPA.into(),
            issuer: format!("https://login.microsoftonline.com/{TENANT}/v2.0"),
            required_scope: "access_as_user".into(),
        }
    }

    #[tokio::test]
    async fn id_token_verification_requires_signature_client_audience_and_exact_nonce() {
        let (jwks_url, requests, server) = spawn_jwks_server(vec![test_jwks("id-token-key")]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), jwks_url)
            .expect("test verifier with local JWKS endpoint");
        let expected_nonce = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        let mut claims = valid_claims();
        claims.aud = serde_json::json!(SPA);
        claims.azp = None;
        claims.nonce = Some(expected_nonce.into());
        let valid = signed_token("id-token-key", &claims);
        assert_eq!(
            verifier
                .verify_id_token(&valid, expected_nonce)
                .await
                .unwrap()
                .subject,
            "test-subject-123"
        );

        assert!(matches!(
            verifier
                .verify_id_token(&valid, "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB")
                .await,
            Err(AuthError::InvalidToken)
        ));

        let mut missing_nonce = claims.clone();
        missing_nonce.nonce = None;
        assert!(matches!(
            verifier
                .verify_id_token(
                    &signed_token("id-token-key", &missing_nonce),
                    expected_nonce
                )
                .await,
            Err(AuthError::InvalidToken)
        ));

        let mut wrong_audience = claims.clone();
        wrong_audience.aud = serde_json::json!("33333333-3333-4333-8333-333333333333");
        assert!(matches!(
            verifier
                .verify_id_token(
                    &signed_token("id-token-key", &wrong_audience),
                    expected_nonce
                )
                .await,
            Err(AuthError::InvalidToken)
        ));

        let mut wrong_authorized_party = claims.clone();
        wrong_authorized_party.azp = Some("33333333-3333-4333-8333-333333333333".into());
        assert!(matches!(
            verifier
                .verify_id_token(
                    &signed_token("id-token-key", &wrong_authorized_party),
                    expected_nonce
                )
                .await,
            Err(AuthError::InvalidToken)
        ));

        let mut wrong_tenant = claims.clone();
        wrong_tenant.tid = "33333333-3333-4333-8333-333333333333".into();
        assert!(matches!(
            verifier
                .verify_id_token(&signed_token("id-token-key", &wrong_tenant), expected_nonce)
                .await,
            Err(AuthError::InvalidToken)
        ));

        let mut wrong_token_version = claims.clone();
        wrong_token_version.ver = "1.0".into();
        assert!(matches!(
            verifier
                .verify_id_token(
                    &signed_token("id-token-key", &wrong_token_version),
                    expected_nonce
                )
                .await,
            Err(AuthError::InvalidToken)
        ));

        let mut future_issued_token = claims.clone();
        future_issued_token.iat = future_issued_token.iat.saturating_add(600);
        assert!(matches!(
            verifier
                .verify_id_token(
                    &signed_token("id-token-key", &future_issued_token),
                    expected_nonce
                )
                .await,
            Err(AuthError::InvalidToken)
        ));

        let mut multiple_audiences_without_azp = claims.clone();
        multiple_audiences_without_azp.aud =
            serde_json::json!([SPA, "33333333-3333-4333-8333-333333333333"]);
        multiple_audiences_without_azp.azp = None;
        assert!(matches!(
            verifier
                .verify_id_token(
                    &signed_token("id-token-key", &multiple_audiences_without_azp),
                    expected_nonce
                )
                .await,
            Err(AuthError::InvalidToken)
        ));

        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "valid and invalid tokens must reuse the trusted JWKS cache"
        );
        server.abort();
    }

    #[test]
    fn jwks_requires_json_content_type() {
        assert!(OidcVerifier::is_json_content_type("application/json"));
        assert!(OidcVerifier::is_json_content_type(
            "Application/JSON; charset=utf-8"
        ));
        assert!(!OidcVerifier::is_json_content_type("text/html"));
        assert!(!OidcVerifier::is_json_content_type("application/jsonp"));
        assert!(!OidcVerifier::is_json_content_type("application/xml"));
        assert!(!OidcVerifier::is_json_content_type(""));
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
        assert!(matches!(
            cfg.validate(),
            Err(AuthError::InvalidConfiguration)
        ));
    }

    #[test]
    fn rejects_invalid_tenant_client_audience_and_scope_configuration() {
        let mut cfg = config();
        cfg.tenant_id = "common".into();
        assert!(matches!(
            cfg.validate(),
            Err(AuthError::InvalidConfiguration)
        ));

        let mut cfg = config();
        cfg.spa_client_id = "not-a-guid".into();
        assert!(matches!(
            cfg.validate(),
            Err(AuthError::InvalidConfiguration)
        ));

        let mut cfg = config();
        cfg.audience.clear();
        assert!(matches!(
            cfg.validate(),
            Err(AuthError::InvalidConfiguration)
        ));

        let mut cfg = config();
        cfg.required_scope = "openid".into();
        assert!(matches!(
            cfg.validate(),
            Err(AuthError::InvalidConfiguration)
        ));
    }

    #[test]
    fn accepts_only_the_tenant_specific_issuer_with_optional_trailing_slash() {
        let mut cfg = config();
        cfg.issuer.push('/');
        assert!(cfg.validate().is_ok());

        cfg.issuer = format!(
            "https://login.microsoftonline.com/{}/v2.0/extra",
            cfg.tenant_id
        );
        assert!(matches!(
            cfg.validate(),
            Err(AuthError::InvalidConfiguration)
        ));
    }

    fn jwk(kid: &str, kty: &str, alg: Option<&str>, use_: Option<&str>) -> Jwk {
        Jwk {
            kid: kid.into(),
            kty: kty.into(),
            n: TEST_RSA_N.into(),
            e: "AQAB".into(),
            alg: alg.map(str::to_owned),
            use_: use_.map(str::to_owned),
            key_ops: None,
        }
    }

    #[test]
    fn jwks_cache_freshness_uses_exact_ttl_boundary_without_sleeping() {
        let fetched_at = Instant::now();

        assert!(is_jwks_cache_fresh(
            fetched_at,
            fetched_at + JWKS_CACHE_TTL - Duration::from_nanos(1)
        ));
        assert!(!is_jwks_cache_fresh(
            fetched_at,
            fetched_at + JWKS_CACHE_TTL
        ));
        assert!(!is_jwks_cache_fresh(
            fetched_at,
            fetched_at + JWKS_CACHE_TTL + Duration::from_nanos(1)
        ));
    }

    #[test]
    fn rejects_tokens_with_issued_at_beyond_clock_skew() {
        let now = 1_800_000_000_u64;
        assert!(issued_at_is_valid(now as usize, now));
        assert!(issued_at_is_valid(
            (now + MAX_IAT_CLOCK_SKEW_SECS) as usize,
            now
        ));
        assert!(!issued_at_is_valid(
            (now + MAX_IAT_CLOCK_SKEW_SECS + 1) as usize,
            now
        ));
        assert!(!issued_at_is_valid(usize::MAX, now));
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
    fn rejects_empty_and_ambiguous_key_identifiers() {
        let valid = jwk("duplicate-key", "RSA", Some("RS256"), Some("sig"));
        assert!(matches!(
            OidcVerifier::decoding_key(std::slice::from_ref(&valid), ""),
            Err(AuthError::InvalidToken)
        ));

        let duplicate = vec![
            valid.clone(),
            jwk("duplicate-key", "RSA", Some("RS256"), Some("sig")),
        ];
        assert!(matches!(
            OidcVerifier::decoding_key(&duplicate, "duplicate-key"),
            Err(AuthError::InvalidToken)
        ));

        // An otherwise valid duplicate must not mask a conflicting entry.
        let conflicting = vec![
            valid,
            jwk("duplicate-key", "RSA", Some("HS256"), Some("sig")),
        ];
        assert!(matches!(
            OidcVerifier::decoding_key(&conflicting, "duplicate-key"),
            Err(AuthError::InvalidToken)
        ));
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
    fn measures_rsa_modulus_bit_length_from_decoded_base64url() {
        assert_eq!(rsa_modulus_bit_length("AQAB"), Some(17));
        assert_eq!(rsa_modulus_bit_length(TEST_RSA_N), Some(2048));
        assert_eq!(
            rsa_modulus_bit_length(&format!("gA{}", "A".repeat(1364))),
            Some(8192),
            "the maximum supported 8192-bit modulus must remain accepted"
        );
        assert_eq!(
            rsa_modulus_bit_length(&format!("AQ{}", "A".repeat(1365))),
            None,
            "a canonical base64url value representing more than 8192 bits must be rejected"
        );
        assert_eq!(rsa_modulus_bit_length(""), None);
        assert_eq!(rsa_modulus_bit_length("A"), None);
        assert_eq!(
            rsa_modulus_bit_length(&"A".repeat(MAX_RSA_MODULUS_BASE64URL_CHARS + 1)),
            None,
            "modulus encodings above the 8192-bit ceiling must be rejected before decoding"
        );
        assert_eq!(rsa_modulus_bit_length("AQ=A"), None);
        assert_eq!(rsa_modulus_bit_length("AQAB+"), None);
        assert_eq!(rsa_modulus_bit_length("AR"), None);
        assert_eq!(
            rsa_modulus_bit_length("AAECAw"),
            None,
            "Base64urlUInt modulus values must not contain leading zero octets"
        );
    }

    #[test]
    fn rejects_undersized_rsa_modulus_and_nonstandard_exponent() {
        let mut undersized = jwk("small-modulus", "RSA", Some("RS256"), Some("sig"));
        undersized.n = "AQAB".into();
        assert!(matches!(
            OidcVerifier::decoding_key(&[undersized], "small-modulus"),
            Err(AuthError::InvalidToken)
        ));

        let mut weak_exponent = jwk("weak-exponent", "RSA", Some("RS256"), Some("sig"));
        weak_exponent.e = "Aw".into();
        assert!(matches!(
            OidcVerifier::decoding_key(&[weak_exponent], "weak-exponent"),
            Err(AuthError::InvalidToken)
        ));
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

    #[test]
    fn rejects_jwk_key_operations_that_do_not_allow_signature_verification() {
        let mut encryption_only = jwk("encryption-only", "RSA", Some("RS256"), Some("sig"));
        encryption_only.key_ops = Some(vec!["encrypt".into()]);
        assert!(matches!(
            OidcVerifier::decoding_key(&[encryption_only], "encryption-only"),
            Err(AuthError::InvalidToken)
        ));

        let mut verify_capable = jwk("verify-capable", "RSA", Some("RS256"), Some("sig"));
        verify_capable.key_ops = Some(vec!["verify".into()]);
        assert!(OidcVerifier::decoding_key(&[verify_capable], "verify-capable").is_ok());

        let mut duplicate_operations =
            jwk("duplicate-operations", "RSA", Some("RS256"), Some("sig"));
        duplicate_operations.key_ops = Some(vec!["verify".into(), "verify".into()]);
        assert!(matches!(
            OidcVerifier::decoding_key(&[duplicate_operations], "duplicate-operations"),
            Err(AuthError::InvalidToken)
        ));

        let mut mixed_operations = jwk("mixed-operations", "RSA", Some("RS256"), Some("sig"));
        mixed_operations.key_ops = Some(vec!["verify".into(), "encrypt".into()]);
        assert!(matches!(
            OidcVerifier::decoding_key(&[mixed_operations], "mixed-operations"),
            Err(AuthError::InvalidToken)
        ));

        let mut empty_operation = jwk("empty-operation", "RSA", Some("RS256"), Some("sig"));
        empty_operation.key_ops = Some(vec![String::new()]);
        assert!(matches!(
            OidcVerifier::decoding_key(&[empty_operation], "empty-operation"),
            Err(AuthError::InvalidToken)
        ));
    }

    const TEST_PRIVATE_KEY: &[u8] = br#"-----BEGIN PRIVATE KEY-----
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQDyc4hLnMcUJw10
cwjx+L6/lC/qnrqvi35Zhy8x6YERegrJAedjPkYWYmslFAx6CmdwTdDqpBpjEj45
DHMvaOum8+BKFRRogHHc+qf0ZrTebQFQimj8gumHSNtd63O9lqwS0PCfvgmR/n5z
IdwpnX3psxKnci3h2shQapPuoYUQYYL4ptYUcFE5jh82e9GLC+BKV6tJIP4Rl+dK
1dHLMshneHM+3hut0GWdZQanQRXCg961CsamvwIHDQxM+lqbzi3SsioXOX8u9Mzd
1/sqfe9mFd7gHrJfZidQ8yH4Q8G/H7JnF8drP7dqQLNeLR1nKs4Zznlfx3R/jCK1
7LXzeFaJAgMBAAECggEABwU0uh5vs/QEM2NYAUxW7EyJ1/0BTNn42PYiy2AxM49Z
cUPpLk98T2Oe1J5a/3b+UxsoZH2cof0Xk3v6eIdM44hbmJQ5rg5Mvb2oUARf/Qd3
qpxcuTW/4KyfECjO23uEagW7d0n/vvF5Od44y3UFqKxdwD7RzfYRfM/z4/dbV1kH
t9iK/1oAhQ72pcHO3T6gwqTOtnKZnXQyhIeLrnGzc/meYzho02CF8MnRz7/lylDr
PGKv065Ayz44ScHO99MdCNUXMTH/eAXO98qFHQ0XQVuYcDMwTchX0Idz7iIGlFhF
BtJnpTsc3c376Ob/mhl5J5TUpwXm7RvGh/9xU9jrMQKBgQD+T5asbFTwiA2/ATvO
xk9xqUtgELPSZcXPivB0h/tcCDkCmm69RaKh8c/W+2Ryrqsu6BlI/SYCut7TECwc
ky0+Yeaxod4/9HrC4Esd6fc6fT1HCz0jfsxy9UKnHteIrKYXlEQx8TEXOuNwY1z5
pUCgXnc88kf5sS7cefQcvt1tpQKBgQD0D8dWJM1JWNmtDNpM6a2MF1Nt5qIiRAQZ
uFU3CqQIogPPJAkEOx6FwL/1liMHPH3HJIFnOBbAl0ZBJ6hqsOLU6sZXR1++e9Jy
R3S6xl3svl81VdpuJRatuGBUrsysDI9GIyuRNYOpurGdPq5vmrzoNGUwfHE7WwSa
IRWDffV4FQKBgQC8w0yenSaLByHU5dCD0bUEM9oL6znecMZcH9ANXyXXEQ9n/EM4
YCiwNfHErALKERZlEcg64hRFsHlWhsmHSEMr67U1omV6aTh5z8xR3ukwU+eZBSGT
aDnPFncr3vuyqhv6ooXf4BxFFuPc9xP7BYsrvhKZfWipULfs1OS6NX3cNQKBgQCo
z2kfKmFbxDr7uRIddNv3NAMe1xF6BfWYHKnEYnXHCtj7o38hEAsylHmx0mD0FmEh
JxziWidSms+bLWUONr8Oaj06DUIqLNcI+GfC8IXyxFJyP6nP2ZNwIUFwEV+7+Qv4
hUcTLyKceWd0zfA1faAANI1xFgHz/iaWvR92Td9FaQKBgQCaAHtyt0YdexcdtBxK
lVOMOwCSeuairGdoxsyILSYLv8Vc1VfH4bF7kfTjXhJh9Gw5n24poHLF92ZE9RFC
BLu5tXqnO5RgwzFbJk/Uvt+C3FX93n6rEy0IQJuxZl49cCBQJ1lr8V5FPjrZUCgb
PQ7/0Neep6rmgDR6l/Fbzt1cQg==
-----END PRIVATE KEY-----"#;

    const TEST_RSA_N: &str = "8nOIS5zHFCcNdHMI8fi-v5Qv6p66r4t-WYcvMemBEXoKyQHnYz5GFmJrJRQMegpncE3Q6qQaYxI-OQxzL2jrpvPgShUUaIBx3Pqn9Ga03m0BUIpo_ILph0jbXetzvZasEtDwn74Jkf5-cyHcKZ196bMSp3It4drIUGqT7qGFEGGC-KbWFHBROY4fNnvRiwvgSlerSSD-EZfnStXRyzLIZ3hzPt4brdBlnWUGp0EVwoPetQrGpr8CBw0MTPpam84t0rIqFzl_LvTM3df7Kn3vZhXe4B6yX2YnUPMh-EPBvx-yZxfHaz-3akCzXi0dZyrOGc55X8d0f4witey183hWiQ";

    const ROTATED_TEST_PRIVATE_KEY: &[u8] = br#"-----BEGIN PRIVATE KEY-----
MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC3Qkkw0QFLvPj5
nzlo8d+i9T/L1VQIcZWEh/KI1MdrM9uN7r6sLujVsaRo0yWuLwkv1yiF6ldsi9qx
Rd7JMa3BBr/skMRQquGD4gxbsTMYZvJRb+lyPTKiCqRW1MFEUxmcZAeWNRZCCo21
zwwq/SZNy//Q3a6uYNx5A1Vht5XHrXhX1YPxRdUwsjA6DEGqkkRHuKgFjOc+fGa+
xBxw4XnoqO+uMw8kg7WH9LCrXfXhin9uCwhnQEoFZgUCD2934vc6YWwLtvG1nHl4
0kx3zKIUfaDEtigAKRhEm7E53bGyiSwtJQxiVHb3rWINcicCqT/zUqd7qe5D7wDF
GquxxsufAgMBAAECggEASSpsWVKg31G/37276JPlE0UyZtmxtrtOlD7IzOuTANCQ
AF9I/iquaB8IApgGi8AYvWJ8Odchd2Nw+WTpeU9dzVq6BqOX1ZMb/ZEjGPqq6Tu0
1GHHhQY88GgqS8aesP4yk/d19fkU/WIESQm0lHdEszvW01emldVzQNddX+mxoaoI
uGAxuMuxjZnQDSJa5NImzVqFFwYTNksbuPOiyWdEQLHetFk/uqK7PrV7ftKd1nu8
a9Tuk92gn8feaK/QuTVLEYuniaaKNIVxictP3D0N2nW7n/2gpSLsybjtcIZiitCh
TBIjtsDekn0g8kQnRuyI/LwZLTaJgzJBxpmMUyldHQKBgQD1jI8N09FIrWbuUzIN
3Kp+2/0bLMBBguNRmh3ywzp2aWFCsrQ2EF0FQBQ87mAgaTTZSI/zUiVZLWK57kmp
mutpH3suyJOJLYh49bCPi07swL+iQoP8wSKPVnNwjcyfxqqQIK4AazNspGaymz1Y
ED++noSHT+GzxzdDvncenea0YwKBgQC/DweH0a9Tta6nvN2i38FujfzabDxkQWiu
fXpvs34rWiikahuJNYx8cQVIEJ99xDPxyi8aBniwo1TnUz+GOoUwTIGfAU1GYp59
/3Y8I11gaGelT8q3wTbHqH5ybbI5dgBkZqOEPVUbYAXFG9BNl/KGPDjsJGhsLBxS
YNGOPCdalQKBgEqnSlLk5EsZVSL+Lkiinz9keMZLS8RfG+eSWKqXCm43ybcyh7Gs
NevDuKNxwc34znWFJybOAcbkEpD+zmx/SjUyugvWNWzOaCCGagCqVPuL+ndFi8VL
nss/eGdu5RhqmS6qkNxVu1O7g/GnWvYsMoUswpQ1CCTVW4sAHE01qo+LAoGBALz1
r1v73WxsJvYMzCOXK2cdFPQt0jjRnCffQCWTn3he7g1WSC+W/3/gA/o3PpaTY1CC
x7z0o48HqyQyaIRoAmw3boeFMRko1loFO7nUvDhqaf/Mf9DnTjd/hLfFmFxOQasK
/DQAuNifSnWcwZLMcfejPiUHCSPbKJOs3/TNt5pVAoGAf8XRhgjdLas3H8f/UfS4
SeBdBvqYMtw4q1yA01/yogir8VjfQvJqfeViwkMKE8TdFPK5sGQbg38oKEeW9vm1
JtYkHoAdisXYNq5K++xqmYqQ8Zy1r1NZjPLcHt/A3ZbbHLQdiZzkU7jTGJJEKEOh
Zpim6auiQJPHRNmd7KexQAE=
-----END PRIVATE KEY-----"#;

    const ROTATED_TEST_RSA_N: &str = "t0JJMNEBS7z4-Z85aPHfovU_y9VUCHGVhIfyiNTHazPbje6-rC7o1bGkaNMlri8JL9cohepXbIvasUXeyTGtwQa_7JDEUKrhg-IMW7EzGGbyUW_pcj0yogqkVtTBRFMZnGQHljUWQgqNtc8MKv0mTcv_0N2urmDceQNVYbeVx614V9WD8UXVMLIwOgxBqpJER7ioBYznPnxmvsQccOF56KjvrjMPJIO1h_Swq1314Yp_bgsIZ0BKBWYFAg9vd-L3OmFsC7bxtZx5eNJMd8yiFH2gxLYoACkYRJuxOd2xsoksLSUMYlR2961iDXInAqk_81Kne6nuQ-8AxRqrscbLnw";

    fn jwks_with_modulus(kid: &str, modulus: &str) -> String {
        serde_json::json!({
            "keys": [{
                "kid": kid,
                "kty": "RSA",
                "n": modulus,
                "e": "AQAB",
                "alg": "RS256",
                "use": "sig"
            }]
        })
        .to_string()
    }

    fn test_jwks(kid: &str) -> String {
        jwks_with_modulus(kid, TEST_RSA_N)
    }

    fn signed_token_with_key(kid: &str, claims: &EntraClaims, private_key: &[u8]) -> String {
        let mut header = jsonwebtoken::Header::new(Algorithm::RS256);
        header.kid = Some(kid.to_owned());
        jsonwebtoken::encode(
            &header,
            claims,
            &jsonwebtoken::EncodingKey::from_rsa_pem(private_key)
                .expect("valid test-only RSA private key"),
        )
        .expect("test token can be signed")
    }

    fn signed_token(kid: &str, claims: &EntraClaims) -> String {
        signed_token_with_key(kid, claims, TEST_PRIVATE_KEY)
    }

    fn valid_claims() -> EntraClaims {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_secs() as usize;
        EntraClaims {
            iss: config().issuer,
            sub: "test-subject-123".into(),
            aud: serde_json::json!(SPA),
            exp: now + 3600,
            iat: now,
            nbf: None,
            tid: TENANT.into(),
            ver: "2.0".into(),
            azp: Some(SPA.into()),
            nonce: None,
            scp: Some("openid profile access_as_user".into()),
            email: Some("assessor@example.test".into()),
            name: Some("Test Assessor".into()),
        }
    }

    async fn spawn_jwks_server(
        documents: Vec<String>,
    ) -> (
        String,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::{
            collections::VecDeque,
            sync::{
                Arc as StdArc, Mutex,
                atomic::{AtomicUsize, Ordering},
            },
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local JWKS test server");
        let address = listener.local_addr().expect("local server address");
        let fallback = documents
            .last()
            .cloned()
            .unwrap_or_else(|| r#"{"keys":[]}"#.into());
        let queue = StdArc::new(Mutex::new(VecDeque::from(documents)));
        let requests = StdArc::new(AtomicUsize::new(0));
        let task_queue = StdArc::clone(&queue);
        let task_requests = StdArc::clone(&requests);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut request = [0_u8; 4096];
                let _ = stream.read(&mut request).await;
                let document = task_queue
                    .lock()
                    .expect("JWKS response queue lock")
                    .pop_front()
                    .unwrap_or_else(|| fallback.clone());
                task_requests.fetch_add(1, Ordering::SeqCst);
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    document.len(),
                    document
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        (format!("http://{address}/keys"), requests, task)
    }

    async fn spawn_jwks_status_server(
        responses: Vec<(u16, String)>,
    ) -> (
        String,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::{
            collections::VecDeque,
            sync::{
                Arc as StdArc, Mutex,
                atomic::{AtomicUsize, Ordering},
            },
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local JWKS status server");
        let address = listener.local_addr().expect("local server address");
        let fallback = responses.last().cloned().unwrap_or((503, String::new()));
        let queue = StdArc::new(Mutex::new(VecDeque::from(responses)));
        let requests = StdArc::new(AtomicUsize::new(0));
        let task_queue = StdArc::clone(&queue);
        let task_requests = StdArc::clone(&requests);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut request = [0_u8; 4096];
                let _ = stream.read(&mut request).await;
                let (status, body) = task_queue
                    .lock()
                    .expect("JWKS response queue lock")
                    .pop_front()
                    .unwrap_or_else(|| fallback.clone());
                task_requests.fetch_add(1, Ordering::SeqCst);
                let reason = match status {
                    200 => "OK",
                    429 => "Too Many Requests",
                    500 => "Internal Server Error",
                    503 => "Service Unavailable",
                    _ => "Test Status",
                };
                let response = format!(
                    "HTTP/1.1 {status} {reason}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        (format!("http://{address}/keys"), requests, task)
    }

    async fn spawn_jwks_raw_response_server(
        responses: Vec<String>,
    ) -> (
        String,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
        tokio::task::JoinHandle<()>,
    ) {
        use std::{
            collections::VecDeque,
            sync::{
                Arc as StdArc, Mutex,
                atomic::{AtomicUsize, Ordering},
            },
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local raw JWKS server");
        let address = listener.local_addr().expect("raw server address");
        let fallback = responses.last().cloned().unwrap_or_else(|| {
            "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                .into()
        });
        let queue = StdArc::new(Mutex::new(VecDeque::from(responses)));
        let requests = StdArc::new(AtomicUsize::new(0));
        let task_queue = StdArc::clone(&queue);
        let task_requests = StdArc::clone(&requests);

        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let mut request = [0_u8; 4096];
                let _ = stream.read(&mut request).await;
                let response = task_queue
                    .lock()
                    .expect("raw JWKS response queue lock")
                    .pop_front()
                    .unwrap_or_else(|| fallback.clone());
                task_requests.fetch_add(1, Ordering::SeqCst);
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        (format!("http://{address}/keys"), requests, task)
    }

    #[tokio::test]
    async fn retries_jwks_fetch_after_a_truncated_http_response_body() {
        let truncated = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: 128\r\nconnection: close\r\n\r\n{}",
            r#"{"keys":[]}"#
        );
        let valid_body = test_jwks("test-key");
        let valid_response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            valid_body.len(),
            valid_body
        );
        let (url, requests, server) =
            spawn_jwks_raw_response_server(vec![truncated, valid_response]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let token = signed_token("test-key", &valid_claims());

        assert!(matches!(
            verifier.verify(&token).await,
            Err(AuthError::KeyServiceUnavailable)
        ));
        let principal = verifier
            .verify(&token)
            .await
            .expect("valid JWKS response should recover after a truncated body");

        assert_eq!(principal.subject, "test-subject-123");
        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "truncated response must not be cached and the next request must retry"
        );
        server.abort();
    }

    #[tokio::test]
    async fn retries_jwks_fetch_after_request_timeout() {
        use std::{
            sync::{
                Arc as StdArc,
                atomic::{AtomicUsize, Ordering},
            },
            time::Duration,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local timeout test server");
        let address = listener.local_addr().expect("timeout server address");
        let requests = StdArc::new(AtomicUsize::new(0));
        let task_requests = StdArc::clone(&requests);
        let body = test_jwks("test-key");
        let response = format!(
            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
            body.len(),
            body
        );

        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                let request_number = task_requests.fetch_add(1, Ordering::SeqCst) + 1;
                let response = response.clone();
                tokio::spawn(async move {
                    let mut request = [0_u8; 4096];
                    let _ = stream.read(&mut request).await;
                    if request_number == 1 {
                        tokio::time::sleep(Duration::from_millis(150)).await;
                    }
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });

        let verifier = OidcVerifier::with_jwks_url_and_timeout(
            config(),
            format!("http://{address}/keys"),
            Duration::from_millis(30),
        )
        .expect("test verifier with short request timeout");
        let token = signed_token("test-key", &valid_claims());

        assert!(matches!(
            verifier.verify(&token).await,
            Err(AuthError::KeyServiceUnavailable)
        ));
        let principal = verifier
            .verify(&token)
            .await
            .expect("JWKS fetch should recover after the timed-out request");

        assert_eq!(principal.subject, "test-subject-123");
        assert_eq!(
            requests.load(Ordering::SeqCst),
            2,
            "timed-out response must not be cached and the next request must retry"
        );
        server.abort();
    }

    #[tokio::test]
    async fn retries_jwks_fetch_after_connection_failure() {
        use tokio::{
            io::{AsyncReadExt, AsyncWriteExt},
            net::TcpListener,
        };

        let reservation = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("reserve local test port");
        let address = reservation.local_addr().expect("reserved address");
        drop(reservation);

        let verifier = OidcVerifier::with_jwks_url(config(), format!("http://{address}/keys"))
            .expect("test verifier");
        let token = signed_token("test-key", &valid_claims());

        assert!(matches!(
            verifier.verify(&token).await,
            Err(AuthError::KeyServiceUnavailable)
        ));

        let listener = TcpListener::bind(address)
            .await
            .expect("start JWKS server after initial connection failure");
        let document = test_jwks("test-key");
        let server = tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut request = [0_u8; 4096];
                let _ = stream.read(&mut request).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
                    document.len(),
                    document
                );
                let _ = stream.write_all(response.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let principal = verifier
            .verify(&token)
            .await
            .expect("JWKS fetch should recover after connection failure");
        assert_eq!(principal.subject, "test-subject-123");
        server.await.expect("JWKS test server task");
    }

    #[tokio::test]
    async fn retries_jwks_fetch_after_rate_limit_and_server_error_responses() {
        for status in [429, 500] {
            let (url, requests, server) = spawn_jwks_status_server(vec![
                (status, String::new()),
                (200, test_jwks("test-key")),
            ])
            .await;
            let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
            let token = signed_token("test-key", &valid_claims());

            assert!(matches!(
                verifier.verify(&token).await,
                Err(AuthError::KeyServiceUnavailable)
            ));
            let principal = verifier
                .verify(&token)
                .await
                .expect("valid JWKS response should recover after upstream error");

            assert_eq!(principal.subject, "test-subject-123");
            assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
            server.abort();
        }
    }

    #[tokio::test]
    async fn retries_unknown_kid_refresh_immediately_after_upstream_failure() {
        let (url, requests, server) = spawn_jwks_status_server(vec![
            (200, r#"{"keys":[]}"#.to_owned()),
            (503, String::new()),
            (200, test_jwks("test-key")),
        ])
        .await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let token = signed_token("test-key", &valid_claims());

        assert!(matches!(
            verifier.verify(&token).await,
            Err(AuthError::KeyServiceUnavailable)
        ));
        let principal = verifier
            .verify(&token)
            .await
            .expect("unknown-kid refresh should recover immediately after upstream failure");

        assert_eq!(principal.subject, "test-subject-123");
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 3);
        server.abort();
    }

    #[tokio::test]
    async fn retries_jwks_fetch_after_http_service_unavailable() {
        let (url, requests, server) =
            spawn_jwks_status_server(vec![(503, String::new()), (200, test_jwks("test-key"))])
                .await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let token = signed_token("test-key", &valid_claims());

        assert!(matches!(
            verifier.verify(&token).await,
            Err(AuthError::KeyServiceUnavailable)
        ));
        let principal = verifier
            .verify(&token)
            .await
            .expect("valid JWKS response should recover after HTTP 503");

        assert_eq!(principal.subject, "test-subject-123");
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
        server.abort();
    }

    #[tokio::test]
    async fn expired_jwks_cache_recovers_after_temporary_upstream_failure() {
        let (url, requests, server) =
            spawn_jwks_status_server(vec![(503, String::new()), (200, test_jwks("test-key"))])
                .await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");

        let stale_keys: Jwks =
            serde_json::from_str(&test_jwks("test-key")).expect("valid stale test JWKS");
        *verifier.cache.write().await = Some(CachedKeys {
            keys: stale_keys.keys,
            fetched_at: Instant::now() - JWKS_CACHE_TTL,
        });

        let token = signed_token("test-key", &valid_claims());
        assert!(matches!(
            verifier.verify(&token).await,
            Err(AuthError::KeyServiceUnavailable)
        ));

        let principal = verifier
            .verify(&token)
            .await
            .expect("expired cache should recover after the JWKS endpoint becomes available");
        assert_eq!(principal.subject, "test-subject-123");
        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "failed refresh must not be cached and the next request must retry"
        );

        let cached = verifier.cache.read().await;
        let entry = cached.as_ref().expect("successful refresh populates cache");
        assert!(is_jwks_cache_fresh(entry.fetched_at, Instant::now()));
        assert_eq!(entry.keys.len(), 1);
        assert_eq!(entry.keys[0].kid, "test-key");
        server.abort();
    }

    #[tokio::test]
    async fn retries_jwks_fetch_after_an_invalid_json_response() {
        let (url, requests, server) =
            spawn_jwks_server(vec![r#"{"keys":[}"#.to_owned(), test_jwks("test-key")]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let token = signed_token("test-key", &valid_claims());

        assert!(matches!(
            verifier.verify(&token).await,
            Err(AuthError::KeyServiceUnavailable)
        ));
        let principal = verifier
            .verify(&token)
            .await
            .expect("valid JWKS response should recover after malformed response");

        assert_eq!(principal.subject, "test-subject-123");
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
        server.abort();
    }

    #[tokio::test]
    async fn refreshes_after_an_empty_jwks_document_when_the_key_is_unknown() {
        let (url, requests, server) =
            spawn_jwks_server(vec![r#"{"keys":[]}"#.to_owned(), test_jwks("test-key")]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let token = signed_token("test-key", &valid_claims());

        // An empty JWKS is cached as a valid document. The missing kid then
        // triggers the bounded unknown-kid refresh path within the same request.
        let principal = verifier
            .verify(&token)
            .await
            .expect("newly published key should be fetched by unknown-kid refresh");

        assert_eq!(principal.subject, "test-subject-123");
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
        server.abort();
    }

    #[tokio::test]
    async fn retries_after_a_jwks_document_with_duplicate_key_ids() {
        let duplicate_document = serde_json::json!({
            "keys": [
                {
                    "kid": "duplicate-key",
                    "kty": "RSA",
                    "n": TEST_RSA_N,
                    "e": "AQAB",
                    "alg": "RS256",
                    "use": "sig"
                },
                {
                    "kid": "duplicate-key",
                    "kty": "RSA",
                    "n": ROTATED_TEST_RSA_N,
                    "e": "AQAB",
                    "alg": "RS256",
                    "use": "sig"
                }
            ]
        })
        .to_string();
        let (url, requests, server) =
            spawn_jwks_server(vec![duplicate_document, test_jwks("test-key")]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let token = signed_token("test-key", &valid_claims());

        assert!(matches!(
            verifier.verify(&token).await,
            Err(AuthError::KeyServiceUnavailable)
        ));
        let principal = verifier
            .verify(&token)
            .await
            .expect("valid JWKS should be fetched after rejecting duplicate key IDs");

        assert_eq!(principal.subject, "test-subject-123");
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
        server.abort();
    }

    #[tokio::test]
    async fn rejects_jwks_documents_with_blank_key_identifiers() {
        let invalid_document = serde_json::json!({
            "keys": [{
                "kid": "   ",
                "kty": "RSA",
                "n": TEST_RSA_N,
                "e": "AQAB",
                "alg": "RS256",
                "use": "sig"
            }]
        })
        .to_string();
        let (url, requests, server) =
            spawn_jwks_server(vec![invalid_document, test_jwks("test-key")]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let token = signed_token("test-key", &valid_claims());

        assert!(matches!(
            verifier.verify(&token).await,
            Err(AuthError::KeyServiceUnavailable)
        ));
        let principal = verifier
            .verify(&token)
            .await
            .expect("valid JWKS should be fetched after rejecting a blank kid");
        assert_eq!(principal.subject, "test-subject-123");
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
        server.abort();
    }

    #[tokio::test]
    async fn rejects_jwks_documents_with_more_than_one_hundred_keys() {
        let keys: Vec<_> = (0..=100)
            .map(|index| {
                serde_json::json!({
                    "kid": format!("key-{index}"),
                    "kty": "RSA",
                    "n": TEST_RSA_N,
                    "e": "AQAB",
                    "alg": "RS256",
                    "use": "sig"
                })
            })
            .collect();
        let oversized_key_set = serde_json::json!({ "keys": keys }).to_string();
        let (url, requests, server) =
            spawn_jwks_server(vec![oversized_key_set, test_jwks("test-key")]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let token = signed_token("test-key", &valid_claims());

        assert!(matches!(
            verifier.verify(&token).await,
            Err(AuthError::KeyServiceUnavailable)
        ));
        let principal = verifier
            .verify(&token)
            .await
            .expect("valid JWKS should be fetched after rejecting an oversized key set");
        assert_eq!(principal.subject, "test-subject-123");
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
        server.abort();
    }

    #[tokio::test]
    async fn rejects_jwks_documents_larger_than_the_configured_limit() {
        let oversized_document = format!(
            r#"{{"keys":[],"padding":"{}"}}"#,
            "x".repeat(MAX_JWKS_DOCUMENT_BYTES)
        );
        let (url, _, server) = spawn_jwks_server(vec![oversized_document]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");

        assert!(matches!(
            verifier
                .verify(&signed_token("test-key", &valid_claims()))
                .await,
            Err(AuthError::KeyServiceUnavailable)
        ));
        server.abort();
    }

    #[tokio::test]
    async fn verifies_a_valid_rsa_signed_entra_token_against_local_jwks() {
        let (url, _, server) = spawn_jwks_server(vec![test_jwks("test-key")]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let principal = verifier
            .verify(&signed_token("test-key", &valid_claims()))
            .await
            .expect("valid signed token");

        assert_eq!(principal.subject, "test-subject-123");
        assert_eq!(principal.tenant_id, TENANT);
        assert_eq!(principal.email.as_deref(), Some("assessor@example.test"));
        server.abort();
    }

    #[tokio::test]
    async fn accepts_a_token_after_its_not_before_time() {
        let (url, _, server) = spawn_jwks_server(vec![test_jwks("test-key")]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let mut claims = valid_claims();
        claims.nbf = Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock after epoch")
                .as_secs() as usize
                - 60,
        );

        let principal = verifier
            .verify(&signed_token("test-key", &claims))
            .await
            .expect("token whose not-before time has passed should be accepted");
        assert_eq!(principal.subject, "test-subject-123");
        server.abort();
    }

    #[tokio::test]
    async fn rejects_a_token_with_an_invalid_rsa_signature() {
        let (url, _, server) = spawn_jwks_server(vec![test_jwks("test-key")]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let mut token = signed_token("test-key", &valid_claims());
        let signature_start = token.rfind('.').expect("JWT signature separator") + 1;
        let replacement = if token.as_bytes()[signature_start] == b'A' {
            'B'
        } else {
            'A'
        };
        token.replace_range(
            signature_start..signature_start + 1,
            &replacement.to_string(),
        );

        assert!(matches!(
            verifier.verify(&token).await,
            Err(AuthError::InvalidToken)
        ));
        server.abort();
    }

    #[tokio::test]
    async fn rejects_invalid_issuer_audience_tenant_client_scope_and_expiration() {
        let (url, _, server) = spawn_jwks_server(vec![test_jwks("test-key")]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");

        let mut cases = Vec::new();

        let mut claims = valid_claims();
        claims.iss = "https://login.microsoftonline.com/common/v2.0".into();
        cases.push(claims);

        let mut claims = valid_claims();
        claims.aud = serde_json::json!("00000000-0000-4000-8000-000000000000");
        cases.push(claims);

        let mut claims = valid_claims();
        claims.tid = "99999999-9999-4999-8999-999999999999".into();
        cases.push(claims);

        let mut claims = valid_claims();
        claims.azp = Some("00000000-0000-4000-8000-000000000000".into());
        cases.push(claims);

        let mut claims = valid_claims();
        claims.scp = Some("openid profile".into());
        cases.push(claims);

        let mut claims = valid_claims();
        claims.sub = "   ".into();
        cases.push(claims);

        let mut claims = valid_claims();
        claims.ver = "1.0".into();
        cases.push(claims);

        let mut claims = valid_claims();
        claims.azp = None;
        cases.push(claims);

        let mut claims = valid_claims();
        claims.scp = None;
        cases.push(claims);

        let mut claims = valid_claims();
        claims.iat = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_secs() as usize
            + MAX_IAT_CLOCK_SKEW_SECS as usize
            + 1;
        cases.push(claims);

        let mut claims = valid_claims();
        claims.nbf = Some(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("system clock after epoch")
                .as_secs() as usize
                + 300,
        );
        cases.push(claims);

        let mut claims = valid_claims();
        claims.exp = 1;
        cases.push(claims);

        for (case_index, claims) in cases.into_iter().enumerate() {
            let token = signed_token("test-key", &claims);
            assert!(
                matches!(verifier.verify(&token).await, Err(AuthError::InvalidToken)),
                "invalid Entra claims case {case_index} must be rejected"
            );
        }
        server.abort();
    }

    #[tokio::test]
    async fn refreshes_jwks_when_a_new_key_id_is_published() {
        // The token is signed by a different RSA key pair than the initial JWKS.
        // This proves actual key-material rotation, not only a kid string change.
        let (url, requests, server) = spawn_jwks_server(vec![
            test_jwks("previous-key"),
            jwks_with_modulus("rotated-key", ROTATED_TEST_RSA_N),
        ])
        .await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");

        let principal = verifier
            .verify(&signed_token_with_key(
                "rotated-key",
                &valid_claims(),
                ROTATED_TEST_PRIVATE_KEY,
            ))
            .await
            .expect("new RSA key accepted after trusted JWKS refresh");

        assert_eq!(principal.subject, "test-subject-123");
        assert_eq!(requests.load(std::sync::atomic::Ordering::SeqCst), 2);
        server.abort();
    }

    #[tokio::test]
    async fn concurrent_cold_cache_verifications_share_one_jwks_fetch() {
        let (url, requests, server) = spawn_jwks_server(vec![test_jwks("test-key")]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let token = signed_token("test-key", &valid_claims());

        let mut tasks = Vec::new();
        for _ in 0..24 {
            let verifier = verifier.clone();
            let token = token.clone();
            tasks.push(tokio::spawn(async move { verifier.verify(&token).await }));
        }

        for task in tasks {
            let principal = task.await.expect("verification task").expect("valid token");
            assert_eq!(principal.subject, "test-subject-123");
        }

        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "concurrent cold-cache requests must coalesce into one JWKS fetch"
        );
        server.abort();
    }

    #[tokio::test]
    async fn concurrent_expired_cache_verifications_share_one_jwks_refresh() {
        let (url, requests, server) = spawn_jwks_server(vec![test_jwks("test-key")]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let stale_keys: Jwks =
            serde_json::from_str(&test_jwks("test-key")).expect("valid test JWKS");
        *verifier.cache.write().await = Some(CachedKeys {
            keys: stale_keys.keys,
            fetched_at: Instant::now() - JWKS_CACHE_TTL,
        });
        let token = signed_token("test-key", &valid_claims());

        let mut tasks = Vec::new();
        for _ in 0..24 {
            let verifier = verifier.clone();
            let token = token.clone();
            tasks.push(tokio::spawn(async move { verifier.verify(&token).await }));
        }

        for task in tasks {
            let principal = task.await.expect("verification task").expect("valid token");
            assert_eq!(principal.subject, "test-subject-123");
        }

        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "concurrent expired-cache requests must coalesce into one JWKS refresh"
        );
        server.abort();
    }

    #[tokio::test]
    async fn expired_cache_refresh_replaces_rotated_signing_key() {
        let rotated_jwks = jwks_with_modulus("rotated-key", ROTATED_TEST_RSA_N);
        let (url, requests, server) = spawn_jwks_server(vec![rotated_jwks]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");

        let stale_keys: Jwks =
            serde_json::from_str(&test_jwks("old-key")).expect("valid stale test JWKS");
        *verifier.cache.write().await = Some(CachedKeys {
            keys: stale_keys.keys,
            fetched_at: Instant::now() - JWKS_CACHE_TTL,
        });

        let token = signed_token_with_key("rotated-key", &valid_claims(), ROTATED_TEST_PRIVATE_KEY);
        let principal = verifier
            .verify(&token)
            .await
            .expect("rotated key token is valid");
        assert_eq!(principal.subject, "test-subject-123");
        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "an expired cache must be refreshed exactly once"
        );

        let cached = verifier.cache.read().await;
        let cached_keys = &cached.as_ref().expect("refreshed JWKS cache").keys;
        assert_eq!(cached_keys.len(), 1);
        assert_eq!(cached_keys[0].kid, "rotated-key");
        server.abort();
    }

    #[tokio::test]
    async fn concurrent_expired_cache_rotation_shares_one_refresh_and_accepts_all_tokens() {
        let rotated_jwks = jwks_with_modulus("rotated-key", ROTATED_TEST_RSA_N);
        let (url, requests, server) = spawn_jwks_server(vec![rotated_jwks]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");

        let stale_keys: Jwks =
            serde_json::from_str(&test_jwks("old-key")).expect("valid stale test JWKS");
        *verifier.cache.write().await = Some(CachedKeys {
            keys: stale_keys.keys,
            fetched_at: Instant::now() - JWKS_CACHE_TTL,
        });

        let token = signed_token_with_key("rotated-key", &valid_claims(), ROTATED_TEST_PRIVATE_KEY);
        let mut tasks = Vec::new();
        for _ in 0..24 {
            let verifier = verifier.clone();
            let token = token.clone();
            tasks.push(tokio::spawn(async move { verifier.verify(&token).await }));
        }

        for task in tasks {
            let principal = task
                .await
                .expect("verification task")
                .expect("rotated-key token must verify after shared refresh");
            assert_eq!(principal.subject, "test-subject-123");
        }

        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "concurrent expired-cache rotation must coalesce into one JWKS refresh"
        );

        let cached = verifier.cache.read().await;
        let cached_keys = &cached.as_ref().expect("refreshed JWKS cache").keys;
        assert_eq!(cached_keys.len(), 1);
        assert_eq!(cached_keys[0].kid, "rotated-key");
        server.abort();
    }

    #[tokio::test]
    async fn concurrent_unknown_kid_requests_share_one_refresh_attempt() {
        let empty_jwks = r#"{"keys":[]}"#.to_owned();
        let (url, requests, server) = spawn_jwks_server(vec![empty_jwks.clone(), empty_jwks]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let token = signed_token("unpublished-key", &valid_claims());

        let mut tasks = Vec::new();
        for _ in 0..24 {
            let verifier = verifier.clone();
            let token = token.clone();
            tasks.push(tokio::spawn(async move { verifier.verify(&token).await }));
        }

        for task in tasks {
            assert!(matches!(
                task.await.expect("verification task"),
                Err(AuthError::InvalidToken)
            ));
        }

        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "concurrent unknown-kid requests must make one initial fetch and one throttled refresh"
        );
        server.abort();
    }

    #[tokio::test]
    async fn unknown_kid_refresh_does_not_evict_previously_trusted_signing_keys() {
        let (url, requests, server) =
            spawn_jwks_server(vec![test_jwks("trusted-key"), r#"{"keys":[]}"#.to_owned()]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let trusted_token = signed_token("trusted-key", &valid_claims());
        let unknown_token = signed_token("unpublished-key", &valid_claims());

        let trusted = verifier
            .verify(&trusted_token)
            .await
            .expect("initial trusted key should verify");
        assert_eq!(trusted.subject, "test-subject-123");

        assert!(matches!(
            verifier.verify(&unknown_token).await,
            Err(AuthError::InvalidToken)
        ));

        let trusted_after_refresh = verifier
            .verify(&trusted_token)
            .await
            .expect("unknown-kid refresh must not evict the trusted cached key");
        assert_eq!(trusted_after_refresh.subject, "test-subject-123");
        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "unknown-kid refresh should be bounded and preserve the trusted cache"
        );
        server.abort();
    }

    #[tokio::test]
    async fn unknown_kid_requests_are_throttled_across_verification_calls() {
        let empty_jwks = r#"{"keys":[]}"#.to_owned();
        let (url, requests, server) = spawn_jwks_server(vec![empty_jwks.clone(), empty_jwks]).await;
        let verifier = OidcVerifier::with_jwks_url(config(), url).expect("test verifier");
        let token = signed_token("attacker-controlled-kid", &valid_claims());

        assert!(matches!(
            verifier.verify(&token).await,
            Err(AuthError::InvalidToken)
        ));
        assert!(matches!(
            verifier.verify(&token).await,
            Err(AuthError::InvalidToken)
        ));
        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "one initial fetch and one permitted unknown-kid refresh"
        );
        server.abort();
    }

    #[tokio::test]
    async fn valid_entra_token_passes_http_authentication_and_reaches_tenant_handler() {
        use axum::{
            body::Body,
            http::{Request, StatusCode, header::AUTHORIZATION},
        };
        use sqlx::postgres::PgPoolOptions;
        use tower::ServiceExt;

        use crate::{build_router, state::AppState};

        let (jwks_url, requests, server) = spawn_jwks_server(vec![test_jwks("test-key")]).await;
        let oidc = OidcVerifier::with_jwks_url(config(), jwks_url)
            .expect("test verifier with local JWKS endpoint");
        let db = PgPoolOptions::new()
            .max_connections(1)
            .connect_lazy("postgres://test:test@127.0.0.1:1/test")
            .expect("lazy test database pool");
        let app = build_router(AppState::new(
            db,
            oidc,
            axum::http::HeaderValue::from_static("http://localhost:5173"),
        ));
        let token = signed_token("test-key", &valid_claims());

        let response = app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/tenants/{TENANT}/memberships"))
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .expect("valid authenticated request"),
            )
            .await
            .expect("router response");

        // The deliberately unreachable database makes the tenant handler fail
        // after the signed token has passed OIDC verification. The HTTP runtime's
        // request-timeout middleware maps that dependency failure to 408. A 401
        // would mean the HTTP authentication path rejected the valid test token.
        assert_eq!(response.status(), StatusCode::REQUEST_TIMEOUT);
        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "valid token should trigger exactly one local JWKS fetch"
        );
        assert_eq!(
            response.headers()[axum::http::header::CACHE_CONTROL],
            "no-store"
        );
        server.abort();
    }

    #[tokio::test]
    #[ignore = "requires migrated PostgreSQL database and least-privilege runtime grants"]
    async fn valid_entra_token_uses_postgres_and_enforces_tenant_authorization() {
        use axum::{
            body::{Body, to_bytes},
            http::{Method, Request, StatusCode, header::AUTHORIZATION},
        };
        use sqlx::postgres::PgPoolOptions;
        use tower::ServiceExt;

        use crate::{build_router, state::AppState};

        const APP_TENANT_A: &str = "91111111-1111-4111-8111-111111111111";
        const APP_TENANT_B: &str = "92222222-2222-4222-8222-222222222222";
        const ADMIN_ID: &str = "9a111111-1111-4111-8111-111111111111";
        const ASSESSOR_ID: &str = "9a222222-2222-4222-8222-222222222222";
        const MEMBER_ID: &str = "9a333333-3333-4333-8333-333333333333";
        const ADMIN_MEMBERSHIP: &str = "9b111111-1111-4111-8111-111111111111";
        const ASSESSOR_MEMBERSHIP: &str = "9b222222-2222-4222-8222-222222222222";
        const MEMBER_MEMBERSHIP: &str = "9b333333-3333-4333-8333-333333333333";

        let database_url = std::env::var("TEST_DATABASE_URL")
            .expect("TEST_DATABASE_URL must point to the migrated CI PostgreSQL database");
        let admin_db = PgPoolOptions::new()
            .max_connections(1)
            .connect(&database_url)
            .await
            .expect("connect as CI database administrator");

        sqlx::query(
            "INSERT INTO tenants (id, slug, display_name, status)
             VALUES ($1::uuid, 'rust-http-it-a-20261227', 'Rust HTTP Integration A', 'active'),
                    ($2::uuid, 'rust-http-it-b-20261227', 'Rust HTTP Integration B', 'active')
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(APP_TENANT_A)
        .bind(APP_TENANT_B)
        .execute(&admin_db)
        .await
        .expect("seed integration tenants");

        let issuer = config().issuer;
        sqlx::query(
            "INSERT INTO app_users (id, oidc_issuer, oidc_subject, email, display_name, status)
             VALUES
               ($1::uuid, $4, 'rust-http-admin-subject', 'admin@integration.test', 'HTTP Admin', 'active'),
               ($2::uuid, $4, 'rust-http-assessor-subject', 'assessor@integration.test', 'HTTP Assessor', 'active'),
               ($3::uuid, $4, 'rust-http-member-subject', 'member@integration.test', 'HTTP Member', 'active'),
               ('9a444444-1111-4111-8111-111111111111'::uuid, $4, 'rust-http-reviewer-one', 'reviewer1@integration.test', 'HTTP Reviewer One', 'active'),
               ('9a555555-1111-4111-8111-111111111111'::uuid, $4, 'rust-http-reviewer-two', 'reviewer2@integration.test', 'HTTP Reviewer Two', 'active'),
               ('9a666666-1111-4111-8111-111111111111'::uuid, $4, 'rust-http-manager-subject', 'manager@integration.test', 'HTTP Manager', 'active'),
               ('9a777777-1111-4111-8111-111111111111'::uuid, $4, 'rust-http-viewer-subject', 'viewer@integration.test', 'HTTP Viewer', 'active')
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(ADMIN_ID)
        .bind(ASSESSOR_ID)
        .bind(MEMBER_ID)
        .bind(&issuer)
        .execute(&admin_db)
        .await
        .expect("seed integration users");

        sqlx::query(
            "INSERT INTO memberships (id, tenant_id, user_id, role, status)
             VALUES
               ($1::uuid, $4::uuid, $5::uuid, 'tenant_administrator', 'active'),
               ($2::uuid, $4::uuid, $6::uuid, 'assessor', 'active'),
               ($3::uuid, $4::uuid, $7::uuid, 'client_viewer', 'active'),
               ('9b444444-1111-4111-8111-111111111111'::uuid, $4::uuid, '9a444444-1111-4111-8111-111111111111'::uuid, 'reviewer', 'active'),
               ('9b555555-1111-4111-8111-111111111111'::uuid, $4::uuid, '9a555555-1111-4111-8111-111111111111'::uuid, 'reviewer', 'active'),
               ('9b666666-1111-4111-8111-111111111111'::uuid, $4::uuid, '9a666666-1111-4111-8111-111111111111'::uuid, 'engagement_manager', 'active'),
               ('9b777777-1111-4111-8111-111111111111'::uuid, $4::uuid, '9a777777-1111-4111-8111-111111111111'::uuid, 'client_viewer', 'active')
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(ADMIN_MEMBERSHIP)
        .bind(ASSESSOR_MEMBERSHIP)
        .bind(MEMBER_MEMBERSHIP)
        .bind(APP_TENANT_A)
        .bind(ADMIN_ID)
        .bind(ASSESSOR_ID)
        .bind(MEMBER_ID)
        .execute(&admin_db)
        .await
        .expect("seed integration memberships");
        admin_db.close().await;

        let runtime_db = PgPoolOptions::new()
            .max_connections(1)
            .connect(&database_url)
            .await
            .expect("connect runtime test pool");
        sqlx::query("SET ROLE assessment_api_runtime")
            .execute(&runtime_db)
            .await
            .expect("assume least-privilege API runtime role");

        let (jwks_url, requests, server) =
            spawn_jwks_server(vec![test_jwks("integration-key")]).await;
        let oidc = OidcVerifier::with_jwks_url(config(), jwks_url)
            .expect("test verifier with local JWKS endpoint");

        let mut admin_claims = valid_claims();
        admin_claims.sub = "rust-http-admin-subject".into();
        let admin_token = signed_token("integration-key", &admin_claims);
        let admin_app = build_router(AppState::new(
            runtime_db.clone(),
            oidc.clone(),
            axum::http::HeaderValue::from_static("http://localhost:5173"),
        ));
        let admin_response = admin_app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/tenants/{APP_TENANT_A}/memberships?limit=10"
                    ))
                    .header(AUTHORIZATION, format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .expect("valid admin request"),
            )
            .await
            .expect("admin router response");
        assert_eq!(admin_response.status(), StatusCode::OK);
        let admin_body = to_bytes(admin_response.into_body(), 64 * 1024)
            .await
            .expect("read admin response body");
        let admin_json: serde_json::Value =
            serde_json::from_slice(&admin_body).expect("valid membership JSON");
        assert_eq!(
            admin_json["items"].as_array().map(Vec::len),
            Some(7),
            "tenant administrator must receive only the seven seeded tenant-A memberships"
        );

        // The legacy portal endpoint must retain its original response shape,
        // ordering contract and 500-row cap instead of exposing the paginated API.
        let legacy_app = build_router(AppState::new(
            runtime_db.clone(),
            oidc.clone(),
            axum::http::HeaderValue::from_static("http://localhost:5173"),
        ));
        let legacy_response = legacy_app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/tenants/{APP_TENANT_A}/members"))
                    .header(AUTHORIZATION, format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .expect("valid legacy member directory request"),
            )
            .await
            .expect("legacy member directory response");
        assert_eq!(legacy_response.status(), StatusCode::OK);
        let legacy_body = to_bytes(legacy_response.into_body(), 64 * 1024)
            .await
            .expect("read legacy member directory body");
        let legacy_json: serde_json::Value =
            serde_json::from_slice(&legacy_body).expect("valid legacy member directory JSON");
        assert_eq!(legacy_json["items"].as_array().map(Vec::len), Some(7));
        assert!(legacy_json.get("nextCursor").is_none());
        assert!(legacy_json["items"][0].get("user_id").is_some());
        assert!(legacy_json["items"][0].get("userId").is_none());

        // Exercise the real PostgreSQL-backed keyset pagination path. Every page
        // is requested through the authenticated HTTP router, and the collected
        // membership IDs must be unique and cover all seven tenant-A rows.
        let mut collected_ids = Vec::new();
        let mut cursor: Option<String> = None;
        loop {
            let mut uri = format!("/api/v1/tenants/{APP_TENANT_A}/memberships?limit=2");
            if let Some(value) = cursor.as_deref() {
                uri.push_str("&cursor=");
                uri.push_str(&value.replace('+', "%2B"));
            }
            let page_app = build_router(AppState::new(
                runtime_db.clone(),
                oidc.clone(),
                axum::http::HeaderValue::from_static("http://localhost:5173"),
            ));
            let page_response = page_app
                .oneshot(
                    Request::builder()
                        .uri(uri)
                        .header(AUTHORIZATION, format!("Bearer {admin_token}"))
                        .body(Body::empty())
                        .expect("valid paginated admin request"),
                )
                .await
                .expect("paginated router response");
            assert_eq!(page_response.status(), StatusCode::OK);
            let page_body = to_bytes(page_response.into_body(), 64 * 1024)
                .await
                .expect("read paginated response body");
            let page_json: serde_json::Value =
                serde_json::from_slice(&page_body).expect("valid paginated membership JSON");
            let page_items = page_json["items"].as_array().expect("items array");
            assert!(
                page_items.len() <= 2,
                "page must respect the requested limit"
            );
            for item in page_items {
                collected_ids.push(item["id"].as_str().expect("membership ID").to_owned());
            }
            cursor = page_json["nextCursor"].as_str().map(str::to_owned);
            if cursor.is_none() {
                break;
            }
            assert!(
                !page_items.is_empty(),
                "a continuation cursor requires a non-empty page"
            );
        }
        let unique_ids: std::collections::HashSet<_> = collected_ids.iter().collect();
        assert_eq!(
            collected_ids.len(),
            7,
            "pagination must not skip tenant-A rows"
        );
        assert_eq!(unique_ids.len(), 7, "pagination must not duplicate rows");

        // Role and status filters must be applied by PostgreSQL, not in-memory.
        let filtered_app = build_router(AppState::new(
            runtime_db.clone(),
            oidc.clone(),
            axum::http::HeaderValue::from_static("http://localhost:5173"),
        ));
        let filtered_response = filtered_app
            .oneshot(
                Request::builder()
                    .uri(format!(
                        "/api/v1/tenants/{APP_TENANT_A}/memberships?role=reviewer&status=active&limit=10"
                    ))
                    .header(AUTHORIZATION, format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .expect("valid filtered admin request"),
            )
            .await
            .expect("filtered router response");
        assert_eq!(filtered_response.status(), StatusCode::OK);
        let filtered_body = to_bytes(filtered_response.into_body(), 64 * 1024)
            .await
            .expect("read filtered response body");
        let filtered_json: serde_json::Value =
            serde_json::from_slice(&filtered_body).expect("valid filtered membership JSON");
        let filtered_items = filtered_json["items"]
            .as_array()
            .expect("filtered items array");
        assert_eq!(
            filtered_items.len(),
            2,
            "reviewer + active filters must match two rows"
        );
        assert!(
            filtered_items
                .iter()
                .all(|item| { item["role"] == "reviewer" && item["status"] == "active" })
        );

        let mut assessor_claims = valid_claims();
        assessor_claims.sub = "rust-http-assessor-subject".into();
        let assessor_token = signed_token("integration-key", &assessor_claims);
        let assessor_app = build_router(AppState::new(
            runtime_db.clone(),
            oidc.clone(),
            axum::http::HeaderValue::from_static("http://localhost:5173"),
        ));
        let assessor_response = assessor_app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/tenants/{APP_TENANT_A}/memberships"))
                    .header(AUTHORIZATION, format!("Bearer {assessor_token}"))
                    .body(Body::empty())
                    .expect("valid assessor request"),
            )
            .await
            .expect("assessor router response");
        assert_eq!(
            assessor_response.status(),
            StatusCode::FORBIDDEN,
            "assessor must not access the administrator-only membership directory"
        );

        let cross_tenant_app = build_router(AppState::new(
            runtime_db.clone(),
            oidc.clone(),
            axum::http::HeaderValue::from_static("http://localhost:5173"),
        ));
        let cross_tenant_response = cross_tenant_app
            .oneshot(
                Request::builder()
                    .uri(format!("/api/v1/tenants/{APP_TENANT_B}/memberships"))
                    .header(AUTHORIZATION, format!("Bearer {admin_token}"))
                    .body(Body::empty())
                    .expect("valid cross-tenant request"),
            )
            .await
            .expect("cross-tenant router response");
        assert_eq!(
            cross_tenant_response.status(),
            StatusCode::NOT_FOUND,
            "a valid user from tenant A must not discover tenant B membership data"
        );

        // Exercise partial updates through the portal's legacy route alias.
        // Status-only and role-only PATCH operations must preserve the omitted field.
        for (body, expected_role, expected_status) in [
            (r#"{"status":"suspended"}"#, "client_viewer", "suspended"),
            (r#"{"status":"active"}"#, "client_viewer", "active"),
            (r#"{"role":"reviewer"}"#, "reviewer", "active"),
            (r#"{"role":"client_viewer"}"#, "client_viewer", "active"),
        ] {
            let patch_app = build_router(AppState::new(
                runtime_db.clone(),
                oidc.clone(),
                axum::http::HeaderValue::from_static("http://localhost:5173"),
            ));
            let patch_response = patch_app
                .oneshot(
                    Request::builder()
                        .method(Method::PATCH)
                        .uri(format!(
                            "/api/v1/tenants/{APP_TENANT_A}/members/{MEMBER_MEMBERSHIP}"
                        ))
                        .header(AUTHORIZATION, format!("Bearer {admin_token}"))
                        .header("content-type", "application/json")
                        .body(Body::from(body))
                        .expect("valid partial membership patch"),
                )
                .await
                .expect("partial membership patch response");
            assert_eq!(patch_response.status(), StatusCode::OK);
            let patch_body = to_bytes(patch_response.into_body(), 64 * 1024)
                .await
                .expect("read partial membership patch body");
            let patch_json: serde_json::Value =
                serde_json::from_slice(&patch_body).expect("valid partial membership patch JSON");
            assert_eq!(patch_json["item"]["role"], expected_role);
            assert_eq!(patch_json["item"]["status"], expected_status);
            assert!(patch_json["item"].get("user_id").is_some());
            assert!(patch_json["item"].get("created_at").is_some());
        }

        // The database lifecycle function must receive a per-request correlation ID.
        let audit_db = PgPoolOptions::new()
            .max_connections(1)
            .connect(&database_url)
            .await
            .expect("reconnect as database administrator for audit verification");
        let has_request_id = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS (
                SELECT 1 FROM audit_events
                 WHERE tenant_id = $1::uuid
                   AND resource_id = $2::uuid
                   AND action = 'tenant.membership.updated'
                   AND request_id IS NOT NULL
             )",
        )
        .bind(APP_TENANT_A)
        .bind(MEMBER_MEMBERSHIP)
        .fetch_one(&audit_db)
        .await
        .expect("query membership audit correlation");
        assert!(
            has_request_id,
            "membership audit events must carry request IDs"
        );
        audit_db.close().await;

        assert_eq!(
            requests.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "all requests should reuse the verified local JWKS cache"
        );
        runtime_db.close().await;
        server.abort();
    }
}
