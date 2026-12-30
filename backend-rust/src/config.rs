use std::env;

use crate::auth::authorization_request::parse_registered_redirect_uris;
use axum::http::HeaderValue;
use url::Url;

#[derive(Clone, Debug)]
pub struct Config {
    pub database_url: String,
    pub bind_host: String,
    pub port: u16,
    pub cors_origin: HeaderValue,
    pub node_env: String,
    pub log_level: String,
    /// Optional until the Entra browser flow is enabled; when present, the selected URI must be in the server-owned allowlist.
    pub oidc_redirect_uri: Option<String>,
    pub oidc_registered_redirect_uris: Vec<String>,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let database_url = env::var("DATABASE_URL").map_err(|_| ConfigError::MissingDatabaseUrl)?;
        if database_url.trim().is_empty() {
            return Err(ConfigError::EmptyDatabaseUrl);
        }

        let node_env = env::var("NODE_ENV").unwrap_or_else(|_| "development".to_owned());
        if !["development", "test", "production"].contains(&node_env.as_str()) {
            return Err(ConfigError::InvalidNodeEnvironment);
        }

        let redirect_uri = env::var("OIDC_REDIRECT_URI").ok();
        let registered_redirect_uris = env::var("OIDC_REGISTERED_REDIRECT_URIS").ok();
        let (oidc_redirect_uri, oidc_registered_redirect_uris) =
            match (redirect_uri, registered_redirect_uris) {
                (None, None) => (None, Vec::new()),
                (Some(selected), Some(allowlist)) => {
                    let registered = parse_registered_redirect_uris(&allowlist)
                        .map_err(|_| ConfigError::InvalidOidcRedirectConfiguration)?;
                    if !registered.contains(&selected) {
                        return Err(ConfigError::InvalidOidcRedirectConfiguration);
                    }
                    (Some(selected), registered)
                }
                _ => return Err(ConfigError::InvalidOidcRedirectConfiguration),
            };

        let log_level = env::var("LOG_LEVEL").unwrap_or_else(|_| "info".to_owned());
        if !["fatal", "error", "warn", "info", "debug", "trace", "silent"]
            .contains(&log_level.as_str())
        {
            return Err(ConfigError::InvalidLogLevel);
        }

        if env::var("PDF_FONT_PATH").is_ok() {
            return Err(ConfigError::PdfFontPathUnsupported);
        }

        // Keep the Rust-native names while accepting the legacy Fastify HOST/PORT
        // variables during the migration window.
        let bind_host = env::var("API_BIND_ADDRESS")
            .or_else(|_| env::var("HOST"))
            .unwrap_or_else(|_| "127.0.0.1".to_owned());
        if bind_host.trim().is_empty() || bind_host.chars().any(char::is_whitespace) {
            return Err(ConfigError::InvalidBindAddress);
        }

        let port_value = env::var("API_PORT")
            .or_else(|_| env::var("PORT"))
            .unwrap_or_else(|_| "3001".to_owned());
        let port = port_value.parse().map_err(|_| ConfigError::InvalidPort)?;
        if port == 0 {
            return Err(ConfigError::InvalidPort);
        }

        let cors_origin = env::var("CORS_ORIGIN").map_err(|_| ConfigError::MissingCorsOrigin)?;
        let cors_url = Url::parse(&cors_origin).map_err(|_| ConfigError::InvalidCorsOrigin)?;
        if !matches!(cors_url.scheme(), "http" | "https")
            || cors_url.host_str().is_none()
            || !cors_url.username().is_empty()
            || cors_url.password().is_some()
            || cors_url.path() != "/"
            || cors_url.query().is_some()
            || cors_url.fragment().is_some()
        {
            return Err(ConfigError::InvalidCorsOrigin);
        }
        // Normalize a trailing slash to the browser Origin form (scheme + host + port).
        let normalized_origin = cors_url.origin().ascii_serialization();
        let cors_origin = HeaderValue::from_str(&normalized_origin)
            .map_err(|_| ConfigError::InvalidCorsOrigin)?;

        if node_env == "production" {
            validate_production_environment(&database_url, &bind_host, &cors_origin)?;
        }

        Ok(Self {
            database_url,
            bind_host,
            port,
            cors_origin,
            node_env,
            log_level,
            oidc_redirect_uri,
            oidc_registered_redirect_uris,
        })
    }
}

fn is_placeholder(value: &str) -> bool {
    let value = value.to_ascii_lowercase();
    [
        "example.invalid",
        "example.com",
        "replace_with",
        "changeme",
        "localhost",
        "127.0.0.1",
        "your-domain",
        "your_host",
        "00000000-0000-0000-0000-000000000000",
    ]
    .iter()
    .any(|marker| value.contains(*marker))
}

fn validate_production_environment(
    database_url: &str,
    bind_host: &str,
    cors_origin: &HeaderValue,
) -> Result<(), ConfigError> {
    if bind_host != "0.0.0.0" {
        return Err(ConfigError::ProductionBindMustBeContainerAccessible);
    }

    let database =
        Url::parse(database_url).map_err(|_| ConfigError::InvalidProductionDatabaseUrl)?;
    // Reject duplicate sslmode parameters: different URL consumers may
    // interpret first/last values differently, which could silently weaken TLS.
    let sslmodes: Vec<String> = database
        .query_pairs()
        .filter(|(key, _)| key == "sslmode")
        .map(|(_, value)| value.into_owned())
        .collect();
    if !matches!(database.scheme(), "postgres" | "postgresql")
        || database.host_str().is_none()
        || database.path().trim_matches('/').is_empty()
        || sslmodes.len() != 1
        || sslmodes[0] != "verify-full"
        || is_placeholder(database_url)
    {
        return Err(ConfigError::ProductionDatabaseRequiresVerifiedTls);
    }

    let origin = cors_origin
        .to_str()
        .map_err(|_| ConfigError::InvalidCorsOrigin)?;
    let parsed_origin = Url::parse(origin).map_err(|_| ConfigError::InvalidCorsOrigin)?;
    if parsed_origin.scheme() != "https" || is_placeholder(origin) {
        return Err(ConfigError::ProductionOriginMustUseHttps);
    }

    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("DATABASE_URL is required")]
    MissingDatabaseUrl,
    #[error("DATABASE_URL must not be empty")]
    EmptyDatabaseUrl,
    #[error("NODE_ENV must be development, test, or production")]
    InvalidNodeEnvironment,
    #[error("LOG_LEVEL must be a supported tracing level")]
    InvalidLogLevel,
    #[error(
        "PDF_FONT_PATH is not supported by the Rust PDF renderer; Unicode PDF output remains disabled"
    )]
    PdfFontPathUnsupported,
    #[error(
        "OIDC_REDIRECT_URI and OIDC_REGISTERED_REDIRECT_URIS must be configured together, and the selected HTTPS URI must exactly match one unique allowlist entry"
    )]
    InvalidOidcRedirectConfiguration,
    #[error("API_BIND_ADDRESS or HOST must be a valid hostname or IP address")]
    InvalidBindAddress,
    #[error("API_PORT or PORT must be a valid non-zero TCP port")]
    InvalidPort,
    #[error("CORS_ORIGIN is required")]
    MissingCorsOrigin,
    #[error(
        "CORS_ORIGIN must be a valid HTTP(S) origin without credentials, path, query, or fragment"
    )]
    InvalidCorsOrigin,
    #[error("Production HOST must be 0.0.0.0")]
    ProductionBindMustBeContainerAccessible,
    #[error("Production DATABASE_URL must be a valid PostgreSQL URL")]
    InvalidProductionDatabaseUrl,
    #[error(
        "Production DATABASE_URL must use sslmode=verify-full and a non-placeholder remote host"
    )]
    ProductionDatabaseRequiresVerifiedTls,
    #[error("Production CORS_ORIGIN must be HTTPS and non-placeholder")]
    ProductionOriginMustUseHttps,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_selected_oidc_redirect_against_server_allowlist() {
        let selected = "https://portal.company.net/auth/entra/callback";
        let registered = parse_registered_redirect_uris(
            "https://portal.company.net/auth/entra/callback,https://admin.company.net/auth/entra/callback",
        ).unwrap();
        assert!(registered.iter().any(|uri| uri == selected));
        assert!(
            !registered
                .iter()
                .any(|uri| uri == "https://attacker.example/callback")
        );
    }

    #[test]
    fn production_preflight_accepts_verified_tls_and_https_origin() {
        let cors = HeaderValue::from_static("https://portal.company.net");
        assert!(
            validate_production_environment(
                "postgresql://app_user:synthetic-password@db.company.net:5432/assessment?sslmode=verify-full",
                "0.0.0.0",
                &cors,
            )
            .is_ok()
        );
    }

    #[test]
    fn production_preflight_rejects_local_database_and_unverified_tls() {
        let cors = HeaderValue::from_static("https://portal.company.net");
        assert!(
            validate_production_environment(
                "postgresql://app_user:password@localhost:5432/assessment?sslmode=verify-full",
                "0.0.0.0",
                &cors,
            )
            .is_err()
        );
        assert!(
            validate_production_environment(
                "postgresql://app_user:password@db.company.net:5432/assessment",
                "0.0.0.0",
                &cors,
            )
            .is_err()
        );
    }

    #[test]
    fn production_preflight_rejects_duplicate_or_conflicting_sslmode_parameters() {
        let cors = HeaderValue::from_static("https://portal.company.net");
        for database_url in [
            "postgresql://app_user:password@db.company.net:5432/assessment?sslmode=verify-full&sslmode=disable",
            "postgresql://app_user:password@db.company.net:5432/assessment?sslmode=disable&sslmode=verify-full",
        ] {
            assert!(
                validate_production_environment(database_url, "0.0.0.0", &cors).is_err(),
                "conflicting sslmode parameters must be rejected"
            );
        }
    }

    #[test]
    fn production_preflight_rejects_non_container_bind_and_http_origin() {
        let http_origin = HeaderValue::from_static("http://portal.company.net");
        assert!(
            validate_production_environment(
                "postgresql://app_user:password@db.company.net:5432/assessment?sslmode=verify-full",
                "127.0.0.1",
                &http_origin,
            )
            .is_err()
        );
    }
}
