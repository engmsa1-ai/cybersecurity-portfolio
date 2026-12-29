use std::{env, str::FromStr};

use axum::http::HeaderValue;

#[derive(Clone, Debug)]
pub struct Config {
    pub database_url: String,
    pub bind_host: String,
    pub port: u16,
    pub cors_origin: HeaderValue,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let database_url = env::var("DATABASE_URL").map_err(|_| ConfigError::MissingDatabaseUrl)?;

        if database_url.trim().is_empty() {
            return Err(ConfigError::EmptyDatabaseUrl);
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
        let cors_origin = HeaderValue::from_str(&cors_origin)
            .map_err(|_| ConfigError::InvalidCorsOrigin)?;
        let origin = cors_origin.to_str().map_err(|_| ConfigError::InvalidCorsOrigin)?;
        if !(origin.starts_with("https://") || origin.starts_with("http://"))
            || origin.ends_with('/')
            || origin.contains('*')
        {
            return Err(ConfigError::InvalidCorsOrigin);
        }

        Ok(Self {
            database_url,
            bind_host,
            port,
            cors_origin,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("DATABASE_URL is required")]
    MissingDatabaseUrl,
    #[error("DATABASE_URL must not be empty")]
    EmptyDatabaseUrl,
    #[error("API_BIND_ADDRESS or HOST must be a valid hostname or IP address")]
    InvalidBindAddress,
    #[error("API_PORT or PORT must be a valid non-zero TCP port")]
    InvalidPort,
    #[error("CORS_ORIGIN is required")]
    MissingCorsOrigin,
    #[error("CORS_ORIGIN must be a valid explicit HTTP(S) origin without a wildcard or trailing slash")]
    InvalidCorsOrigin,
}
