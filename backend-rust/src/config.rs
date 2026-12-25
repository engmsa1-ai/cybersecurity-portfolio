use std::{env, net::IpAddr, str::FromStr};

#[derive(Clone, Debug)]
pub struct Config {
    pub database_url: String,
    pub bind_address: IpAddr,
    pub port: u16,
}

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        let database_url = env::var("DATABASE_URL")
            .map_err(|_| ConfigError::MissingDatabaseUrl)?;

        if database_url.trim().is_empty() {
            return Err(ConfigError::EmptyDatabaseUrl);
        }

        let bind_address = match env::var("API_BIND_ADDRESS") {
            Ok(value) => IpAddr::from_str(&value)
                .map_err(|_| ConfigError::InvalidBindAddress)?,
            Err(_) => IpAddr::from([127, 0, 0, 1]),
        };

        let port = match env::var("API_PORT") {
            Ok(value) => value.parse().map_err(|_| ConfigError::InvalidPort)?,
            Err(_) => 8080,
        };

        Ok(Self {
            database_url,
            bind_address,
            port,
        })
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("DATABASE_URL is required")]
    MissingDatabaseUrl,
    #[error("DATABASE_URL must not be empty")]
    EmptyDatabaseUrl,
    #[error("API_BIND_ADDRESS must be a valid IP address")]
    InvalidBindAddress,
    #[error("API_PORT must be a valid TCP port")]
    InvalidPort,
}
