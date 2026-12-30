//! Fail-closed runtime configuration for the Rust-native portal.

use std::{env, net::IpAddr, str::FromStr};
use url::Url;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PortalConfig {
    pub bind_address: IpAddr,
    pub port: u16,
    pub api_base_url: Option<Url>,
}

impl PortalConfig {
    pub fn from_env() -> Result<Self, PortalConfigError> {
        let environment = env::var("NODE_ENV").unwrap_or_else(|_| "development".to_owned());
        let mut config = Self::parse(
            env::var("PORTAL_BIND_ADDRESS").ok().as_deref(),
            env::var("PORTAL_PORT").ok().as_deref(),
            Some(&environment),
        )?;
        config.api_base_url = parse_api_base_url(
            env::var("PORTAL_API_BASE_URL").ok().as_deref(),
            &environment,
        )?;
        Ok(config)
    }

    fn parse(
        bind_address: Option<&str>,
        port: Option<&str>,
        node_env: Option<&str>,
    ) -> Result<Self, PortalConfigError> {
        let environment = node_env.unwrap_or("development");
        if !["development", "test", "production"].contains(&environment) {
            return Err(PortalConfigError::InvalidEnvironment);
        }

        let address = bind_address.unwrap_or("127.0.0.1");
        if address.trim().is_empty() || address.chars().any(char::is_whitespace) {
            return Err(PortalConfigError::InvalidBindAddress);
        }
        let bind_address =
            IpAddr::from_str(address).map_err(|_| PortalConfigError::InvalidBindAddress)?;

        let port = port.unwrap_or("8080");
        let port = port
            .parse::<u16>()
            .map_err(|_| PortalConfigError::InvalidPort)?;
        if port == 0 {
            return Err(PortalConfigError::InvalidPort);
        }

        if environment == "production" && bind_address != IpAddr::from([0, 0, 0, 0]) {
            return Err(PortalConfigError::ProductionBindMustBeContainerAccessible);
        }

        Ok(Self {
            bind_address,
            port,
            api_base_url: None,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum PortalConfigError {
    #[error("NODE_ENV must be development, test, or production")]
    InvalidEnvironment,
    #[error("PORTAL_BIND_ADDRESS must be a valid IP address")]
    InvalidBindAddress,
    #[error("PORTAL_PORT must be a valid non-zero TCP port")]
    InvalidPort,
    #[error("Production portal must bind to 0.0.0.0 inside its container")]
    ProductionBindMustBeContainerAccessible,
    #[error(
        "PORTAL_API_BASE_URL is required and must be a trusted origin without credentials, path, query, or fragment"
    )]
    InvalidApiBaseUrl,
}

fn parse_api_base_url(
    raw: Option<&str>,
    environment: &str,
) -> Result<Option<Url>, PortalConfigError> {
    let Some(raw) = raw else {
        return if environment == "production" {
            Err(PortalConfigError::InvalidApiBaseUrl)
        } else {
            Ok(None)
        };
    };
    let url = Url::parse(raw).map_err(|_| PortalConfigError::InvalidApiBaseUrl)?;
    let host = url.host_str().ok_or(PortalConfigError::InvalidApiBaseUrl)?;
    if !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
    {
        return Err(PortalConfigError::InvalidApiBaseUrl);
    }
    if environment == "production" {
        if url.scheme() != "https" {
            return Err(PortalConfigError::InvalidApiBaseUrl);
        }
    } else {
        let loopback = host == "localhost"
            || host
                .parse::<IpAddr>()
                .is_ok_and(|address| address.is_loopback());
        if !(url.scheme() == "https" || (url.scheme() == "http" && loopback)) {
            return Err(PortalConfigError::InvalidApiBaseUrl);
        }
    }
    Ok(Some(url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_to_loopback_and_expected_port() {
        assert_eq!(
            PortalConfig::parse(None, None, None).unwrap(),
            PortalConfig {
                bind_address: IpAddr::from([127, 0, 0, 1]),
                port: 8080,
                api_base_url: None,
            }
        );
    }

    #[test]
    fn accepts_valid_nonzero_port_and_ip_address() {
        assert_eq!(
            PortalConfig::parse(Some("192.0.2.10"), Some("9090"), Some("test")).unwrap(),
            PortalConfig {
                bind_address: IpAddr::from([192, 0, 2, 10]),
                port: 9090,
                api_base_url: None,
            }
        );
    }

    #[test]
    fn rejects_invalid_environment_address_and_port() {
        assert_eq!(
            PortalConfig::parse(None, None, Some("staging")),
            Err(PortalConfigError::InvalidEnvironment)
        );
        assert_eq!(
            PortalConfig::parse(Some(""), None, None),
            Err(PortalConfigError::InvalidBindAddress)
        );
        assert_eq!(
            PortalConfig::parse(Some("0.0.0.0/0"), None, None),
            Err(PortalConfigError::InvalidBindAddress)
        );
        assert_eq!(
            PortalConfig::parse(None, Some("not-a-port"), None),
            Err(PortalConfigError::InvalidPort)
        );
        assert_eq!(
            PortalConfig::parse(None, Some("0"), None),
            Err(PortalConfigError::InvalidPort)
        );
    }

    #[test]
    fn api_base_url_is_restricted_by_environment_and_origin_shape() {
        assert!(parse_api_base_url(Some("https://api.example.org"), "production").is_ok());
        assert!(parse_api_base_url(Some("http://127.0.0.1:3001"), "test").is_ok());
        for invalid in [
            "http://api.example.org",
            "https://user:pass@api.example.org",
            "https://api.example.org/path",
            "https://api.example.org/?override=1",
            "//api.example.org",
        ] {
            assert!(
                parse_api_base_url(Some(invalid), "production").is_err(),
                "{invalid}"
            );
        }
        assert!(parse_api_base_url(None, "production").is_err());
    }

    #[test]
    fn production_requires_container_accessible_bind_address() {
        assert_eq!(
            PortalConfig::parse(Some("127.0.0.1"), Some("8080"), Some("production")),
            Err(PortalConfigError::ProductionBindMustBeContainerAccessible)
        );
        assert!(PortalConfig::parse(Some("0.0.0.0"), Some("8080"), Some("production")).is_ok());
    }
}
