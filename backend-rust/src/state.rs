use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::http::HeaderValue;
use sqlx::PgPool;
use tokio::sync::Mutex;

use crate::auth::{
    OidcVerifier, authorization_request::parse_registered_redirect_uris,
    token_exchange::TokenExchangeClient, transaction_repository::OidcTransactionRepository,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcBrowserConfig {
    pub redirect_uri: String,
    pub registered_redirect_uris: Vec<String>,
}

impl OidcBrowserConfig {
    pub fn new(redirect_uri: String, registered_redirect_uris: Vec<String>) -> Option<Self> {
        let parsed = parse_registered_redirect_uris(&registered_redirect_uris.join(",")).ok()?;
        if redirect_uri.is_empty()
            || parsed != registered_redirect_uris
            || !parsed.contains(&redirect_uri)
        {
            return None;
        }
        Some(Self {
            redirect_uri,
            registered_redirect_uris: parsed,
        })
    }
}

const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT_MAX_REQUESTS: u32 = 100;
const RATE_LIMIT_MAX_CLIENTS: usize = 10_000;

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub oidc: OidcVerifier,
    pub cors_origin: HeaderValue,
    pub rate_limit: RateLimitStore,
    /// Present only when the complete server-owned Entra browser redirect configuration is supplied.
    pub oidc_browser: Option<OidcBrowserConfig>,
    pub oidc_transactions: Option<OidcTransactionRepository>,
    /// Confidential Entra code-exchange client; absent until secret-manager configuration is complete.
    pub oidc_token_exchange: Option<Arc<TokenExchangeClient>>,
    /// Separate pool authenticated as portal_session_runtime.
    pub portal_session_pool: Option<PgPool>,
}

impl AppState {
    pub fn new(db: PgPool, oidc: OidcVerifier, cors_origin: HeaderValue) -> Self {
        Self {
            db,
            oidc,
            cors_origin,
            rate_limit: RateLimitStore::default(),
            oidc_browser: None,
            oidc_transactions: None,
            oidc_token_exchange: None,
            portal_session_pool: None,
        }
    }

    pub fn with_oidc_browser_config(mut self, config: OidcBrowserConfig) -> Self {
        self.oidc_browser = Some(config);
        self
    }

    pub fn with_oidc_token_exchange(mut self, client: TokenExchangeClient) -> Self {
        self.oidc_token_exchange = Some(Arc::new(client));
        self
    }

    pub fn with_portal_session_pool(mut self, pool: PgPool) -> Self {
        self.portal_session_pool = Some(pool);
        self
    }

    pub fn with_oidc_transaction_repository(
        mut self,
        repository: OidcTransactionRepository,
    ) -> Self {
        self.oidc_transactions = Some(repository);
        self
    }
}

#[derive(Clone, Default)]
pub struct RateLimitStore {
    windows: Arc<Mutex<HashMap<IpAddr, FixedWindow>>>,
}

struct FixedWindow {
    started_at: Instant,
    requests: u32,
}

impl RateLimitStore {
    /// Enforce the legacy API's 100 requests per client IP per rolling minute.
    /// The store is bounded and expired client entries are pruned under pressure.
    pub async fn allow(&self, client_ip: IpAddr) -> bool {
        let now = Instant::now();
        let mut windows = self.windows.lock().await;

        if windows.len() >= RATE_LIMIT_MAX_CLIENTS {
            windows.retain(|_, window| now.duration_since(window.started_at) < RATE_LIMIT_WINDOW);
        }

        if !windows.contains_key(&client_ip) && windows.len() >= RATE_LIMIT_MAX_CLIENTS {
            return false;
        }

        let window = windows.entry(client_ip).or_insert(FixedWindow {
            started_at: now,
            requests: 0,
        });

        if now.duration_since(window.started_at) >= RATE_LIMIT_WINDOW {
            window.started_at = now;
            window.requests = 0;
        }

        if window.requests >= RATE_LIMIT_MAX_REQUESTS {
            return false;
        }

        window.requests += 1;
        true
    }
}

#[cfg(test)]
mod oidc_browser_config_tests {
    use super::OidcBrowserConfig;

    #[test]
    fn accepts_only_selected_uri_present_in_bounded_allowlist() {
        let selected = "https://portal.example.org/auth/entra/callback".to_owned();
        assert!(
            OidcBrowserConfig::new(
                selected.clone(),
                vec![
                    selected.clone(),
                    "https://admin.example.org/auth/entra/callback".to_owned()
                ],
            )
            .is_some()
        );
        assert!(
            OidcBrowserConfig::new(
                selected,
                vec!["https://attacker.example/callback".to_owned()],
            )
            .is_none()
        );
        assert!(OidcBrowserConfig::new("".to_owned(), vec![]).is_none());
    }
}
