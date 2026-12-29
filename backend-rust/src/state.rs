use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use axum::http::HeaderValue;
use sqlx::PgPool;
use tokio::sync::Mutex;

use crate::auth::OidcVerifier;

const RATE_LIMIT_WINDOW: Duration = Duration::from_secs(60);
const RATE_LIMIT_MAX_REQUESTS: u32 = 100;
const RATE_LIMIT_MAX_CLIENTS: usize = 10_000;

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub oidc: OidcVerifier,
    pub cors_origin: HeaderValue,
    pub rate_limit: RateLimitStore,
}

impl AppState {
    pub fn new(db: PgPool, oidc: OidcVerifier, cors_origin: HeaderValue) -> Self {
        Self {
            db,
            oidc,
            cors_origin,
            rate_limit: RateLimitStore::default(),
        }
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
