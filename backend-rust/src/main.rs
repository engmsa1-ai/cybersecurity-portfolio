use std::{sync::Arc, time::Duration};

use global_line_assessment_api::{
    auth::{
        AuthConfig, OidcVerifier, token_exchange::TokenExchangeClient,
        transaction_crypto::TransactionKeyring, transaction_repository::OidcTransactionRepository,
    },
    build_router,
    config::Config,
    db,
    state::{AppState, OidcBrowserConfig},
};
use sqlx::postgres::PgPoolOptions;
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();
    let config = Config::from_env()?;

    let level = match config.log_level.as_str() {
        "fatal" => "error",
        "silent" => "off",
        value => value,
    };
    let log_filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::try_new(level).unwrap_or_else(|_| EnvFilter::new("info")));
    tracing_subscriber::fmt()
        .with_env_filter(log_filter)
        .with_target(false)
        .init();

    let auth_config = AuthConfig::from_env()?;

    if std::env::args().any(|argument| argument == "--preflight") {
        if config.node_env != "production" {
            return Err("production preflight requires NODE_ENV=production".into());
        }
        println!(
            "Production environment shape is valid. Connectivity, migrations, identity-provider behavior, and security controls still require separate staging verification."
        );
        return Ok(());
    }

    let oidc = OidcVerifier::new(auth_config)?;
    let pool = db::connect(&config.database_url).await?;
    let mut state = AppState::new(pool, oidc.clone(), config.cors_origin.clone());
    if let Some(redirect_uri) = config.oidc_redirect_uri.clone() {
        let browser_config =
            OidcBrowserConfig::new(redirect_uri, config.oidc_registered_redirect_uris.clone())
                .ok_or("validated Entra redirect configuration could not be initialized")?;
        let keyring = Arc::new(TransactionKeyring::from_env()?);
        let transactions =
            OidcTransactionRepository::connect_runtime(&config.database_url, keyring).await?;
        let client_secret = std::env::var("ENTRA_CLIENT_SECRET").map_err(
            |_| "ENTRA_CLIENT_SECRET is required when the Entra browser flow is enabled",
        )?;
        if client_secret.is_empty() || client_secret.len() > 4096 {
            return Err("ENTRA_CLIENT_SECRET is empty or exceeds the supported size".into());
        }
        let registered: Vec<&str> = browser_config
            .registered_redirect_uris
            .iter()
            .map(String::as_str)
            .collect();
        let exchange = TokenExchangeClient::new(
            oidc.tenant_id(),
            oidc.client_id(),
            &browser_config.redirect_uri,
            &registered,
            Zeroizing::new(client_secret),
        )?;
        let session_pool = PgPoolOptions::new()
            .max_connections(5)
            .min_connections(0)
            .acquire_timeout(Duration::from_secs(5))
            .after_connect(|connection, _meta| {
                Box::pin(async move {
                    sqlx::query("SET ROLE portal_session_runtime")
                        .execute(connection)
                        .await?;
                    Ok(())
                })
            })
            .connect(&config.database_url)
            .await?;
        state = state
            .with_oidc_browser_config(browser_config)
            .with_oidc_transaction_repository(transactions)
            .with_oidc_token_exchange(exchange)
            .with_portal_session_pool(session_pool);
    }
    let app = build_router(state);

    let address = tokio::net::lookup_host((config.bind_host.as_str(), config.port))
        .await?
        .next()
        .ok_or("configured API bind host did not resolve to an address")?;
    let listener = TcpListener::bind(address).await?;
    tracing::info!(%address, "Rust API listening");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await?;
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {}, }
    tokio::time::sleep(Duration::from_millis(50)).await;
    tracing::info!("shutdown signal received");
}
