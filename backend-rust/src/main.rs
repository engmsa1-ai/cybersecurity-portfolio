use std::{net::SocketAddr, time::Duration};

use global_line_assessment_api::{
    auth::{AuthConfig, OidcVerifier},
    build_router,
    config::Config,
    db,
    state::AppState,
};
use tokio::net::TcpListener;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let _ = dotenvy::dotenv();
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .with_target(false)
        .init();

    let config = Config::from_env()?;
    let auth_config = AuthConfig::from_env()?;
    let oidc = OidcVerifier::new(auth_config)?;
    let pool = db::connect(&config.database_url).await?;
    let state = AppState { db: pool, oidc };
    let app = build_router(state);

    let address = SocketAddr::new(config.bind_address, config.port);
    let listener = TcpListener::bind(address).await?;
    tracing::info!(%address, "Rust API listening");
    axum::serve(listener, app)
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
