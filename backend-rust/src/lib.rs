pub mod auth;
pub mod config;
pub mod db;
pub mod error;
pub mod identity;
pub mod routes;
pub mod state;
pub mod tenant_context;

use axum::{Router, routing::get};
use tower_http::trace::TraceLayer;

use crate::{
    routes::{assignments, engagements, health, identity as identity_routes, tenants},
    state::AppState,
};

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
        .route("/api/v1/me", get(identity_routes::me))
        .route("/api/v1/tenants", get(tenants::list))
        .route(
            "/api/v1/tenants/{tenant_id}/engagements",
            get(engagements::list).post(engagements::create),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/assignments",
            get(assignments::list).post(assignments::create),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/assignments/{assignment_id}",
            axum::routing::delete(assignments::revoke),
        )
        .with_state(state)
        .layer(TraceLayer::new_for_http())
}
