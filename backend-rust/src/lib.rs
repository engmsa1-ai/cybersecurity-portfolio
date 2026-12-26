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
    routes::{assignments, control_assessments, engagements, evidence, findings, health, identity as identity_routes, remediation, scope_items, tenants},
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
        .route(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/scope-items",
            get(scope_items::list).post(scope_items::create),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/scope-items/{scope_item_id}",
            axum::routing::patch(scope_items::update).delete(scope_items::exclude),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/evidence",
            get(evidence::list).post(evidence::create),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/findings",
            get(findings::list).post(findings::create),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/findings/{finding_id}",
            axum::routing::patch(findings::update),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/findings/{finding_id}/remediation-actions",
            get(remediation::list).post(remediation::create),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/findings/{finding_id}/remediation-actions/{action_id}",
            axum::routing::patch(remediation::update),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/control-definitions",
            get(control_assessments::list_definitions),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/control-assessments",
            get(control_assessments::list).post(control_assessments::create),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/control-assessments/{assessment_id}",
            axum::routing::patch(control_assessments::update),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/control-assessments/{assessment_id}/review",
            axum::routing::post(control_assessments::review),
        )
        .with_state(state)
        .layer(TraceLayer::new_for_http())
}
