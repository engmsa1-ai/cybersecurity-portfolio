pub mod auth;
pub mod config;
pub mod db;
pub mod error;
pub mod identity;
pub mod routes;
pub mod request_deserialization;
pub mod state;
pub mod tenant_context;

#[cfg(test)]
mod route_security_tests;

use axum::{
    Router,
    http::header::{CACHE_CONTROL, PRAGMA, REFERRER_POLICY, X_CONTENT_TYPE_OPTIONS},
    http::HeaderValue,
    body::Body,
    extract::Request,
    middleware::{Next, from_fn},
    response::Response,
    routing::get,
};
use tower_http::trace::TraceLayer;

use crate::{
    routes::{assignments, audit, control_assessments, engagements, evidence, findings, health, identity as identity_routes, remediation, reports, scope_items, tenants, memberships, membership_directory},
    state::AppState,
};

async fn apply_security_headers(request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    response
}

pub fn build_router(state: AppState) -> Router {
    Router::new()
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
        .route("/api/v1/me", get(identity_routes::me))
        .route("/api/v1/tenants", get(tenants::list))
        .route(
            "/api/v1/tenants/{tenant_id}/memberships",
            get(membership_directory::list).post(memberships::create),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/memberships/{membership_id}",
            axum::routing::patch(memberships::update),
        )
        // Backward-compatible routes used by the existing portal.
        .route(
            "/api/v1/tenants/{tenant_id}/members",
            get(membership_directory::list_legacy),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/members/{membership_id}",
            axum::routing::patch(memberships::update),
        )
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
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/evidence/{evidence_id}",
            get(evidence::get_detail),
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
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/reports",
            get(reports::list).post(reports::create),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/reports/{report_id}/submit",
            axum::routing::post(reports::submit),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/reports/{report_id}/preview",
            get(reports::preview),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/reports/{report_id}/approve",
            axum::routing::post(reports::approve),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/reports/{report_id}/reject",
            axum::routing::post(reports::reject),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/reports/{report_id}/publish",
            axum::routing::post(reports::publish_disabled),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/reports/{report_id}/pdf",
            get(reports::pdf),
        )
        .route(
            "/api/v1/tenants/{tenant_id}/audit-events",
            get(audit::list),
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
        .layer(from_fn(apply_security_headers))
}

#[cfg(test)]
mod security_header_tests {
    use axum::{body::Body, http::{Method, Request, StatusCode}};
    use sqlx::postgres::PgPoolOptions;
    use tower::ServiceExt;

    use crate::{
        auth::{AuthConfig, OidcVerifier},
        build_router,
        state::AppState,
    };

    fn test_app() -> axum::Router {
        let db = PgPoolOptions::new()
            .connect_lazy("postgres://test:test@127.0.0.1/test")
            .expect("valid lazy PostgreSQL URL");
        let oidc = OidcVerifier::new(AuthConfig {
            tenant_id: "11111111-1111-4111-8111-111111111111".into(),
            spa_client_id: "22222222-2222-4222-8222-222222222222".into(),
            audience: "33333333-3333-4333-8333-333333333333".into(),
            issuer: "https://login.microsoftonline.com/11111111-1111-4111-8111-111111111111/v2.0".into(),
            required_scope: "access_as_user".into(),
        })
        .expect("test OIDC verifier");
        build_router(AppState { db, oidc })
    }

    #[tokio::test]
    async fn security_headers_are_present_on_success_and_error_responses() {
        for (method, path, expected_status) in [
            (Method::GET, "/health/live", StatusCode::OK),
            (Method::GET, "/api/v1/me", StatusCode::UNAUTHORIZED),
            (Method::GET, "/api/v1/tenants", StatusCode::UNAUTHORIZED),
            (
                Method::GET,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/memberships",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::POST,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/memberships",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::PATCH,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/memberships/33333333-3333-4333-8333-333333333333",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::GET,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/members",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::PATCH,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/members/33333333-3333-4333-8333-333333333333",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::GET,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/engagements/22222222-2222-4222-8222-222222222222/findings",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::POST,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/engagements/22222222-2222-4222-8222-222222222222/findings",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::PATCH,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/engagements/22222222-2222-4222-8222-222222222222/findings/33333333-3333-4333-8333-333333333333",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::GET,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/findings/33333333-3333-4333-8333-333333333333/remediation-actions",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::POST,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/findings/33333333-3333-4333-8333-333333333333/remediation-actions",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::PATCH,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/findings/33333333-3333-4333-8333-333333333333/remediation-actions/44444444-4444-4444-8444-444444444444",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::GET,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/engagements/22222222-2222-4222-8222-222222222222/evidence",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::POST,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/engagements/22222222-2222-4222-8222-222222222222/evidence",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::GET,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/engagements/22222222-2222-4222-8222-222222222222/evidence/33333333-3333-4333-8333-333333333333",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::GET,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/engagements/22222222-2222-4222-8222-222222222222/reports",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::POST,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/engagements/22222222-2222-4222-8222-222222222222/reports",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::POST,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/reports/33333333-3333-4333-8333-333333333333/publish",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::GET,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/reports/33333333-3333-4333-8333-333333333333/pdf",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::POST,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/reports/33333333-3333-4333-8333-333333333333/submit",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::GET,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/reports/33333333-3333-4333-8333-333333333333/preview",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::POST,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/reports/33333333-3333-4333-8333-333333333333/approve",
                StatusCode::UNAUTHORIZED,
            ),
            (
                Method::POST,
                "/api/v1/tenants/11111111-1111-4111-8111-111111111111/reports/33333333-3333-4333-8333-333333333333/reject",
                StatusCode::UNAUTHORIZED,
            ),
            (Method::GET, "/route-that-does-not-exist", StatusCode::NOT_FOUND),
        ] {
            let response = test_app()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(path)
                        .body(Body::empty())
                        .expect("valid request"),
                )
                .await
                .expect("router response");

            assert_eq!(response.status(), expected_status, "{path}");
            let headers = response.headers();
            assert_eq!(headers.get("cache-control").and_then(|v| v.to_str().ok()), Some("no-store"));
            assert_eq!(headers.get("pragma").and_then(|v| v.to_str().ok()), Some("no-cache"));
            assert_eq!(headers.get("x-content-type-options").and_then(|v| v.to_str().ok()), Some("nosniff"));
            assert_eq!(headers.get("referrer-policy").and_then(|v| v.to_str().ok()), Some("no-referrer"));
        }
    }
}
