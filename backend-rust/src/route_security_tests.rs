use axum::{
    body::Body,
    http::{Method, Request, StatusCode},
};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

use crate::{
    auth::{AuthConfig, OidcVerifier},
    build_router,
    state::AppState,
};

const TENANT: &str = "11111111-1111-4111-8111-111111111111";
const ENGAGEMENT: &str = "22222222-2222-4222-8222-222222222222";
const RESOURCE: &str = "33333333-3333-4333-8333-333333333333";
const SECOND_RESOURCE: &str = "44444444-4444-4444-8444-444444444444";

fn test_app() -> axum::Router {
    let db = PgPoolOptions::new()
        .connect_lazy("postgres://test:test@127.0.0.1/test")
        .expect("valid lazy PostgreSQL URL");
    let oidc = OidcVerifier::new(AuthConfig {
        tenant_id: TENANT.to_owned(),
        spa_client_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_owned(),
        audience: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb".to_owned(),
        issuer: format!("https://login.microsoftonline.com/{TENANT}/v2.0"),
        required_scope: "access_as_user".to_owned(),
    })
    .expect("test OIDC verifier");

    build_router(AppState::new(
        db,
        oidc,
        axum::http::HeaderValue::from_static("http://localhost:5173"),
    ))
}

#[tokio::test]
async fn every_remaining_tenant_route_rejects_requests_without_authentication() {
    let engagement_path = format!("/api/v1/tenants/{TENANT}/engagements/{ENGAGEMENT}");
    let finding_path = format!("/api/v1/tenants/{TENANT}/findings/{RESOURCE}");
    let routes = [
        (Method::GET, format!("/api/v1/tenants/{TENANT}/engagements")),
        (
            Method::POST,
            format!("/api/v1/tenants/{TENANT}/engagements"),
        ),
        (Method::GET, format!("{engagement_path}/assignments")),
        (Method::POST, format!("{engagement_path}/assignments")),
        (
            Method::DELETE,
            format!("{engagement_path}/assignments/{RESOURCE}"),
        ),
        (Method::GET, format!("{engagement_path}/scope-items")),
        (Method::POST, format!("{engagement_path}/scope-items")),
        (
            Method::PATCH,
            format!("{engagement_path}/scope-items/{RESOURCE}"),
        ),
        (
            Method::DELETE,
            format!("{engagement_path}/scope-items/{RESOURCE}"),
        ),
        (
            Method::GET,
            format!("/api/v1/tenants/{TENANT}/control-definitions"),
        ),
        (
            Method::GET,
            format!("{engagement_path}/control-assessments"),
        ),
        (
            Method::POST,
            format!("{engagement_path}/control-assessments"),
        ),
        (
            Method::PATCH,
            format!("{engagement_path}/control-assessments/{RESOURCE}"),
        ),
        (
            Method::POST,
            format!("{engagement_path}/control-assessments/{RESOURCE}/review"),
        ),
        (
            Method::GET,
            format!("/api/v1/tenants/{TENANT}/audit-events"),
        ),
        (Method::GET, format!("{engagement_path}/findings")),
        (Method::POST, format!("{engagement_path}/findings")),
        (
            Method::PATCH,
            format!("{engagement_path}/findings/{RESOURCE}"),
        ),
        (Method::GET, format!("{finding_path}/remediation-actions")),
        (Method::POST, format!("{finding_path}/remediation-actions")),
        (
            Method::PATCH,
            format!("{finding_path}/remediation-actions/{SECOND_RESOURCE}"),
        ),
        (Method::GET, format!("{engagement_path}/evidence")),
        (Method::POST, format!("{engagement_path}/evidence")),
        (
            Method::GET,
            format!("{engagement_path}/evidence/{RESOURCE}"),
        ),
        (Method::GET, format!("{engagement_path}/reports")),
        (Method::POST, format!("{engagement_path}/reports")),
        (
            Method::POST,
            format!("/api/v1/tenants/{TENANT}/reports/{RESOURCE}/submit"),
        ),
        (
            Method::GET,
            format!("/api/v1/tenants/{TENANT}/reports/{RESOURCE}/preview"),
        ),
        (
            Method::POST,
            format!("/api/v1/tenants/{TENANT}/reports/{RESOURCE}/approve"),
        ),
        (
            Method::POST,
            format!("/api/v1/tenants/{TENANT}/reports/{RESOURCE}/reject"),
        ),
        (
            Method::POST,
            format!("/api/v1/tenants/{TENANT}/reports/{RESOURCE}/publish"),
        ),
        (
            Method::GET,
            format!("/api/v1/tenants/{TENANT}/reports/{RESOURCE}/pdf"),
        ),
    ];

    for (method, path) in routes {
        let response = test_app()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(&path)
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("router response");

        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "unauthenticated request unexpectedly reached {path}"
        );
    }
}

#[cfg(test)]
mod cookie_csrf_middleware_tests {
    use super::*;

    const TOKEN: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const MUTATION_PATH: &str = "/api/v1/tenants/11111111-1111-4111-8111-111111111111/memberships";

    #[tokio::test]
    async fn cookie_authenticated_mutation_requires_origin_and_csrf_header() {
        let response = test_app()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(MUTATION_PATH)
                    .header(
                        "cookie",
                        format!("__Host-gl_session={TOKEN}; __Host-gl_csrf={TOKEN}"),
                    )
                    .header("origin", "http://localhost:5173")
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("router response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn cookie_authenticated_mutation_fails_closed_without_session_database() {
        let response = test_app()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(MUTATION_PATH)
                    .header(
                        "cookie",
                        format!("__Host-gl_session={TOKEN}; __Host-gl_csrf={TOKEN}"),
                    )
                    .header("origin", "http://localhost:5173")
                    .header("x-csrf-token", TOKEN)
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("router response");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn duplicate_session_cookie_headers_are_rejected_before_handler() {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri(MUTATION_PATH)
            .header(
                "cookie",
                format!("__Host-gl_session={TOKEN}; __Host-gl_csrf={TOKEN}"),
            )
            .header("origin", "http://localhost:5173")
            .header("x-csrf-token", TOKEN)
            .body(Body::empty())
            .expect("valid request");
        request.headers_mut().append(
            axum::http::header::COOKIE,
            axum::http::HeaderValue::from_static(
                "__Host-gl_session=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
            ),
        );
        let response = test_app().oneshot(request).await.expect("router response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn cookie_authenticated_mutation_rejects_untrusted_origin() {
        let response = test_app()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri(MUTATION_PATH)
                    .header(
                        "cookie",
                        format!("__Host-gl_session={TOKEN}; __Host-gl_csrf={TOKEN}"),
                    )
                    .header("origin", "https://attacker.example")
                    .header("x-csrf-token", TOKEN)
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("router response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}
