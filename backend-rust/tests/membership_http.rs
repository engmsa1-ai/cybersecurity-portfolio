use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header::AUTHORIZATION},
};
use global_line_assessment_api::{
    auth::{AuthConfig, OidcVerifier},
    build_router,
    state::AppState,
};
use sqlx::postgres::PgPoolOptions;
use tower::ServiceExt;

const TENANT_ID: &str = "11111111-2222-4333-8444-555555555555";
const MEMBERSHIP_ID: &str = "33333333-4444-4555-8666-777777777777";
const SPA_CLIENT_ID: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";

async fn app() -> axum::Router {
    let config = AuthConfig {
        tenant_id: TENANT_ID.to_owned(),
        spa_client_id: SPA_CLIENT_ID.to_owned(),
        audience: SPA_CLIENT_ID.to_owned(),
        issuer: format!("https://login.microsoftonline.com/{TENANT_ID}/v2.0"),
        required_scope: "access_as_user".to_owned(),
    };
    let oidc = OidcVerifier::new(config).expect("test OIDC client");
    let db = PgPoolOptions::new()
        .max_connections(1)
        .connect_lazy("postgres://test:test@127.0.0.1:1/test")
        .expect("lazy test database pool");
    build_router(AppState::new(
        db,
        oidc,
        axum::http::HeaderValue::from_static("http://localhost:5173"),
    ))
}

#[tokio::test]
async fn every_membership_route_rejects_requests_without_bearer_token() {
    let cases = [
        (
            Method::GET,
            format!("/api/v1/tenants/{TENANT_ID}/memberships"),
        ),
        (
            Method::POST,
            format!("/api/v1/tenants/{TENANT_ID}/memberships"),
        ),
        (
            Method::PATCH,
            format!("/api/v1/tenants/{TENANT_ID}/memberships/{MEMBERSHIP_ID}"),
        ),
    ];

    for (method, uri) in cases {
        let response = app()
            .await
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .body(Body::from("{}"))
                    .expect("valid request"),
            )
            .await
            .expect("router response");

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()[axum::http::header::CACHE_CONTROL],
            "no-store"
        );
        assert_eq!(response.headers()[axum::http::header::PRAGMA], "no-cache");
        assert_eq!(
            response.headers()[axum::http::header::X_CONTENT_TYPE_OPTIONS],
            "nosniff"
        );
        assert_eq!(
            response.headers()[axum::http::header::REFERRER_POLICY],
            "no-referrer"
        );
    }
}

#[tokio::test]
async fn membership_directory_rejects_malformed_bearer_token_without_database_access() {
    let response = app()
        .await
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/tenants/{TENANT_ID}/memberships"))
                .header(AUTHORIZATION, "Bearer not-a-jwt")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("router response");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn membership_directory_rejects_malformed_and_ambiguous_authorization_headers() {
    let malformed = [
        vec![(AUTHORIZATION, "Basic abc")],
        vec![(AUTHORIZATION, "Bearer ")],
        vec![(AUTHORIZATION, "Bearer token with spaces")],
    ];

    for headers in malformed {
        let mut request =
            Request::builder().uri(format!("/api/v1/tenants/{TENANT_ID}/memberships"));
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = app()
            .await
            .oneshot(request.body(Body::empty()).expect("valid request"))
            .await
            .expect("router response");

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response.headers()[axum::http::header::CACHE_CONTROL],
            "no-store"
        );
    }

    let response = app()
        .await
        .oneshot(
            Request::builder()
                .uri(format!("/api/v1/tenants/{TENANT_ID}/memberships"))
                .header(AUTHORIZATION, "Bearer first.token.value")
                .header(AUTHORIZATION, "Bearer second.token.value")
                .body(Body::empty())
                .expect("valid request"),
        )
        .await
        .expect("router response");

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response.headers()[axum::http::header::CACHE_CONTROL],
        "no-store"
    );
}
