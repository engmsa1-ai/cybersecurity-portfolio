pub mod auth;
pub mod config;
pub mod db;
pub mod error;
pub mod evidence_object_store;
pub mod evidence_scan;
pub mod evidence_worker;
pub mod identity;
pub mod request_deserialization;
pub mod routes;
pub mod state;
pub mod tenant_context;

#[cfg(test)]
mod route_security_tests;

use std::{
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::Duration,
};

use axum::{
    Json, Router,
    body::Body,
    extract::{ConnectInfo, DefaultBodyLimit, Request, State},
    http::{
        HeaderValue, Method, StatusCode,
        header::{
            AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, PRAGMA, REFERRER_POLICY, RETRY_AFTER,
            X_CONTENT_TYPE_OPTIONS,
        },
    },
    middleware::{Next, from_fn, from_fn_with_state},
    response::{IntoResponse, Response},
    routing::get,
};
use tower_http::{cors::CorsLayer, trace::TraceLayer};

use crate::{
    routes::{
        assignments, audit, control_assessments, engagements, entra, evidence, findings, health,
        identity as identity_routes, membership_directory, memberships, remediation, reports,
        scope_items, tenants,
    },
    state::AppState,
};

async fn apply_security_headers(request: Request<Body>, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("x-xss-protection", HeaderValue::from_static("0"));
    headers.insert("x-dns-prefetch-control", HeaderValue::from_static("off"));
    headers.insert("x-download-options", HeaderValue::from_static("noopen"));
    headers.insert(
        "x-permitted-cross-domain-policies",
        HeaderValue::from_static("none"),
    );
    headers.insert(
        "cross-origin-opener-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
        ),
    );
    response
}

async fn enforce_rate_limit(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let client_ip = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ConnectInfo(address)| address.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::LOCALHOST));

    if !state.rate_limit.allow(client_ip).await {
        let mut response = (
            StatusCode::TOO_MANY_REQUESTS,
            Json(serde_json::json!({
                "error": {
                    "code": "RATE_LIMIT_EXCEEDED",
                    "message": "Too many requests. Please try again later."
                }
            })),
        )
            .into_response();
        response
            .headers_mut()
            .insert(RETRY_AFTER, HeaderValue::from_static("60"));
        return response;
    }

    next.run(request).await
}

/// Enforce the session-bound double-submit CSRF contract for every mutating
/// API request that carries the browser session cookie. Bearer-only clients
/// remain unaffected because bearer credentials are not ambient browser cookies.
async fn enforce_cookie_session_csrf(
    State(state): State<AppState>,
    request: Request<Body>,
    next: Next,
) -> Response {
    let is_api_mutation = request.uri().path().starts_with("/api/v1/")
        && [Method::POST, Method::PATCH, Method::PUT, Method::DELETE]
            .iter()
            .any(|method| request.method() == method);
    if !is_api_mutation {
        return next.run(request).await;
    }

    let cookie_headers: Vec<&HeaderValue> = request
        .headers()
        .get_all(axum::http::header::COOKIE)
        .iter()
        .collect();
    let mentions_session_cookie = cookie_headers.iter().any(|value| {
        global_line_assessment_portal::session_tokens::has_session_cookie_name(value.as_bytes())
    });

    if !mentions_session_cookie {
        return next.run(request).await;
    }

    // Cookie authentication is an ambient browser credential: reject malformed,
    // duplicate or ambiguous Cookie headers rather than silently choosing one.
    if cookie_headers.len() != 1 {
        return (StatusCode::UNAUTHORIZED, "A valid session is required.").into_response();
    }
    let Ok(cookie_header) = cookie_headers[0].to_str() else {
        return (StatusCode::UNAUTHORIZED, "A valid session is required.").into_response();
    };
    let Some(session_token) =
        global_line_assessment_portal::session_tokens::token_from_cookie_header(cookie_header)
    else {
        return (StatusCode::UNAUTHORIZED, "A valid session is required.").into_response();
    };

    let origin_headers: Vec<&HeaderValue> = request
        .headers()
        .get_all(axum::http::header::ORIGIN)
        .iter()
        .collect();
    if origin_headers.len() != 1 {
        return (StatusCode::FORBIDDEN, "Request origin is not permitted.").into_response();
    }
    let Ok(origin) = origin_headers[0].to_str() else {
        return (StatusCode::FORBIDDEN, "Request origin is not permitted.").into_response();
    };
    if state.cors_origin.to_str().ok() != Some(origin) {
        return (StatusCode::FORBIDDEN, "Request origin is not permitted.").into_response();
    }

    let csrf_headers: Vec<&HeaderValue> = request
        .headers()
        .get_all(global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME)
        .iter()
        .collect();
    if csrf_headers.len() != 1 {
        return (StatusCode::FORBIDDEN, "Request verification failed.").into_response();
    }
    let Ok(csrf_token) = csrf_headers[0].to_str() else {
        return (StatusCode::FORBIDDEN, "Request verification failed.").into_response();
    };
    if !global_line_assessment_portal::session_tokens::csrf_token_matches(
        &[csrf_token],
        cookie_header,
    ) {
        return (StatusCode::FORBIDDEN, "Request verification failed.").into_response();
    }

    let Some(session_pool) = state.portal_session_pool.as_ref() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    match global_line_assessment_portal::session_store::validate_session(
        session_pool,
        session_token,
    )
    .await
    {
        Ok(Some(_)) => {}
        Ok(None) => {
            return (StatusCode::UNAUTHORIZED, "A valid session is required.").into_response();
        }
        Err(error) => {
            tracing::error!(%error, "cookie session validation failed for API mutation");
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    }

    match global_line_assessment_portal::session_store::verify_csrf_token(
        session_pool,
        session_token,
        csrf_token,
    )
    .await
    {
        Ok(true) => next.run(request).await,
        Ok(false) => (StatusCode::FORBIDDEN, "Request verification failed.").into_response(),
        Err(error) => {
            tracing::error!(%error, "cookie CSRF verification failed for API mutation");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

async fn enforce_request_timeout(request: Request<Body>, next: Next) -> Response {
    match tokio::time::timeout(Duration::from_secs(15), next.run(request)).await {
        Ok(response) => response,
        Err(_) => (
            StatusCode::REQUEST_TIMEOUT,
            Json(serde_json::json!({
                "error": {
                    "code": "REQUEST_TIMEOUT",
                    "message": "The request exceeded the allowed processing time."
                }
            })),
        )
            .into_response(),
    }
}

async fn not_found() -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::NOT_FOUND,
        Json(serde_json::json!({
            "error": {
                "code": "NOT_FOUND",
                "message": "Resource not found."
            }
        })),
    )
}

pub fn build_router(state: AppState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin(state.cors_origin.clone())
        .allow_methods([Method::GET, Method::POST, Method::PATCH, Method::DELETE])
        // The browser must be able to send the synchronizer token on
        // cross-origin API mutations; accepting the header is not itself
        // CSRF validation (that remains enforced by the route middleware).
        .allow_headers([
            AUTHORIZATION,
            CONTENT_TYPE,
            axum::http::header::HeaderName::from_static("x-csrf-token"),
        ]);

    Router::new()
        .route("/health/live", get(health::live))
        .route("/health/ready", get(health::ready))
        .route("/auth/entra/start", get(entra::start))
        .route("/auth/entra/callback", get(entra::callback))
        .route("/auth/entra/logout", axum::routing::post(entra::logout))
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
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/status",
            axum::routing::patch(engagements::transition),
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
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/control-reviewers",
            get(control_assessments::list_reviewers),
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
        .fallback(not_found)
        .layer(TraceLayer::new_for_http())
        .layer(cors)
        .layer(DefaultBodyLimit::max(1_000_000))
        .layer(from_fn(enforce_request_timeout))
        .layer(from_fn_with_state(state.clone(), enforce_cookie_session_csrf))
        .layer(from_fn_with_state(state.clone(), enforce_rate_limit))
        .layer(from_fn(apply_security_headers))
        .with_state(state)
}

#[cfg(test)]
mod security_header_tests {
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

    fn test_app() -> axum::Router {
        let db = PgPoolOptions::new()
            .connect_lazy("postgres://test:test@127.0.0.1/test")
            .expect("valid lazy PostgreSQL URL");
        let oidc = OidcVerifier::new(AuthConfig {
            tenant_id: "11111111-1111-4111-8111-111111111111".into(),
            spa_client_id: "22222222-2222-4222-8222-222222222222".into(),
            audience: "33333333-3333-4333-8333-333333333333".into(),
            issuer: "https://login.microsoftonline.com/11111111-1111-4111-8111-111111111111/v2.0"
                .into(),
            required_scope: "access_as_user".into(),
        })
        .expect("test OIDC verifier");
        build_router(AppState::new(
            db,
            oidc,
            axum::http::HeaderValue::from_static("http://localhost:5173"),
        ))
    }

    #[tokio::test]
    async fn security_headers_are_present_on_success_and_error_responses() {
        for (method, path, expected_status) in [
            (Method::GET, "/health/live", StatusCode::OK),
            (
                Method::GET,
                "/auth/entra/start",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                Method::POST,
                "/auth/entra/logout",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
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
            (
                Method::GET,
                "/route-that-does-not-exist",
                StatusCode::NOT_FOUND,
            ),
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
            assert_eq!(
                headers.get("cache-control").and_then(|v| v.to_str().ok()),
                Some("no-store")
            );
            assert_eq!(
                headers.get("pragma").and_then(|v| v.to_str().ok()),
                Some("no-cache")
            );
            assert_eq!(
                headers
                    .get("x-content-type-options")
                    .and_then(|v| v.to_str().ok()),
                Some("nosniff")
            );
            assert_eq!(
                headers.get("referrer-policy").and_then(|v| v.to_str().ok()),
                Some("no-referrer")
            );
            assert_eq!(
                headers.get("x-frame-options").and_then(|v| v.to_str().ok()),
                Some("DENY")
            );
            assert_eq!(
                headers
                    .get("x-xss-protection")
                    .and_then(|v| v.to_str().ok()),
                Some("0")
            );
            assert_eq!(
                headers
                    .get("x-dns-prefetch-control")
                    .and_then(|v| v.to_str().ok()),
                Some("off")
            );
            assert_eq!(
                headers
                    .get("content-security-policy")
                    .and_then(|v| v.to_str().ok()),
                Some(
                    "default-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"
                )
            );
        }
    }

    #[tokio::test]
    async fn cookie_session_csrf_rejects_duplicate_origin_and_csrf_headers() {
        use axum::http::{HeaderName, HeaderValue};

        let token = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        for duplicate_header in [
            HeaderName::from_static("origin"),
            HeaderName::from_static("x-csrf-token"),
        ] {
            let mut request = Request::builder()
                .method(Method::POST)
                .uri("/api/v1/tenants/11111111-1111-4111-8111-111111111111/memberships")
                .header(
                    axum::http::header::COOKIE,
                    format!("__Host-gl_session={token}; __Host-gl_csrf={token}"),
                )
                .header("origin", "http://localhost:5173")
                .header("x-csrf-token", token)
                .body(Body::empty())
                .expect("valid request");
            request.headers_mut().append(
                duplicate_header,
                HeaderValue::from_bytes(&[0xff]).expect("opaque header value"),
            );

            let response = test_app().oneshot(request).await.expect("router response");
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn cors_preflight_allows_only_the_configured_origin_and_methods() {
        use axum::http::header::{
            ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_ORIGIN,
            ACCESS_CONTROL_REQUEST_HEADERS, ACCESS_CONTROL_REQUEST_METHOD, ORIGIN,
        };

        let response = test_app()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/api/v1/me")
                    .header(ORIGIN, "http://localhost:5173")
                    .header(ACCESS_CONTROL_REQUEST_METHOD, "POST")
                    .header(ACCESS_CONTROL_REQUEST_HEADERS, "content-type, x-csrf-token")
                    .body(Body::empty())
                    .expect("valid preflight request"),
            )
            .await
            .expect("preflight response");

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("http://localhost:5173")
        );
        let allowed_headers = response
            .headers()
            .get(ACCESS_CONTROL_ALLOW_HEADERS)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        assert!(
            allowed_headers
                .split(',')
                .any(|header| header.trim() == "x-csrf-token")
        );
    }

    #[tokio::test]
    async fn cors_preflight_does_not_grant_unregistered_origins() {
        use axum::http::header::{
            ACCESS_CONTROL_ALLOW_ORIGIN, ACCESS_CONTROL_REQUEST_HEADERS,
            ACCESS_CONTROL_REQUEST_METHOD, ORIGIN,
        };

        let response = test_app()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/api/v1/me")
                    .header(ORIGIN, "https://untrusted.example")
                    .header(ACCESS_CONTROL_REQUEST_METHOD, "POST")
                    .header(ACCESS_CONTROL_REQUEST_HEADERS, "content-type, x-csrf-token")
                    .body(Body::empty())
                    .expect("valid preflight request"),
            )
            .await
            .expect("preflight response");

        assert_ne!(
            response
                .headers()
                .get(ACCESS_CONTROL_ALLOW_ORIGIN)
                .and_then(|v| v.to_str().ok()),
            Some("https://untrusted.example")
        );
    }

    #[tokio::test]
    async fn cors_preflight_does_not_grant_unregistered_request_headers() {
        use axum::http::header::{
            ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_REQUEST_HEADERS,
            ACCESS_CONTROL_REQUEST_METHOD, ORIGIN,
        };

        let response = test_app()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/api/v1/me")
                    .header(ORIGIN, "http://localhost:5173")
                    .header(ACCESS_CONTROL_REQUEST_METHOD, "POST")
                    .header(ACCESS_CONTROL_REQUEST_HEADERS, "content-type, x-evil-token")
                    .body(Body::empty())
                    .expect("valid preflight request"),
            )
            .await
            .expect("preflight response");

        let allowed_headers = response
            .headers()
            .get(ACCESS_CONTROL_ALLOW_HEADERS)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        assert!(
            !allowed_headers
                .split(',')
                .any(|header| header.trim() == "x-evil-token")
        );
    }

    #[tokio::test]
    async fn cors_preflight_does_not_grant_unregistered_methods() {
        use axum::http::header::{
            ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_REQUEST_METHOD, ORIGIN,
        };

        let response = test_app()
            .oneshot(
                Request::builder()
                    .method(Method::OPTIONS)
                    .uri("/api/v1/me")
                    .header(ORIGIN, "http://localhost:5173")
                    .header(ACCESS_CONTROL_REQUEST_METHOD, "PUT")
                    .body(Body::empty())
                    .expect("valid preflight request"),
            )
            .await
            .expect("preflight response");

        let allowed_methods = response
            .headers()
            .get(ACCESS_CONTROL_ALLOW_METHODS)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_ascii_uppercase();
        assert!(
            !allowed_methods
                .split(',')
                .any(|method| method.trim() == "PUT")
        );
    }

    #[tokio::test]
    async fn rate_limit_rejects_the_101st_request_in_a_minute() {
        let app = test_app();
        for index in 0..101 {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/health/live")
                        .body(Body::empty())
                        .expect("valid health request"),
                )
                .await
                .expect("health response");

            if index < 100 {
                assert_eq!(response.status(), StatusCode::OK, "request {index}");
            } else {
                assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
                assert_eq!(
                    response
                        .headers()
                        .get("retry-after")
                        .and_then(|v| v.to_str().ok()),
                    Some("60")
                );
            }
        }
    }

    #[tokio::test]
    async fn rate_limit_buckets_are_isolated_by_transport_peer_ip() {
        use axum::extract::ConnectInfo;
        use std::net::SocketAddr;

        let app = test_app();
        let first_client = SocketAddr::from(([192, 0, 2, 10], 40000));
        let second_client = SocketAddr::from(([192, 0, 2, 11], 40001));

        for index in 0..100 {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/health/live")
                        .extension(ConnectInfo(first_client))
                        .body(Body::empty())
                        .expect("valid request"),
                )
                .await
                .expect("router response");
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "first client request {index}"
            );
        }

        let second_response = app
            .oneshot(
                Request::builder()
                    .method(Method::GET)
                    .uri("/health/live")
                    .extension(ConnectInfo(second_client))
                    .body(Body::empty())
                    .expect("valid request"),
            )
            .await
            .expect("router response");

        assert_eq!(second_response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn forwarded_for_headers_cannot_bypass_peer_ip_rate_limit() {
        use axum::extract::ConnectInfo;
        use std::net::SocketAddr;

        let app = test_app();
        let peer = SocketAddr::from(([192, 0, 2, 20], 40000));

        for index in 0..101 {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(Method::GET)
                        .uri("/health/live")
                        .header("x-forwarded-for", format!("198.51.100.{index}"))
                        .extension(ConnectInfo(peer))
                        .body(Body::empty())
                        .expect("valid request"),
                )
                .await
                .expect("router response");

            if index < 100 {
                assert_eq!(response.status(), StatusCode::OK, "request {index}");
            } else {
                assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            }
        }
    }
}
