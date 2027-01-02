//! Microsoft Entra browser authorization start and callback endpoints.
//!
//! Callback processing is deliberately ordered: browser binding, atomic
//! transaction consumption, PKCE exchange, signed ID-token + nonce validation,
//! active local-account resolution, and server-side session creation.

use axum::{
    extract::{RawQuery, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{CACHE_CONTROL, COOKIE, ORIGIN, PRAGMA, SET_COOKIE},
    },
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

use crate::{
    auth::{
        authorization_request::build_authorization_url_for_registered_redirect,
        browser_callback::parse_and_validate_browser_binding,
    },
    identity::{IdentityError, load_identity},
    state::AppState,
};
use global_line_assessment_portal::{
    session_store::{
        MAX_SESSION_AGE_SECONDS, create_session, revoke_session, validate_session,
        verify_csrf_token,
    },
    session_tokens::{
        CSRF_HEADER_NAME, clear_csrf_cookie, clear_oidc_nonce_cookie, clear_oidc_state_cookie,
        clear_session_cookie, csrf_cookie, csrf_token_matches, oidc_nonce_cookie,
        oidc_state_cookie, session_cookie, token_from_cookie_header,
    },
};

const OIDC_TRANSACTION_COOKIE_AGE_SECONDS: u64 = 300;

pub async fn start(State(state): State<AppState>) -> Response {
    let (Some(browser), Some(transactions)) = (
        state.oidc_browser.as_ref(),
        state.oidc_transactions.as_ref(),
    ) else {
        return unavailable();
    };

    let state_token = match generate_token() {
        Ok(token) => token,
        Err(_) => return unavailable(),
    };
    let nonce_token = match generate_token() {
        Ok(token) => token,
        Err(_) => return unavailable(),
    };

    let transaction = match transactions.create(&state_token, &nonce_token).await {
        Ok(transaction) => transaction,
        Err(error) => {
            tracing::error!(%error, "failed to persist Entra login transaction");
            return unavailable();
        }
    };

    let registered: Vec<&str> = browser
        .registered_redirect_uris
        .iter()
        .map(String::as_str)
        .collect();
    let authorization_url = match build_authorization_url_for_registered_redirect(
        state.oidc.tenant_id(),
        state.oidc.client_id(),
        &browser.redirect_uri,
        &registered,
        &state_token,
        &nonce_token,
        &transaction.pkce_challenge,
    ) {
        Ok(url) => url,
        Err(error) => {
            tracing::error!(%error, "failed to construct Entra authorization request");
            return unavailable();
        }
    };

    let (Some(state_cookie), Some(nonce_cookie)) = (
        oidc_state_cookie(&state_token, OIDC_TRANSACTION_COOKIE_AGE_SECONDS),
        oidc_nonce_cookie(&nonce_token, OIDC_TRANSACTION_COOKIE_AGE_SECONDS),
    ) else {
        return unavailable();
    };

    let mut response = Redirect::temporary(authorization_url.as_str()).into_response();
    for cookie in [state_cookie, nonce_cookie] {
        let Ok(value) = HeaderValue::from_str(&cookie) else {
            return unavailable();
        };
        response.headers_mut().append(SET_COOKIE, value);
    }
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

pub async fn callback(
    State(state): State<AppState>,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
) -> Response {
    let (Some(_browser), Some(transactions), Some(exchange), Some(session_pool)) = (
        state.oidc_browser.as_ref(),
        state.oidc_transactions.as_ref(),
        state.oidc_token_exchange.as_ref(),
        state.portal_session_pool.as_ref(),
    ) else {
        return callback_failure(StatusCode::SERVICE_UNAVAILABLE);
    };

    // Reject ambiguous Cookie headers before binding the callback to the
    // browser transaction. This mirrors the strict header contract used by
    // logout and prevents intermediaries from selecting different values.
    let Some(cookie_header) = exactly_one_header(&headers, COOKIE.as_str()) else {
        return callback_failure(StatusCode::UNAUTHORIZED);
    };
    let (callback, browser_nonce) =
        match parse_and_validate_browser_binding(raw_query.as_deref(), cookie_header) {
            Ok(value) => value,
            Err(_) => return callback_failure(StatusCode::UNAUTHORIZED),
        };

    // The DB function atomically consumes state+nonce. Replays and expired
    // transactions are rejected before any call to the Entra token endpoint.
    let consumed = match transactions.consume(&callback.state, browser_nonce).await {
        Ok(Some(transaction)) => transaction,
        Ok(None) => return callback_failure(StatusCode::UNAUTHORIZED),
        Err(error) => {
            tracing::error!(%error, "failed to consume Entra login transaction");
            return callback_failure(StatusCode::SERVICE_UNAVAILABLE);
        }
    };

    let exchanged = match exchange
        .exchange_code(&callback.code, &consumed.verifier)
        .await
    {
        Ok(tokens) => tokens,
        Err(error) => {
            tracing::warn!(%error, "Entra authorization-code exchange failed");
            return callback_failure(StatusCode::UNAUTHORIZED);
        }
    };
    let principal = match state
        .oidc
        .verify_id_token(&exchanged.id_token, browser_nonce)
        .await
    {
        Ok(principal) => principal,
        Err(_) => return callback_failure(StatusCode::UNAUTHORIZED),
    };

    let identity = match load_identity(&state.db, &principal).await {
        Ok(identity) => identity,
        Err(IdentityError::AccountNotActive) => return callback_failure(StatusCode::FORBIDDEN),
        Err(IdentityError::Database(error)) => {
            tracing::error!(%error, "local identity lookup failed after Entra authentication");
            return callback_failure(StatusCode::SERVICE_UNAVAILABLE);
        }
    };

    let issued = match create_session(session_pool, &identity.user.id, MAX_SESSION_AGE_SECONDS)
        .await
    {
        Ok(session) => session,
        Err(error) => {
            tracing::error!(%error, "failed to create portal session after Entra authentication");
            return callback_failure(StatusCode::SERVICE_UNAVAILABLE);
        }
    };
    let Some(session_cookie_value) = session_cookie(&issued.session_token, issued.max_age_seconds)
    else {
        return callback_failure(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let Some(csrf_cookie_value) = csrf_cookie(&issued.csrf_token, issued.max_age_seconds) else {
        return callback_failure(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let (Ok(session_header), Ok(csrf_header), Ok(origin)) = (
        HeaderValue::from_str(&session_cookie_value),
        HeaderValue::from_str(&csrf_cookie_value),
        state.cors_origin.to_str(),
    ) else {
        return callback_failure(StatusCode::INTERNAL_SERVER_ERROR);
    };

    let mut response = Redirect::to(origin).into_response();
    response.headers_mut().append(SET_COOKIE, session_header);
    response.headers_mut().append(SET_COOKIE, csrf_header);
    response.headers_mut().append(
        SET_COOKIE,
        HeaderValue::from_static(clear_oidc_state_cookie()),
    );
    response.headers_mut().append(
        SET_COOKIE,
        HeaderValue::from_static(clear_oidc_nonce_cookie()),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

/// Revoke the current browser session. This endpoint deliberately requires an
/// exact same-origin request and a valid double-submit token before touching
/// the session store. Missing or ambiguous security headers fail closed.
pub async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let Some(session_pool) = state.portal_session_pool.as_ref() else {
        return unavailable();
    };

    let Some(origin) = exactly_one_header(&headers, ORIGIN.as_str()) else {
        return (StatusCode::FORBIDDEN, "Logout request is not permitted.").into_response();
    };
    if state.cors_origin.to_str().ok() != Some(origin) {
        return (StatusCode::FORBIDDEN, "Logout request is not permitted.").into_response();
    }

    let Some(cookie_header) = exactly_one_header(&headers, COOKIE.as_str()) else {
        return (StatusCode::UNAUTHORIZED, "A valid session is required.").into_response();
    };
    let Some(session_token) = token_from_cookie_header(cookie_header) else {
        return (StatusCode::UNAUTHORIZED, "A valid session is required.").into_response();
    };
    let Some(csrf_header) = exactly_one_header(&headers, CSRF_HEADER_NAME) else {
        return (StatusCode::FORBIDDEN, "Logout request is not permitted.").into_response();
    };
    if !csrf_token_matches(&[csrf_header], cookie_header) {
        return (StatusCode::FORBIDDEN, "Logout request is not permitted.").into_response();
    }

    match validate_session(session_pool, session_token).await {
        Ok(Some(_user_id)) => {}
        Ok(None) => return clear_auth_cookies(StatusCode::UNAUTHORIZED),
        Err(error) => {
            tracing::error!(%error, "portal session validation failed during logout");
            return unavailable();
        }
    }

    match verify_csrf_token(session_pool, session_token, csrf_header).await {
        Ok(true) => {}
        Ok(false) => {
            return (StatusCode::FORBIDDEN, "Logout request is not permitted.").into_response();
        }
        Err(error) => {
            tracing::error!(%error, "portal CSRF verification failed during logout");
            return unavailable();
        }
    }

    match revoke_session(session_pool, session_token).await {
        Ok(_) => clear_auth_cookies(StatusCode::NO_CONTENT),
        Err(error) => {
            tracing::error!(%error, "portal session revocation failed during logout");
            unavailable()
        }
    }
}

fn exactly_one_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

fn clear_auth_cookies(status: StatusCode) -> Response {
    let mut response = status.into_response();
    response
        .headers_mut()
        .append(SET_COOKIE, HeaderValue::from_static(clear_session_cookie()));
    response
        .headers_mut()
        .append(SET_COOKIE, HeaderValue::from_static(clear_csrf_cookie()));
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

fn callback_failure(status: StatusCode) -> Response {
    let mut response = (status, "Identity sign-in could not be completed.").into_response();
    response.headers_mut().append(
        SET_COOKIE,
        HeaderValue::from_static(clear_oidc_state_cookie()),
    );
    response.headers_mut().append(
        SET_COOKIE,
        HeaderValue::from_static(clear_oidc_nonce_cookie()),
    );
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

fn generate_token() -> Result<String, getrandom::Error> {
    let mut bytes = [0_u8; 32];
    getrandom::getrandom(&mut bytes)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn unavailable() -> Response {
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "Identity sign-in is not available.",
    )
        .into_response()
}

#[cfg(test)]
mod logout_boundary_tests {
    use super::{clear_auth_cookies, exactly_one_header};
    use axum::http::{HeaderMap, HeaderValue, StatusCode, header::SET_COOKIE};

    #[test]
    fn security_sensitive_headers_must_be_present_exactly_once() {
        let mut headers = HeaderMap::new();
        headers.append(
            "origin",
            HeaderValue::from_static("https://portal.example.org"),
        );
        assert_eq!(
            exactly_one_header(&headers, "origin"),
            Some("https://portal.example.org")
        );

        headers.append(
            "origin",
            HeaderValue::from_static("https://attacker.example"),
        );
        assert_eq!(exactly_one_header(&headers, "origin"), None);
        assert_eq!(exactly_one_header(&headers, "x-csrf-token"), None);

        let mut cookie_headers = HeaderMap::new();
        cookie_headers.append(
            "cookie",
            HeaderValue::from_static("__Host-gl_session=first"),
        );
        assert_eq!(
            exactly_one_header(&cookie_headers, "cookie"),
            Some("__Host-gl_session=first")
        );
        cookie_headers.append(
            "cookie",
            HeaderValue::from_static("__Host-gl_session=second"),
        );
        assert_eq!(exactly_one_header(&cookie_headers, "cookie"), None);
    }

    #[test]
    fn logout_cookie_clear_response_expires_both_credentials() {
        let response = clear_auth_cookies(StatusCode::NO_CONTENT);
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let cookies: Vec<&str> = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();
        assert_eq!(cookies.len(), 2);
        assert!(
            cookies
                .iter()
                .any(|cookie| cookie.starts_with("__Host-gl_session=;"))
        );
        assert!(
            cookies
                .iter()
                .any(|cookie| cookie.starts_with("__Host-gl_csrf=;"))
        );
        assert!(cookies.iter().all(|cookie| cookie.contains("Max-Age=0")));
        assert_eq!(response.headers().get("cache-control").unwrap(), "no-store");
    }
}
