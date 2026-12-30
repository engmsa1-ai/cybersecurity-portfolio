//! Microsoft Entra browser authorization start and callback endpoints.
//!
//! Callback processing is deliberately ordered: browser binding, atomic
//! transaction consumption, PKCE exchange, signed ID-token + nonce validation,
//! active local-account resolution, and server-side session creation.

use axum::{
    extract::{RawQuery, State},
    http::{HeaderMap, HeaderValue, StatusCode, header::{CACHE_CONTROL, COOKIE, PRAGMA, SET_COOKIE}},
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
    session_store::{create_session, MAX_SESSION_AGE_SECONDS},
    session_tokens::{clear_oidc_nonce_cookie, clear_oidc_state_cookie, session_cookie},
};

const OIDC_TRANSACTION_COOKIE_AGE_SECONDS: u64 = 300;

pub async fn start(State(state): State<AppState>) -> Response {
    let (Some(browser), Some(transactions)) =
        (state.oidc_browser.as_ref(), state.oidc_transactions.as_ref())
    else {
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

    let mut response = Redirect::temporary(authorization_url.as_str()).into_response();
    let state_cookie = format!(
        "__Host-gl_oidc_state={state_token}; Path=/; Max-Age={OIDC_TRANSACTION_COOKIE_AGE_SECONDS}; Secure; HttpOnly; SameSite=Lax"
    );
    let nonce_cookie = format!(
        "__Host-gl_oidc_nonce={nonce_token}; Path=/; Max-Age={OIDC_TRANSACTION_COOKIE_AGE_SECONDS}; Secure; HttpOnly; SameSite=Lax"
    );
    for cookie in [state_cookie, nonce_cookie] {
        let Ok(value) = HeaderValue::from_str(&cookie) else {
            return unavailable();
        };
        response.headers_mut().append(SET_COOKIE, value);
    }
    response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(PRAGMA, HeaderValue::from_static("no-cache"));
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

    let Some(cookie_header) = headers.get(COOKIE).and_then(|value| value.to_str().ok()) else {
        return callback_failure(StatusCode::UNAUTHORIZED);
    };
    let (callback, browser_nonce) = match parse_and_validate_browser_binding(
        raw_query.as_deref(),
        cookie_header,
    ) {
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

    let exchanged = match exchange.exchange_code(&callback.code, &consumed.verifier).await {
        Ok(tokens) => tokens,
        Err(error) => {
            tracing::warn!(%error, "Entra authorization-code exchange failed");
            return callback_failure(StatusCode::UNAUTHORIZED);
        }
    };
    let principal = match state.oidc.verify_id_token(&exchanged.id_token, browser_nonce).await {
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

    let issued = match create_session(session_pool, &identity.user.id, MAX_SESSION_AGE_SECONDS).await {
        Ok(session) => session,
        Err(error) => {
            tracing::error!(%error, "failed to create portal session after Entra authentication");
            return callback_failure(StatusCode::SERVICE_UNAVAILABLE);
        }
    };
    let Some(session_cookie_value) = session_cookie(&issued.session_token, issued.max_age_seconds) else {
        return callback_failure(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let csrf_cookie_value = format!(
        "__Host-gl_csrf={}; Path=/; Max-Age={}; Secure; SameSite=Strict",
        issued.csrf_token,
        issued.max_age_seconds,
    );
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
    response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(PRAGMA, HeaderValue::from_static("no-cache"));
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
    response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response.headers_mut().insert(PRAGMA, HeaderValue::from_static("no-cache"));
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
