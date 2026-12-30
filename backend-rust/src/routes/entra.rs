//! Microsoft Entra browser authorization start endpoint.
//!
//! The route is available only when deployment-owned redirect configuration,
//! a secret-manager-provisioned transaction keyring, and the restricted
//! PostgreSQL transaction repository were all initialized at startup.

use axum::{
    extract::State,
    http::{HeaderValue, header::{CACHE_CONTROL, PRAGMA, SET_COOKIE}},
    response::{IntoResponse, Redirect, Response},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

use crate::{
    auth::authorization_request::build_authorization_url_for_registered_redirect,
    state::AppState,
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
        Err(()) => return unavailable(),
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

fn generate_token() -> Result<String, getrandom::Error> {
    let mut bytes = [0_u8; 32];
    getrandom::getrandom(&mut bytes)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn unavailable() -> Response {
    (
        axum::http::StatusCode::SERVICE_UNAVAILABLE,
        "Identity sign-in is not available.",
    )
        .into_response()
}
