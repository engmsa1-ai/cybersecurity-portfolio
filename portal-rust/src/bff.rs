//! Same-origin, narrowly scoped backend-for-frontend transport.
//! The API remains the authority for OIDC, sessions, CSRF, tenant access and RLS.
use axum::{
    body::{Body, to_bytes},
    extract::State,
    http::{
        HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode,
        header::{ACCEPT, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, COOKIE, LOCATION, ORIGIN, RETRY_AFTER, SET_COOKIE, WWW_AUTHENTICATE},
    },
    response::{IntoResponse, Response},
};
use reqwest::{Client, redirect::Policy};
use std::time::Duration;
use url::Url;

const REQUEST_LIMIT: usize = 1024 * 1024;
const RESPONSE_LIMIT: usize = 4 * 1024 * 1024;
const CSRF: HeaderName = HeaderName::from_static("x-csrf-token");

#[derive(Clone)]
pub struct BffState {
    client: Client,
    api_base: Url,
}
impl BffState {
    pub fn new(api_base: Url) -> Result<Self, reqwest::Error> {
        let client = Client::builder()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_secs(5))
            .timeout(Duration::from_secs(15))
            .build()?;
        Ok(Self { client, api_base })
    }
    fn target(&self, path_and_query: &str) -> Result<Url, ()> {
        let target = self.api_base.join(path_and_query).map_err(|_| ())?;
        if target.scheme() != self.api_base.scheme()
            || target.host_str() != self.api_base.host_str()
            || target.port_or_known_default() != self.api_base.port_or_known_default()
            || !target.username().is_empty()
            || target.password().is_some()
        {
            return Err(());
        }
        Ok(target)
    }

    #[tokio::test]
    async fn proxy_relays_redirect_and_multiple_set_cookie_without_following_it() {
        use axum::{Router, routing::get};
        use axum::http::{HeaderValue, StatusCode, header::{LOCATION, SET_COOKIE}};
        use tokio::net::TcpListener;

        async fn mock_start() -> Response {
            let mut response = StatusCode::FOUND.into_response();
            response.headers_mut().insert(LOCATION, HeaderValue::from_static("https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize"));
            response.headers_mut().append(SET_COOKIE, HeaderValue::from_static("__Host-gl_oidc_state=s; Secure; HttpOnly; Path=/; SameSite=Lax"));
            response.headers_mut().append(SET_COOKIE, HeaderValue::from_static("__Host-gl_oidc_nonce=n; Secure; HttpOnly; Path=/; SameSite=Lax"));
            response
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(listener, Router::new().route("/auth/entra/start", get(mock_start))).await.unwrap();
        });
        let state = BffState::new(Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let request = Request::builder().uri("/auth/entra/start").body(Body::empty()).unwrap();
        let response = proxy(request, state).await;
        assert_eq!(response.status(), StatusCode::FOUND);
        assert_eq!(response.headers().get(LOCATION).unwrap(), "https://login.microsoftonline.com/tenant/oauth2/v2.0/authorize");
        assert_eq!(response.headers().get_all(SET_COOKIE).iter().count(), 2);
        server.abort();
    }
}

fn copy_request_headers(source: &HeaderMap, target: &mut reqwest::header::HeaderMap) {
    for name in [COOKIE, ORIGIN, ACCEPT, CONTENT_TYPE, AUTHORIZATION, CSRF] {
        for value in source.get_all(&name).iter() {
            target.append(name.clone(), value.clone());
        }
    }
}
fn copy_response_headers(source: &reqwest::header::HeaderMap, target: &mut HeaderMap) {
    for name in [LOCATION, CONTENT_TYPE, CACHE_CONTROL, RETRY_AFTER, WWW_AUTHENTICATE] {
        for value in source.get_all(&name).iter() {
            target.append(name.clone(), value.clone());
        }
    }
    // Set-Cookie is intentionally appended one value at a time; never comma-join cookies.
    for value in source.get_all(SET_COOKIE).iter() {
        target.append(SET_COOKIE, value.clone());
    }
}

pub async fn proxy(request: Request<Body>, state: BffState) -> Response {
    let method = request.method().clone();
    if !matches!(method, Method::GET | Method::POST | Method::PATCH | Method::PUT | Method::DELETE) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let path = request.uri().path_and_query().map(|v| v.as_str()).unwrap_or("/");
    // Only the three explicitly mounted route families can reach this function.
    if !(path.starts_with("/auth/entra/") || path.starts_with("/api/v1/")) {
        return StatusCode::NOT_FOUND.into_response();
    }
    let target = match state.target(path) {
        Ok(url) => url,
        Err(()) => return StatusCode::BAD_GATEWAY.into_response(),
    };
    let (parts, body) = request.into_parts();
    let body = match to_bytes(body, REQUEST_LIMIT).await {
        Ok(bytes) => bytes,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    let mut upstream = state.client.request(method, target);
    let mut headers = reqwest::header::HeaderMap::new();
    copy_request_headers(&parts.headers, &mut headers);
    upstream = upstream.headers(headers);
    if !body.is_empty() {
        upstream = upstream.body(body);
    }
    let response = match upstream.send().await {
        Ok(response) => response,
        Err(_) => return (StatusCode::BAD_GATEWAY, "Upstream service unavailable.").into_response(),
    };
    let status = StatusCode::from_u16(response.status().as_u16())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    if response.content_length().is_some_and(|length| length > RESPONSE_LIMIT as u64) {
        return StatusCode::BAD_GATEWAY.into_response();
    }
    let mut response_headers = HeaderMap::new();
    copy_response_headers(response.headers(), &mut response_headers);
    if status.is_server_error() {
        response_headers.remove(CONTENT_TYPE);
        response_headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain; charset=utf-8"));
        let mut output = Response::new(Body::from("Upstream service failed."));
        *output.status_mut() = status;
        *output.headers_mut() = response_headers;
        return output;
    }
    let mut response_body = Vec::new();
    let mut upstream = response;
    loop {
        match upstream.chunk().await {
            Ok(Some(chunk)) => {
                if response_body.len().saturating_add(chunk.len()) > RESPONSE_LIMIT {
                    return StatusCode::BAD_GATEWAY.into_response();
                }
                response_body.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(_) => return StatusCode::BAD_GATEWAY.into_response(),
        }
    }
    let mut output = Response::new(Body::from(response_body));
    *output.status_mut() = status;
    *output.headers_mut() = response_headers;
    output
}

pub async fn entra_start(State(state): State<BffState>, request: Request<Body>) -> Response {
    proxy(request, state).await
}
pub async fn entra_callback(State(state): State<BffState>, request: Request<Body>) -> Response {
    proxy(request, state).await
}
pub async fn entra_logout(State(state): State<BffState>, request: Request<Body>) -> Response {
    proxy(request, state).await
}
pub async fn api_request(State(state): State<BffState>, request: Request<Body>) -> Response {
    proxy(request, state).await
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn target_cannot_be_redirected_to_another_origin() {
        let base = Url::parse("https://api.example.org/").unwrap();
        let state = BffState::new(base).unwrap();
        assert!(state.target("/api/v1/me").is_ok());
        assert!(state.target("https://attacker.example/api/v1/me").is_err());
        assert!(state.target("//attacker.example/api/v1/me").is_err());
    }
    #[test]
    fn response_cookie_headers_remain_separate() {
        let mut source = reqwest::header::HeaderMap::new();
        source.append(SET_COOKIE, HeaderValue::from_static("__Host-a=one; Secure; HttpOnly"));
        source.append(SET_COOKIE, HeaderValue::from_static("__Host-b=two; Secure"));
        let mut target = HeaderMap::new();
        copy_response_headers(&source, &mut target);
        assert_eq!(target.get_all(SET_COOKIE).iter().count(), 2);
    }
}
