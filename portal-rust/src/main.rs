use axum::{
    Router,
    body::{Body, to_bytes},
    extract::{Path, State},
    http::{
        HeaderValue, StatusCode,
        header::{
            CACHE_CONTROL, CONTENT_SECURITY_POLICY, CONTENT_TYPE, COOKIE, ORIGIN, REFERRER_POLICY,
            X_CONTENT_TYPE_OPTIONS,
        },
    },
    middleware::{self, Next},
    response::{Html, IntoResponse, Redirect, Response},
    routing::{any, get, post},
};
use global_line_assessment_portal::{bff, config, evidence_contract::ControlAssessmentStatus};
use tokio::net::TcpListener;
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};
use tracing_subscriber::EnvFilter;

const STYLE: &str = include_str!("../assets/app.css");
const SECTIONS: &[(&str, &str, &str)] = &[
    ("overview", "نمای کلی", "مرکز مدیریت ارزیابی امنیت سایبری"),
    ("engagements", "ارزیابی‌ها", "فهرست ارزیابی‌های سازمانی"),
    ("findings", "یافته‌های امنیتی", "یافته‌ها و اولویت‌های اصلاحی"),
    ("controls", "کنترل‌های امنیتی", "ارزیابی کنترل‌ها و سطح بلوغ"),
    ("evidence", "مدارک و شواهد", "فراداده و وضعیت شواهد"),
    ("reports", "گزارش‌ها", "گزارش‌های ارزیابی و گردش بازبینی"),
    ("assignments", "تخصیص ارزیابی", "تخصیص اعضا و مسئولیت‌ها"),
    ("members", "اعضای سازمان", "عضویت‌ها و نقش‌های سازمانی"),
];

async fn security_headers(request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert(
        "x-robots-tag",
        HeaderValue::from_static("noindex, nofollow, noarchive"),
    );
    headers.insert(CONTENT_SECURITY_POLICY, HeaderValue::from_static("default-src 'none'; script-src 'none'; style-src 'self'; img-src 'self'; connect-src 'self'; font-src 'self'; frame-src 'none'; object-src 'none'; worker-src 'none'; manifest-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"));
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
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
        "x-permitted-cross-domain-policies",
        HeaderValue::from_static("none"),
    );
    headers.insert("origin-agent-cluster", HeaderValue::from_static("?1"));
    response
}
async fn stylesheet() -> impl IntoResponse {
    (
        [(axum::http::header::CONTENT_TYPE, "text/css; charset=utf-8")],
        STYLE,
    )
}
async fn live() -> impl IntoResponse {
    (StatusCode::OK, "live")
}
async fn require_portal_session(
    State(state): State<bff::BffState>,
    mut request: axum::extract::Request,
    next: Next,
) -> Response {
    let cookies = request.headers().get_all(COOKIE);
    let mut values = cookies.iter();
    let cookie = values.next();
    if cookie.is_none() || values.next().is_some() {
        return Redirect::to("/auth/entra/start").into_response();
    }

    match state.portal_session_identity(cookie).await {
        Ok(Some(identity)) => {
            request.extensions_mut().insert(identity);
            next.run(request).await
        }
        Ok(None) => Redirect::to("/auth/entra/start").into_response(),
        Err(()) => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Authentication service is temporarily unavailable.",
        )
            .into_response(),
    }
}
async fn authenticated_page(active: &str, request: axum::extract::Request) -> Response {
    match request.extensions().get::<serde_json::Value>() {
        Some(identity) => {
            let mut cookies = request.headers().get_all(COOKIE).iter();
            let csrf_token = cookies
                .next()
                .and_then(|value| value.to_str().ok())
                .and_then(
                    global_line_assessment_portal::session_tokens::csrf_token_from_cookie_header,
                );
            Html(render_page_with_csrf(active, Some(identity), csrf_token)).into_response()
        }
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            "Organization identity is temporarily unavailable.",
        )
            .into_response(),
    }
}

async fn portal_logout(
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let origins = parts.headers.get_all(ORIGIN).iter().collect::<Vec<_>>();
    if origins.len() != 1 {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Some(origin) = origins[0].to_str().ok() else {
        return StatusCode::FORBIDDEN.into_response();
    };

    let cookies = parts.headers.get_all(COOKIE).iter().collect::<Vec<_>>();
    if cookies.len() != 1 {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Some(cookie_header) = cookies[0].to_str().ok() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if global_line_assessment_portal::session_tokens::token_from_cookie_header(cookie_header)
        .is_none()
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }

    let content_types = parts
        .headers
        .get_all(CONTENT_TYPE)
        .iter()
        .collect::<Vec<_>>();
    if content_types.len() != 1
        || content_types[0]
            .to_str()
            .ok()
            .and_then(|value| value.split(';').next())
            .map(str::trim)
            != Some("application/x-www-form-urlencoded")
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }

    let body = match to_bytes(body, 8 * 1024).await {
        Ok(body) => body,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    let Ok(form) = std::str::from_utf8(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let mut csrf_token = None;
    for (key, value) in url::form_urlencoded::parse(form.as_bytes()) {
        if key != "csrf_token" || csrf_token.is_some() {
            return StatusCode::FORBIDDEN.into_response();
        }
        csrf_token = Some(value.into_owned());
    }
    let Some(csrf_token) = csrf_token else {
        return StatusCode::FORBIDDEN.into_response();
    };
    if !global_line_assessment_portal::session_tokens::csrf_token_matches(
        &[csrf_token.as_str()],
        cookie_header,
    ) {
        return StatusCode::FORBIDDEN.into_response();
    }

    // The API independently enforces the configured exact Origin, validates the
    // active session, verifies the persisted CSRF token, and revokes the session.
    let upstream_request = match axum::http::Request::builder()
        .method("POST")
        .uri("/auth/entra/logout")
        .header(COOKIE, cookie_header)
        .header(ORIGIN, origin)
        .header(
            global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME,
            csrf_token,
        )
        .body(Body::empty())
    {
        Ok(request) => request,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    bff::proxy(upstream_request, state).await
}
async fn tenant_assignments(
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    let mut cookies = request.headers().get_all(COOKIE).iter();
    let Some(cookie) = cookies.next() else {
        return Redirect::to("/auth/entra/start").into_response();
    };
    if cookies.next().is_some() || !bff::valid_uuid(&tenant_id) || !bff::valid_uuid(&engagement_id)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let role = membership_role(&identity, &tenant_id);
    if !matches!(role, Some("tenant_administrator" | "engagement_manager")) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let csrf_token = cookie
        .to_str()
        .ok()
        .and_then(global_line_assessment_portal::session_tokens::csrf_token_from_cookie_header);
    let payload = match state
        .portal_assignments(cookie, &tenant_id, &engagement_id)
        .await
    {
        Ok(payload) => payload,
        Err(()) => {
            return (
                StatusCode::BAD_GATEWAY,
                Html(render_assignments(
                    &identity,
                    &tenant_id,
                    &engagement_id,
                    None,
                    None,
                    role,
                    None,
                )),
            )
                .into_response();
        }
    };
    let members = if role == Some("tenant_administrator") {
        state
            .portal_members(cookie, &tenant_id, None, None, Some("active"))
            .await
            .ok()
    } else {
        None
    };
    Html(render_assignments(
        &identity,
        &tenant_id,
        &engagement_id,
        Some(&payload),
        csrf_token,
        role,
        members.as_ref(),
    ))
    .into_response()
}

fn parse_assignment_create_form(form: &str) -> Result<(String, String, String), StatusCode> {
    let (mut csrf, mut membership_id, mut assignment_role) = (None, None, None);
    for (key, value) in url::form_urlencoded::parse(form.as_bytes()) {
        let target = match key.as_ref() {
            "csrf_token" => &mut csrf,
            "membership_id" => &mut membership_id,
            "assignment_role" => &mut assignment_role,
            _ => return Err(StatusCode::FORBIDDEN),
        };
        if target.replace(value.into_owned()).is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let (Some(csrf), Some(membership_id), Some(assignment_role)) =
        (csrf, membership_id, assignment_role)
    else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if !bff::valid_uuid(&membership_id)
        || !matches!(
            assignment_role.as_str(),
            "engagement_manager" | "assessor" | "reviewer" | "client_viewer"
        )
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok((csrf, membership_id, assignment_role))
}

fn parse_assignment_revoke_form(form: &str) -> Result<String, StatusCode> {
    let mut csrf = None;
    for (key, value) in url::form_urlencoded::parse(form.as_bytes()) {
        if key != "csrf_token" || csrf.is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
        csrf = Some(value.into_owned());
    }
    csrf.ok_or(StatusCode::BAD_REQUEST)
}

async fn create_tenant_assignment(
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    if !bff::valid_uuid(&tenant_id) || !bff::valid_uuid(&engagement_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let role = membership_role(&identity, &tenant_id);
    let (cookie, origin, form) = match read_portal_csrf_form(request).await {
        Ok(values) => values,
        Err(status) => return status.into_response(),
    };
    let (csrf, membership_id, assignment_role) = match parse_assignment_create_form(&form) {
        Ok(values) => values,
        Err(status) => return status.into_response(),
    };
    let allowed = match role {
        Some("tenant_administrator") => true,
        Some("engagement_manager") => {
            matches!(assignment_role.as_str(), "assessor" | "client_viewer")
        }
        _ => false,
    };
    if !allowed {
        return StatusCode::FORBIDDEN.into_response();
    }
    if !global_line_assessment_portal::session_tokens::csrf_token_matches(&[csrf.as_str()], &cookie)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let payload = serde_json::json!({
        "membershipId": membership_id,
        "assignmentRole": assignment_role
    });
    let upstream = match axum::http::Request::builder()
        .method("POST")
        .uri(format!(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/assignments"
        ))
        .header(COOKIE, &cookie)
        .header(ORIGIN, &origin)
        .header(
            global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME,
            &csrf,
        )
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
    {
        Ok(request) => request,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let response = bff::proxy(upstream, state).await;
    if response.status().is_success() {
        Redirect::to(&format!(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/assignments"
        ))
        .into_response()
    } else {
        response
    }
}

async fn revoke_tenant_assignment(
    Path((tenant_id, engagement_id, assignment_id)): Path<(String, String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    if !bff::valid_uuid(&tenant_id)
        || !bff::valid_uuid(&engagement_id)
        || !bff::valid_uuid(&assignment_id)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if !matches!(
        membership_role(identity, &tenant_id),
        Some("tenant_administrator" | "engagement_manager")
    ) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (cookie, origin, form) = match read_portal_csrf_form(request).await {
        Ok(values) => values,
        Err(status) => return status.into_response(),
    };
    let csrf = match parse_assignment_revoke_form(&form) {
        Ok(value) => value,
        Err(status) => return status.into_response(),
    };
    if !global_line_assessment_portal::session_tokens::csrf_token_matches(&[csrf.as_str()], &cookie)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let upstream = match axum::http::Request::builder()
        .method("DELETE")
        .uri(format!(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/assignments/{assignment_id}"
        ))
        .header(COOKIE, &cookie)
        .header(ORIGIN, &origin)
        .header(
            global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME,
            &csrf,
        )
        .body(Body::empty())
    {
        Ok(request) => request,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let response = bff::proxy(upstream, state).await;
    if response.status().is_success() {
        Redirect::to(&format!(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/assignments"
        ))
        .into_response()
    } else {
        response
    }
}

fn render_assignments(
    identity: &serde_json::Value,
    tenant_id: &str,
    engagement_id: &str,
    payload: Option<&serde_json::Value>,
    csrf_token: Option<&str>,
    role: Option<&str>,
    members: Option<&serde_json::Value>,
) -> String {
    let tenant_name = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .and_then(|items| {
            items.iter().find(|item| {
                item.get("tenantId").and_then(serde_json::Value::as_str) == Some(tenant_id)
            })
        })
        .and_then(|item| item.get("tenantName"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("سازمان");
    let can_manage = matches!(role, Some("tenant_administrator" | "engagement_manager"));
    let create_form = match (can_manage, csrf_token) {
        (true, Some(token)) => {
            let create_controls = if role == Some("tenant_administrator") && members.is_some() {
                let forms = members
                    .and_then(|value| value.get("items"))
                    .and_then(serde_json::Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| {
                                let id = item.get("id").and_then(serde_json::Value::as_str)?;
                                let member_role = item.get("role").and_then(serde_json::Value::as_str)?;
                                if !bff::valid_uuid(id)
                                    || !matches!(
                                        member_role,
                                        "engagement_manager" | "assessor" | "reviewer" | "client_viewer"
                                    )
                                {
                                    return None;
                                }
                                let name = item
                                    .get("display_name")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("عضو بدون نام");
                                let email = item
                                    .get("email")
                                    .and_then(serde_json::Value::as_str)
                                    .unwrap_or("—");
                                let role_label = match member_role {
                                    "engagement_manager" => "مدیر ارزیابی",
                                    "assessor" => "ارزیاب",
                                    "reviewer" => "بازبین",
                                    "client_viewer" => "مشاهده‌گر مشتری",
                                    _ => return None,
                                };
                                Some(format!(
                                    "<form method=\"post\" action=\"/portal/tenants/{}/{}/assignments\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><input type=\"hidden\" name=\"membership_id\" value=\"{}\"><input type=\"hidden\" name=\"assignment_role\" value=\"{}\"><span>{} — {} ({})</span><button type=\"submit\">ثبت تخصیص</button></form>",
                                    escape_html(tenant_id),
                                    escape_html(engagement_id),
                                    escape_html(token),
                                    escape_html(id),
                                    escape_html(member_role),
                                    escape_html(name),
                                    escape_html(email),
                                    role_label
                                ))
                            })
                            .collect::<Vec<_>>()
                            .join("")
                    })
                    .unwrap_or_default();
                if forms.is_empty() {
                    "<p>عضو فعال واجد شرایط برای تخصیص یافت نشد.</p>".to_owned()
                } else {
                    forms
                }
            } else {
                let role_options = if role == Some("tenant_administrator") {
                    "<option value=\"engagement_manager\">مدیر ارزیابی</option><option value=\"assessor\">ارزیاب</option><option value=\"reviewer\">بازبین</option><option value=\"client_viewer\">مشاهده‌گر مشتری</option>"
                } else {
                    "<option value=\"assessor\">ارزیاب</option><option value=\"client_viewer\">مشاهده‌گر مشتری</option>"
                };
                let member_control = "<input id=\"membership_id\" name=\"membership_id\" type=\"text\" inputmode=\"text\" minlength=\"36\" maxlength=\"36\" pattern=\"[0-9A-Fa-f-]{36}\" autocomplete=\"off\" placeholder=\"شناسه UUID عضویت فعال\" required>";
                format!(
                    "<form method=\"post\" action=\"/portal/tenants/{}/{}/assignments\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><label for=\"membership_id\">شناسه عضویت فعال</label>{}<label for=\"assignment_role\">نقش</label><select id=\"assignment_role\" name=\"assignment_role\" required>{}</select><button type=\"submit\">ثبت تخصیص</button></form>",
                    escape_html(tenant_id),
                    escape_html(engagement_id),
                    escape_html(token),
                    member_control,
                    role_options
                )
            };
            format!("<section class=\"panel\"><h2>ایجاد تخصیص</h2>{create_controls}</section>")
        }
        _ => String::new(),
    };
    let rows = match payload
        .and_then(|value| value.get("items"))
        .and_then(serde_json::Value::as_array)
    {
        Some(items) if items.is_empty() => {
            "<tr><td colspan=\"6\">برای این ارزیابی تخصیصی ثبت نشده است.</td></tr>".to_owned()
        }
        Some(items) => items
            .iter()
            .map(|item| {
                let value = |key: &str, fallback: &'static str| {
                    item.get(key)
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(fallback)
                };
                let id = value("id", "");
                let revoke = if can_manage && value("status", "") == "active" && bff::valid_uuid(id)
                {
                    csrf_token
                        .map(|token| {
                            format!(
                                "<form method=\"post\" action=\"/portal/tenants/{}/{}/assignments/{}/revoke\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><button type=\"submit\">لغو تخصیص</button></form>",
                                escape_html(tenant_id),
                                escape_html(engagement_id),
                                escape_html(id),
                                escape_html(token)
                            )
                        })
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    escape_html(value("display_name", "عضو بدون نام")),
                    escape_html(value("email", "—")),
                    escape_html(value("assignment_role", "—")),
                    escape_html(value("status", "—")),
                    escape_html(value("assigned_at", "—")),
                    revoke
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
        None => {
            "<tr><td colspan=\"6\">دریافت تخصیص‌ها ممکن نشد؛ مجوز مدیریت ارزیابی یا اتصال سرویس را بررسی کنید.</td></tr>".to_owned()
        }
    };
    format!(
        "<!doctype html><html lang=\"fa\" dir=\"rtl\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>تخصیص ارزیابی | Global Line</title><link rel=\"stylesheet\" href=\"/assets/app.css\"></head><body><main class=\"main\" id=\"main-content\"><a href=\"/portal/tenants/{}/engagements\">بازگشت به ارزیابی‌ها</a><section class=\"hero\"><h1>تخصیص اعضای ارزیابی</h1><p>سازمان: {}</p><p>شناسه ارزیابی: {}</p></section>{}<section class=\"panel\"><table><thead><tr><th>عضو</th><th>ایمیل</th><th>نقش تخصیص‌یافته</th><th>وضعیت</th><th>زمان تخصیص (UTC)</th><th>عملیات</th></tr></thead><tbody>{}</tbody></table></section></main></body></html>",
        escape_html(tenant_id),
        escape_html(tenant_name),
        escape_html(engagement_id),
        create_form,
        rows
    )
}

async fn tenant_engagements(
    Path(tenant_id): Path<String>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    let mut cookies = request.headers().get_all(COOKIE).iter();
    let Some(cookie) = cookies.next() else {
        return Redirect::to("/auth/entra/start").into_response();
    };
    if cookies.next().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !bff::valid_uuid(&tenant_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let is_member = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|memberships| {
            memberships.iter().any(|membership| {
                membership
                    .get("tenantId")
                    .and_then(serde_json::Value::as_str)
                    == Some(tenant_id.as_str())
            })
        });
    if !is_member {
        return StatusCode::NOT_FOUND.into_response();
    }
    let csrf_token = cookie
        .to_str()
        .ok()
        .and_then(global_line_assessment_portal::session_tokens::csrf_token_from_cookie_header);
    let payload = match state.portal_engagements(cookie, &tenant_id).await {
        Ok(payload) => payload,
        Err(()) => {
            return (
                StatusCode::BAD_GATEWAY,
                Html(render_tenant_workspace_document(
                    &identity,
                    &format!("/portal/tenants/{tenant_id}/engagements"),
                    render_engagements(&identity, &tenant_id, None, csrf_token),
                )),
            )
                .into_response();
        }
    };
    Html(render_tenant_workspace_document(
        &identity,
        &format!("/portal/tenants/{tenant_id}/engagements"),
        render_engagements(&identity, &tenant_id, Some(&payload), csrf_token),
    ))
    .into_response()
}

fn parse_engagement_create_form(
    form: &str,
) -> Result<(String, String, Option<String>, Option<String>), StatusCode> {
    let mut csrf_token = None;
    let mut name = None;
    let mut start_date = None;
    let mut end_date = None;
    for (key, value) in url::form_urlencoded::parse(form.as_bytes()) {
        let target = match key.as_ref() {
            "csrf_token" => &mut csrf_token,
            "name" => &mut name,
            "start_date" => &mut start_date,
            "end_date" => &mut end_date,
            _ => return Err(StatusCode::FORBIDDEN),
        };
        if target.replace(value.into_owned()).is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let (Some(csrf_token), Some(name)) = (csrf_token, name) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let name = name.trim().to_owned();
    if !(2..=160).contains(&name.chars().count()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let valid_date = |value: &str| {
        let bytes = value.as_bytes();
        if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
            return false;
        }
        if !bytes
            .iter()
            .enumerate()
            .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
        {
            return false;
        }
        let Ok(year) = value[0..4].parse::<u32>() else {
            return false;
        };
        let Ok(month) = value[5..7].parse::<u32>() else {
            return false;
        };
        let Ok(day) = value[8..10].parse::<u32>() else {
            return false;
        };
        if year == 0 || !(1..=12).contains(&month) || day == 0 {
            return false;
        }
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
        let days = match month {
            1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
            4 | 6 | 9 | 11 => 30,
            2 if leap => 29,
            2 => 28,
            _ => return false,
        };
        day <= days
    };
    for date in [start_date.as_deref(), end_date.as_deref()]
        .into_iter()
        .flatten()
    {
        if !valid_date(date) {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    if let (Some(start), Some(end)) = (start_date.as_deref(), end_date.as_deref())
        && end < start
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok((
        csrf_token,
        name,
        start_date.filter(|v| !v.is_empty()),
        end_date.filter(|v| !v.is_empty()),
    ))
}

fn parse_engagement_transition_form(form: &str) -> Result<(String, String, String), StatusCode> {
    let (mut csrf, mut expected_status, mut status) = (None, None, None);
    for (key, value) in url::form_urlencoded::parse(form.as_bytes()) {
        let target = match key.as_ref() {
            "csrf_token" => &mut csrf,
            "expected_status" => &mut expected_status,
            "status" => &mut status,
            _ => return Err(StatusCode::FORBIDDEN),
        };
        if target.replace(value.into_owned()).is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let (Some(csrf), Some(expected_status), Some(status)) = (csrf, expected_status, status) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if !global_line_assessment_portal::evidence_contract::valid_engagement_status(&expected_status)
        || !global_line_assessment_portal::evidence_contract::valid_engagement_status(&status)
        || !global_line_assessment_portal::evidence_contract::allowed_engagement_transition(
            &expected_status,
            &status,
        )
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok((csrf, expected_status, status))
}

async fn transition_tenant_engagement(
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    if !bff::valid_uuid(&tenant_id) || !bff::valid_uuid(&engagement_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if !matches!(
        membership_role(identity, &tenant_id),
        Some("tenant_administrator" | "engagement_manager")
    ) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (cookie, origin, form) = match read_portal_csrf_form(request).await {
        Ok(values) => values,
        Err(status) => return status.into_response(),
    };
    let (csrf, expected_status, status) = match parse_engagement_transition_form(&form) {
        Ok(values) => values,
        Err(status) => return status.into_response(),
    };
    if !global_line_assessment_portal::session_tokens::csrf_token_matches(&[csrf.as_str()], &cookie)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let payload = serde_json::json!({
        "expectedStatus": expected_status,
        "status": status
    });
    let upstream = match axum::http::Request::builder()
        .method("PATCH")
        .uri(format!(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/status"
        ))
        .header(COOKIE, &cookie)
        .header(ORIGIN, &origin)
        .header(
            global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME,
            csrf,
        )
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
    {
        Ok(request) => request,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let response = bff::proxy(upstream, state).await;
    if response.status().is_success() {
        Redirect::to(&format!("/portal/tenants/{tenant_id}/engagements")).into_response()
    } else {
        response
    }
}

async fn create_tenant_engagement(
    Path(tenant_id): Path<String>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    if !bff::valid_uuid(&tenant_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let can_manage = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.get("tenantId").and_then(serde_json::Value::as_str) == Some(tenant_id.as_str())
                    && item
                        .get("role")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|role| {
                            matches!(role, "tenant_administrator" | "engagement_manager")
                        })
            })
        });
    if !can_manage {
        return StatusCode::FORBIDDEN.into_response();
    }

    let (parts, body) = request.into_parts();
    let cookies = parts.headers.get_all(COOKIE).iter().collect::<Vec<_>>();
    if cookies.len() != 1 {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(cookie_header) = cookies[0].to_str() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if global_line_assessment_portal::session_tokens::token_from_cookie_header(cookie_header)
        .is_none()
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let origins = parts.headers.get_all(ORIGIN).iter().collect::<Vec<_>>();
    if origins.len() != 1 {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(origin) = origins[0].to_str() else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let content_types = parts
        .headers
        .get_all(CONTENT_TYPE)
        .iter()
        .collect::<Vec<_>>();
    if content_types.len() != 1
        || content_types[0]
            .to_str()
            .ok()
            .and_then(|v| v.split(';').next())
            .map(str::trim)
            != Some("application/x-www-form-urlencoded")
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let body = match to_bytes(body, 8 * 1024).await {
        Ok(body) => body,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    let Ok(form) = std::str::from_utf8(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let (csrf_token, name, start_date, end_date) = match parse_engagement_create_form(form) {
        Ok(values) => values,
        Err(status) => return status.into_response(),
    };
    if !global_line_assessment_portal::session_tokens::csrf_token_matches(
        &[csrf_token.as_str()],
        cookie_header,
    ) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut payload = serde_json::json!({"name": name});
    if let Some(date) = start_date {
        payload["startDate"] = serde_json::Value::String(date);
    }
    if let Some(date) = end_date {
        payload["endDate"] = serde_json::Value::String(date);
    }
    let upstream = match axum::http::Request::builder()
        .method("POST")
        .uri(format!("/api/v1/tenants/{tenant_id}/engagements"))
        .header(COOKIE, cookie_header)
        .header(ORIGIN, origin)
        .header(
            global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME,
            csrf_token,
        )
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
    {
        Ok(request) => request,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let response = bff::proxy(upstream, state).await;
    if response.status().is_success() {
        Redirect::to(&format!("/portal/tenants/{tenant_id}/engagements")).into_response()
    } else {
        response
    }
}

fn parse_report_create_form(form: &str) -> Result<String, StatusCode> {
    let mut csrf_token = None;
    for (key, value) in url::form_urlencoded::parse(form.as_bytes()) {
        if key != "csrf_token" || csrf_token.replace(value.into_owned()).is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    csrf_token.ok_or(StatusCode::BAD_REQUEST)
}

async fn tenant_reports(
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    let mut cookies = request.headers().get_all(COOKIE).iter();
    let Some(cookie) = cookies.next() else {
        return Redirect::to("/auth/entra/start").into_response();
    };
    if cookies.next().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !bff::valid_uuid(&tenant_id) || !bff::valid_uuid(&engagement_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let member = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|memberships| {
            memberships.iter().any(|membership| {
                membership
                    .get("tenantId")
                    .and_then(serde_json::Value::as_str)
                    == Some(tenant_id.as_str())
            })
        });
    if !member {
        return StatusCode::NOT_FOUND.into_response();
    }
    let cookie_header = match cookie.to_str() {
        Ok(value) => value,
        Err(_) => return StatusCode::UNAUTHORIZED.into_response(),
    };
    let role = membership_role(&identity, &tenant_id).unwrap_or_default();
    let csrf_token = if matches!(
        role,
        "tenant_administrator" | "engagement_manager" | "assessor"
    ) {
        global_line_assessment_portal::session_tokens::csrf_token_from_cookie_header(cookie_header)
    } else {
        None
    };
    let payload = match state
        .portal_reports(cookie, &tenant_id, &engagement_id)
        .await
    {
        Ok(payload) => payload,
        Err(()) => {
            return (
                StatusCode::BAD_GATEWAY,
                Html(render_tenant_workspace_document(
                    &identity,
                    &format!("/portal/tenants/{tenant_id}/engagements"),
                    render_reports(&identity, &tenant_id, &engagement_id, None, csrf_token),
                )),
            )
                .into_response();
        }
    };
    Html(render_tenant_workspace_document(
        &identity,
        &format!("/portal/tenants/{tenant_id}/engagements"),
        render_reports(
            &identity,
            &tenant_id,
            &engagement_id,
            Some(&payload),
            csrf_token,
        ),
    ))
    .into_response()
}

fn membership_role<'a>(identity: &'a serde_json::Value, tenant_id: &str) -> Option<&'a str> {
    identity
        .get("memberships")?
        .as_array()?
        .iter()
        .find(|membership| {
            membership
                .get("tenantId")
                .and_then(serde_json::Value::as_str)
                == Some(tenant_id)
        })?
        .get("role")?
        .as_str()
}

async fn transition_tenant_report(
    Path((tenant_id, engagement_id, report_id, action)): Path<(String, String, String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    if !bff::valid_uuid(&tenant_id)
        || !bff::valid_uuid(&engagement_id)
        || !bff::valid_uuid(&report_id)
        || !matches!(action.as_str(), "submit" | "approve")
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let role = membership_role(identity, &tenant_id);
    let allowed = match action.as_str() {
        "submit" => matches!(role, Some("tenant_administrator" | "engagement_manager")),
        "approve" => matches!(role, Some("tenant_administrator" | "reviewer")),
        _ => false,
    };
    if !allowed {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (cookie, origin, form) = match read_portal_csrf_form(request).await {
        Ok(values) => values,
        Err(status) => return status.into_response(),
    };
    let csrf = match parse_report_create_form(&form) {
        Ok(value) => value,
        Err(status) => return status.into_response(),
    };
    if !global_line_assessment_portal::session_tokens::csrf_token_matches(&[csrf.as_str()], &cookie)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let upstream = match axum::http::Request::builder()
        .method("POST")
        .uri(format!(
            "/api/v1/tenants/{tenant_id}/reports/{report_id}/{action}"
        ))
        .header(COOKIE, &cookie)
        .header(ORIGIN, &origin)
        .header(
            global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME,
            csrf,
        )
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
    {
        Ok(request) => request,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let response = bff::proxy(upstream, state).await;
    if response.status().is_success() {
        Redirect::to(&format!(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/reports"
        ))
        .into_response()
    } else {
        response
    }
}

async fn create_tenant_report(
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    if !bff::valid_uuid(&tenant_id) || !bff::valid_uuid(&engagement_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if !matches!(
        membership_role(&identity, &tenant_id),
        Some("tenant_administrator" | "engagement_manager" | "assessor")
    ) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let cookies = request.headers().get_all(COOKIE).iter().collect::<Vec<_>>();
    if cookies.len() != 1 {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(cookie_header) = cookies[0].to_str().map(str::to_owned) else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if global_line_assessment_portal::session_tokens::token_from_cookie_header(&cookie_header)
        .is_none()
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let origins = request.headers().get_all(ORIGIN).iter().collect::<Vec<_>>();
    if origins.len() != 1 {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(origin) = origins[0].to_str().map(str::to_owned) else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let content_types = request
        .headers()
        .get_all(CONTENT_TYPE)
        .iter()
        .collect::<Vec<_>>();
    if content_types.len() != 1
        || content_types[0]
            .to_str()
            .ok()
            .and_then(|v| v.split(';').next())
            .map(str::trim)
            != Some("application/x-www-form-urlencoded")
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let body = match to_bytes(request.into_body(), 8 * 1024).await {
        Ok(body) => body,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    let Ok(form) = std::str::from_utf8(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let csrf = match parse_report_create_form(form) {
        Ok(value) => value,
        Err(status) => return status.into_response(),
    };
    if !global_line_assessment_portal::session_tokens::csrf_token_matches(
        &[csrf.as_str()],
        &cookie_header,
    ) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let upstream = match axum::http::Request::builder()
        .method("POST")
        .uri(format!(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/reports"
        ))
        .header(COOKIE, &cookie_header)
        .header(ORIGIN, &origin)
        .header(
            global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME,
            csrf,
        )
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from("{}"))
    {
        Ok(request) => request,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let response = bff::proxy(upstream, state).await;
    if response.status().is_success() {
        Redirect::to(&format!(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/reports"
        ))
        .into_response()
    } else {
        response
    }
}

fn render_reports(
    identity: &serde_json::Value,
    tenant_id: &str,
    engagement_id: &str,
    payload: Option<&serde_json::Value>,
    csrf_token: Option<&str>,
) -> String {
    let tenant_name = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .and_then(|items| {
            items.iter().find(|item| {
                item.get("tenantId").and_then(serde_json::Value::as_str) == Some(tenant_id)
            })
        })
        .and_then(|item| item.get("tenantName"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("سازمان");
    let can_create = matches!(
        membership_role(identity, tenant_id),
        Some("tenant_administrator" | "engagement_manager" | "assessor")
    );
    let role = membership_role(identity, tenant_id);
    let can_submit = matches!(role, Some("tenant_administrator" | "engagement_manager"));
    let can_approve = matches!(role, Some("tenant_administrator" | "reviewer"));
    let current_user_id = identity
        .get("user")
        .and_then(|user| user.get("id"))
        .and_then(serde_json::Value::as_str);
    let create_form = match (can_create, csrf_token) {
        (true, Some(token)) => format!(
            "<section class=\"panel\"><h2>ایجاد پیش‌نویس گزارش</h2><p>گزارش در وضعیت پیش‌نویس ساخته می‌شود و برای بازبینی باید جداگانه ارسال شود.</p><form method=\"post\" action=\"/portal/tenants/{}/{}/reports\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><button type=\"submit\">ایجاد پیش‌نویس گزارش</button></form></section>",
            escape_html(tenant_id),
            escape_html(engagement_id),
            escape_html(token)
        ),
        _ => String::new(),
    };
    let rows = match payload.and_then(|value| value.get("items")).and_then(serde_json::Value::as_array) {
        Some(items) if items.is_empty() => "<tr><td colspan=\"5\">هنوز گزارشی برای این ارزیابی ثبت نشده است.</td></tr>".to_owned(),
        Some(items) => items.iter().map(|item| {
            let id = item.get("id").and_then(serde_json::Value::as_str).unwrap_or_default();
            let version = item.get("report_version").and_then(serde_json::Value::as_i64).unwrap_or_default();
            let status = item.get("status").and_then(serde_json::Value::as_str).unwrap_or("نامشخص");
            let created = item.get("created_at").and_then(serde_json::Value::as_str).unwrap_or("—");
            let mut actions = if bff::valid_uuid(id) {
                format!(
                    "<a href=\"/api/v1/tenants/{}/reports/{}/preview\" target=\"_blank\" rel=\"noopener noreferrer\">پیش‌نمایش گزارش</a> <a href=\"/api/v1/tenants/{}/reports/{}/pdf\">دریافت PDF (متن لاتین)</a>",
                    escape_html(tenant_id),
                    escape_html(id),
                    escape_html(tenant_id),
                    escape_html(id)
                )
            } else {
                String::new()
            };
            if let Some(token) = csrf_token.filter(|_| bff::valid_uuid(id)) {
                let generated_by = item
                    .get("generated_by")
                    .and_then(serde_json::Value::as_str);
                let action = if status == "draft" && can_submit {
                    Some(("submit", "ارسال برای بازبینی"))
                } else if status == "in_review"
                    && can_approve
                    && generated_by.is_some()
                    && generated_by != current_user_id
                {
                    Some(("approve", "تأیید گزارش"))
                } else {
                    None
                };
                if let Some((action, label)) = action {
                    actions.push_str(&format!(
                        "<form method=\"post\" action=\"/portal/tenants/{}/{}/reports/{}/{}\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><button type=\"submit\">{}</button></form>",
                        escape_html(tenant_id),
                        escape_html(engagement_id),
                        escape_html(id),
                        action,
                        escape_html(token),
                        label
                    ));
                }
            };
            format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                version, escape_html(status), escape_html(created), actions, escape_html(id))
        }).collect::<Vec<_>>().join("\n"),
        None => "<tr><td colspan=\"5\">دریافت گزارش‌ها ممکن نشد؛ اتصال سرویس یا سطح دسترسی را بررسی کنید.</td></tr>".to_owned(),
    };
    format!(
        "<!doctype html><html lang=\"fa\" dir=\"rtl\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>گزارش‌های ارزیابی | Global Line</title><link rel=\"stylesheet\" href=\"/assets/app.css\"></head><body><main class=\"main\" id=\"main-content\"><a href=\"/portal/tenants/{}/engagements\">بازگشت به ارزیابی‌ها</a><section class=\"hero\"><h1>گزارش‌های ارزیابی</h1><p>سازمان: {}</p><p>شناسه ارزیابی: {}</p></section>{}<section class=\"panel\"><table><thead><tr><th>نسخه</th><th>وضعیت</th><th>ایجاد (UTC)</th><th>دسترسی</th><th>شناسه</th></tr></thead><tbody>{}</tbody></table><p>انتشار نهایی تا راه‌اندازی آرشیو تغییرناپذیر غیرفعال است.</p></section></main></body></html>",
        escape_html(tenant_id),
        escape_html(tenant_name),
        escape_html(engagement_id),
        create_form,
        rows
    )
}

fn parse_membership_update_form(form: &str) -> Result<(String, String, String), StatusCode> {
    let mut csrf_token: Option<String> = None;
    let mut role: Option<String> = None;
    let mut status: Option<String> = None;
    for (key, value) in url::form_urlencoded::parse(form.as_bytes()) {
        let target = match key.as_ref() {
            "csrf_token" => &mut csrf_token,
            "role" => &mut role,
            "status" => &mut status,
            _ => return Err(StatusCode::FORBIDDEN),
        };
        if target.replace(value.into_owned()).is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let (Some(csrf_token), Some(role), Some(status)) = (csrf_token, role, status) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if ![
        "tenant_administrator",
        "engagement_manager",
        "assessor",
        "reviewer",
        "client_viewer",
    ]
    .contains(&role.as_str())
        || !["active", "suspended", "revoked"].contains(&status.as_str())
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok((csrf_token, role, status))
}

async fn update_tenant_member(
    Path((tenant_id, membership_id)): Path<(String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    if !bff::valid_uuid(&tenant_id) || !bff::valid_uuid(&membership_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let is_admin = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.get("tenantId").and_then(serde_json::Value::as_str) == Some(tenant_id.as_str())
                    && item.get("role").and_then(serde_json::Value::as_str)
                        == Some("tenant_administrator")
            })
        });
    if !is_admin {
        return StatusCode::FORBIDDEN.into_response();
    }

    let (parts, body) = request.into_parts();
    let cookies = parts.headers.get_all(COOKIE).iter().collect::<Vec<_>>();
    if cookies.len() != 1 {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(cookie_header) = cookies[0].to_str() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if global_line_assessment_portal::session_tokens::token_from_cookie_header(cookie_header)
        .is_none()
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let origins = parts.headers.get_all(ORIGIN).iter().collect::<Vec<_>>();
    if origins.len() != 1 {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(origin) = origins[0].to_str() else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let content_types = parts
        .headers
        .get_all(CONTENT_TYPE)
        .iter()
        .collect::<Vec<_>>();
    if content_types.len() != 1
        || content_types[0]
            .to_str()
            .ok()
            .and_then(|value| value.split(';').next())
            .map(str::trim)
            != Some("application/x-www-form-urlencoded")
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let body = match to_bytes(body, 8 * 1024).await {
        Ok(body) => body,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    let Ok(form) = std::str::from_utf8(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let (csrf_token, role, status) = match parse_membership_update_form(form) {
        Ok(values) => values,
        Err(status) => return status.into_response(),
    };
    if !global_line_assessment_portal::session_tokens::csrf_token_matches(
        &[csrf_token.as_str()],
        cookie_header,
    ) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let payload = serde_json::json!({"role": role, "status": status});
    let upstream = match axum::http::Request::builder()
        .method("PATCH")
        .uri(format!(
            "/api/v1/tenants/{tenant_id}/memberships/{membership_id}"
        ))
        .header(COOKIE, cookie_header)
        .header(ORIGIN, origin)
        .header(
            global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME,
            csrf_token,
        )
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
    {
        Ok(request) => request,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let response = bff::proxy(upstream, state).await;
    if response.status().is_success() {
        Redirect::to(&format!("/portal/tenants/{tenant_id}/members")).into_response()
    } else {
        response
    }
}

#[derive(Debug, Default)]
struct MemberDirectoryQuery {
    cursor: Option<String>,
    role: Option<String>,
    status: Option<String>,
}

fn parse_member_directory_query(query: Option<&str>) -> Result<MemberDirectoryQuery, StatusCode> {
    let mut parsed = MemberDirectoryQuery::default();
    let Some(query) = query else {
        return Ok(parsed);
    };
    for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
        let value = value.into_owned();
        let target = match key.as_ref() {
            "cursor" => &mut parsed.cursor,
            "role" => &mut parsed.role,
            "status" => &mut parsed.status,
            _ => return Err(StatusCode::BAD_REQUEST),
        };
        if target.replace(value).is_some() {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    if let Some(value) = parsed.cursor.as_deref() {
        let Some((timestamp, id)) = value.split_once(',') else {
            return Err(StatusCode::BAD_REQUEST);
        };
        if !bff::valid_created_at(timestamp)
            || !bff::valid_uuid(id)
            || value.matches(',').count() != 1
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    if parsed.role.as_deref() == Some("") {
        parsed.role = None;
    }
    if parsed.status.as_deref() == Some("") {
        parsed.status = None;
    }
    if parsed.role.as_deref().is_some_and(|v| {
        ![
            "tenant_administrator",
            "engagement_manager",
            "assessor",
            "reviewer",
            "client_viewer",
        ]
        .contains(&v)
    }) || parsed
        .status
        .as_deref()
        .is_some_and(|v| !["active", "suspended", "revoked"].contains(&v))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(parsed)
}

async fn tenant_members(
    Path(tenant_id): Path<String>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    let mut cookies = request.headers().get_all(COOKIE).iter();
    let Some(cookie) = cookies.next() else {
        return Redirect::to("/auth/entra/start").into_response();
    };
    if cookies.next().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !bff::valid_uuid(&tenant_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let membership = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .and_then(|memberships| {
            memberships.iter().find(|membership| {
                membership
                    .get("tenantId")
                    .and_then(serde_json::Value::as_str)
                    == Some(tenant_id.as_str())
            })
        });
    let Some(membership) = membership else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if membership.get("role").and_then(serde_json::Value::as_str) != Some("tenant_administrator") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let csrf_token = cookie
        .to_str()
        .ok()
        .and_then(global_line_assessment_portal::session_tokens::csrf_token_from_cookie_header);
    let filters = match parse_member_directory_query(request.uri().query()) {
        Ok(filters) => filters,
        Err(status) => return status.into_response(),
    };
    let payload = match state
        .portal_members(
            cookie,
            &tenant_id,
            filters.cursor.as_deref(),
            filters.role.as_deref(),
            filters.status.as_deref(),
        )
        .await
    {
        Ok(payload) => payload,
        Err(()) => {
            return (
                StatusCode::BAD_GATEWAY,
                Html(render_tenant_workspace_document(
                    &identity,
                    &format!("/portal/tenants/{tenant_id}/members"),
                    render_members(&identity, &tenant_id, None, csrf_token, None, None),
                )),
            )
                .into_response();
        }
    };
    Html(render_tenant_workspace_document(
        &identity,
        &format!("/portal/tenants/{tenant_id}/members"),
        render_members(
            &identity,
            &tenant_id,
            Some(&payload),
            csrf_token,
            filters.role.as_deref(),
            filters.status.as_deref(),
        ),
    ))
    .into_response()
}

fn render_members(
    identity: &serde_json::Value,
    tenant_id: &str,
    payload: Option<&serde_json::Value>,
    csrf_token: Option<&str>,
    role_filter: Option<&str>,
    status_filter: Option<&str>,
) -> String {
    let tenant_name = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .and_then(|items| {
            items.iter().find(|item| {
                item.get("tenantId").and_then(serde_json::Value::as_str) == Some(tenant_id)
            })
        })
        .and_then(|item| item.get("tenantName"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("سازمان");

    let rows = match payload
        .and_then(|value| value.get("items"))
        .and_then(serde_json::Value::as_array)
    {
        Some(items) if items.is_empty() => {
            "<tr><td colspan=\"6\">عضوی برای این سازمان ثبت نشده است.</td></tr>".to_owned()
        }
        Some(items) => items
            .iter()
            .map(|item| {
                let field = |key: &str, fallback: &str| -> String {
                    item.get(key)
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(fallback)
                        .to_owned()
                };
                let membership_id = field("id", "");
                let role = field("role", "");
                let status = field("status", "");
                let form = if csrf_token.is_some() && bff::valid_uuid(&membership_id) {
                    let role_options = [
                        "tenant_administrator",
                        "engagement_manager",
                        "assessor",
                        "reviewer",
                        "client_viewer",
                    ]
                    .iter()
                    .map(|value| {
                        format!(
                            "<option value=\"{value}\"{}>{value}</option>",
                            if *value == role.as_str() {
                                " selected"
                            } else {
                                ""
                            }
                        )
                    })
                    .collect::<String>();
                    let status_options = ["active", "suspended", "revoked"]
                        .iter()
                        .map(|value| {
                            format!(
                                "<option value=\"{value}\"{}>{value}</option>",
                                if *value == status.as_str() {
                                    " selected"
                                } else {
                                    ""
                                }
                            )
                        })
                        .collect::<String>();
                    format!(
                        "<form method=\"post\" action=\"/portal/tenants/{}/members/{}\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><label>نقش <select name=\"role\">{}</select></label><label>وضعیت <select name=\"status\">{}</select></label><button type=\"submit\">ذخیره تغییرات</button></form>",
                        escape_html(tenant_id),
                        escape_html(&membership_id),
                        escape_html(csrf_token.unwrap_or_default()),
                        role_options,
                        status_options
                    )
                } else {
                    "—".to_owned()
                };
                format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    escape_html(&field("display_name", "—")),
                    escape_html(&field("email", "—")),
                    escape_html(&role),
                    escape_html(&status),
                    escape_html(&field("created_at", "—")),
                    form
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
        None => {
            "<tr><td colspan=\"6\">دریافت فهرست اعضا ممکن نشد؛ اتصال سرویس یا سطح دسترسی مدیر سازمان را بررسی کنید.</td></tr>"
                .to_owned()
        }
    };

    let role_options = [
        "tenant_administrator",
        "engagement_manager",
        "assessor",
        "reviewer",
        "client_viewer",
    ]
    .iter()
    .map(|value| {
        format!(
            "<option value=\"{value}\"{}>{value}</option>",
            if Some(*value) == role_filter {
                " selected"
            } else {
                ""
            }
        )
    })
    .collect::<String>();
    let status_options = ["active", "suspended", "revoked"]
        .iter()
        .map(|value| {
            format!(
                "<option value=\"{value}\"{}>{value}</option>",
                if Some(*value) == status_filter {
                    " selected"
                } else {
                    ""
                }
            )
        })
        .collect::<String>();
    let filter_form = format!(
        "<form method=\"get\" aria-label=\"فیلتر اعضا\"><label>نقش <select name=\"role\"><option value=\"\">همه نقش‌ها</option>{role_options}</select></label><label>وضعیت <select name=\"status\"><option value=\"\">همه وضعیت‌ها</option>{status_options}</select></label><button type=\"submit\">اعمال فیلتر</button></form>"
    );

    let next_page = payload
        .and_then(|value| value.get("nextCursor"))
        .and_then(serde_json::Value::as_str)
        .map(|cursor| {
            let mut query = format!("?cursor={}", cursor.replace(':', "%3A").replace(',', "%2C"));
            if let Some(role) = role_filter {
                query.push_str(&format!("&role={role}"));
            }
            if let Some(status) = status_filter {
                query.push_str(&format!("&status={status}"));
            }
            format!(
                "<nav aria-label=\"صفحه‌بندی اعضا\"><a rel=\"next\" href=\"{}\">اعضای بعدی ←</a></nav>",
                escape_html(&query)
            )
        })
        .unwrap_or_default();

    format!(
        "<!doctype html><html lang=\"fa\" dir=\"rtl\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>اعضای سازمان | Global Line</title><link rel=\"stylesheet\" href=\"/assets/app.css\"></head><body><main class=\"main\" id=\"main-content\"><a href=\"/portal/overview\">بازگشت به نمای کلی</a><section class=\"hero\"><h1>اعضای سازمان</h1><p>سازمان: {}</p></section><section class=\"panel\"><p>تغییر نقش و وضعیت با کنترل دسترسی مدیر سازمان، حفاظت CSRF و ثبت رویداد حسابرسی در API انجام می‌شود. تعلیق یا لغو آخرین مدیر فعال توسط پایگاه داده مسدود می‌شود.</p>{filter_form}<table><thead><tr><th>نام نمایشی</th><th>ایمیل</th><th>نقش</th><th>وضعیت</th><th>ایجاد (UTC)</th><th>عملیات</th></tr></thead><tbody>{rows}</tbody></table>{next_page}</section></main></body></html>",
        escape_html(tenant_name)
    )
}

async fn tenant_audit(
    Path(tenant_id): Path<String>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    let mut cookies = request.headers().get_all(COOKIE).iter();
    let Some(cookie) = cookies.next() else {
        return Redirect::to("/auth/entra/start").into_response();
    };
    if cookies.next().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !bff::valid_uuid(&tenant_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let membership = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .and_then(|memberships| {
            memberships.iter().find(|membership| {
                membership
                    .get("tenantId")
                    .and_then(serde_json::Value::as_str)
                    == Some(tenant_id.as_str())
            })
        });
    let Some(membership) = membership else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let role = membership.get("role").and_then(serde_json::Value::as_str);
    if !matches!(role, Some("tenant_administrator" | "reviewer")) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let payload = match state.portal_audit_events(cookie, &tenant_id).await {
        Ok(payload) => payload,
        Err(()) => {
            return (
                StatusCode::BAD_GATEWAY,
                Html(render_tenant_workspace_document(
                    &identity,
                    &format!("/portal/tenants/{tenant_id}/audit"),
                    render_audit(&identity, &tenant_id, None),
                )),
            )
                .into_response();
        }
    };
    Html(render_tenant_workspace_document(
        &identity,
        &format!("/portal/tenants/{tenant_id}/audit"),
        render_audit(&identity, &tenant_id, Some(&payload)),
    ))
    .into_response()
}

fn render_audit(
    identity: &serde_json::Value,
    tenant_id: &str,
    payload: Option<&serde_json::Value>,
) -> String {
    let tenant_name = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .and_then(|items| {
            items.iter().find(|item| {
                item.get("tenantId").and_then(serde_json::Value::as_str) == Some(tenant_id)
            })
        })
        .and_then(|item| item.get("tenantName"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("سازمان");
    let rows = match payload.and_then(|value| value.get("items")).and_then(serde_json::Value::as_array) {
        Some(items) if items.is_empty() => "<tr><td colspan=\"4\">رویدادی ثبت نشده است.</td></tr>".to_owned(),
        Some(items) => items.iter().map(|item| {
            let action = item.get("action").and_then(serde_json::Value::as_str).unwrap_or("—");
            let resource = item.get("resourceType").and_then(serde_json::Value::as_str).unwrap_or("—");
            let outcome = item.get("outcome").and_then(serde_json::Value::as_str).unwrap_or("—");
            let occurred = item.get("occurredAt").and_then(serde_json::Value::as_str).unwrap_or("—");
            format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape_html(action), escape_html(resource), escape_html(outcome), escape_html(occurred))
        }).collect::<Vec<_>>().join("\n"),
        None => "<tr><td colspan=\"4\">دریافت رویدادها ممکن نشد؛ دسترسی بازبینی یا اتصال سرویس را بررسی کنید.</td></tr>".to_owned(),
    };
    format!(
        "<!doctype html><html lang=\"fa\" dir=\"rtl\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>حسابرسی سازمان | Global Line</title><link rel=\"stylesheet\" href=\"/assets/app.css\"></head><body><main class=\"main\" id=\"main-content\"><a href=\"/portal/overview\">بازگشت به نمای کلی</a><section class=\"hero\"><h1>رویدادهای حسابرسی</h1><p>سازمان: {}</p></section><section class=\"panel\"><table><thead><tr><th>عملیات</th><th>منبع</th><th>نتیجه</th><th>زمان (UTC)</th></tr></thead><tbody>{}</tbody></table></section></main></body></html>",
        escape_html(tenant_name),
        rows
    )
}

fn render_engagements(
    identity: &serde_json::Value,
    tenant_id: &str,
    payload: Option<&serde_json::Value>,
    csrf_token: Option<&str>,
) -> String {
    let memberships = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array);
    let tenant_name = memberships
        .and_then(|items| {
            items.iter().find(|item| {
                item.get("tenantId").and_then(serde_json::Value::as_str) == Some(tenant_id)
            })
        })
        .and_then(|item| item.get("tenantName"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("سازمان");
    let can_manage = matches!(
        membership_role(identity, tenant_id),
        Some("tenant_administrator" | "engagement_manager")
    );
    let content = match payload
        .and_then(|value| value.get("items"))
        .and_then(serde_json::Value::as_array)
    {
        Some(items) if items.is_empty() => {
            "<p>برای این سازمان ارزیابی فعالی ثبت نشده است.</p>".to_owned()
        }
        Some(items) => items
            .iter()
            .map(|item| {
                let name = item
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("ارزیابی");
                let status = item
                    .get("status")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("نامشخص");
                let start = item
                    .get("start_date")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("—");
                let end = item
                    .get("end_date")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("—");
                let id = item
                    .get("id")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or_default();
                let lifecycle_form = match (can_manage, csrf_token, status) {
                    (true, Some(token), "draft" | "active" | "in_review") => {
                        let options = match status {
                            "draft" => "<option value=\"active\">فعال</option><option value=\"cancelled\">لغو</option>",
                            "active" => "<option value=\"in_review\">ارسال برای بازبینی</option><option value=\"cancelled\">لغو</option>",
                            "in_review" => "<option value=\"active\">بازگشت به فعال</option><option value=\"completed\">تکمیل</option><option value=\"cancelled\">لغو</option>",
                            _ => "",
                        };
                        format!(
                            "<form method=\"post\" action=\"/portal/tenants/{}/engagements/{}/status\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><input type=\"hidden\" name=\"expected_status\" value=\"{}\"><label>تغییر وضعیت<select name=\"status\">{}</select></label><button type=\"submit\">ثبت تغییر وضعیت</button></form>",
                            escape_html(tenant_id),
                            escape_html(id),
                            escape_html(token),
                            escape_html(status),
                            options
                        )
                    }
                    _ => String::new(),
                };
                format!(
                    "<li><strong>{}</strong><span>وضعیت: {}</span><span>شروع: {}</span><span>پایان: {}</span>{}<a href=\"/portal/tenants/{}/engagements/{}/reports\">مشاهده گزارش‌ها</a><a href=\"/portal/tenants/{}/engagements/{}/findings\">مشاهده یافته‌های امنیتی</a><a href=\"/portal/tenants/{}/engagements/{}/controls\">مشاهده کنترل‌های امنیتی</a><a href=\"/portal/tenants/{}/engagements/{}/evidence\">مشاهده مدارک شواهد</a><a href=\"/portal/tenants/{}/engagements/{}/assignments\">مشاهده تخصیص اعضا</a></li>",
                    escape_html(name),
                    escape_html(status),
                    escape_html(start),
                    escape_html(end),
                    lifecycle_form,
                    escape_html(tenant_id),
                    escape_html(id),
                    escape_html(tenant_id),
                    escape_html(id),
                    escape_html(tenant_id),
                    escape_html(id),
                    escape_html(tenant_id),
                    escape_html(id),
                    escape_html(tenant_id),
                    escape_html(id)
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
        None => {
            "<p>دریافت ارزیابی‌ها ممکن نشد؛ سطح دسترسی یا اتصال سرویس را بررسی کنید.</p>"
                .to_owned()
        }
    };
    let can_create = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .and_then(|items| {
            items.iter().find(|item| {
                item.get("tenantId").and_then(serde_json::Value::as_str) == Some(tenant_id)
            })
        })
        .and_then(|item| item.get("role"))
        .and_then(serde_json::Value::as_str)
        .is_some_and(|role| matches!(role, "tenant_administrator" | "engagement_manager"));
    let create_form = match (can_create, csrf_token) {
        (true, Some(token)) => format!(
            "<section class=\"panel\"><h2>ایجاد ارزیابی</h2><form method=\"post\" action=\"/portal/tenants/{}/engagements\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><label>نام ارزیابی<input name=\"name\" minlength=\"2\" maxlength=\"160\" required></label><label>تاریخ آغاز<input type=\"date\" name=\"start_date\"></label><label>تاریخ پایان<input type=\"date\" name=\"end_date\"></label><button type=\"submit\">ایجاد ارزیابی</button></form></section>",
            escape_html(tenant_id),
            escape_html(token)
        ),
        _ => String::new(),
    };
    format!(
        "<!doctype html><html lang=\"fa\" dir=\"rtl\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>ارزیابی‌های سازمان | Global Line</title><link rel=\"stylesheet\" href=\"/assets/app.css\"></head><body><main class=\"main\" id=\"main-content\"><a href=\"/portal/overview\">بازگشت به نمای کلی</a><section class=\"hero\"><h1>ارزیابی‌های امنیتی</h1><p>سازمان: {}</p></section>{}<section class=\"panel\"><h2>فهرست ارزیابی‌ها</h2><ul>{}</ul></section></main></body></html>",
        escape_html(tenant_name),
        create_form,
        content
    )
}

type FindingCreateForm = (String, String, String, String, Option<i16>, Option<i16>);

fn parse_finding_create_form(form: &str) -> Result<FindingCreateForm, StatusCode> {
    let mut csrf = None;
    let mut title = None;
    let mut description = None;
    let mut severity = None;
    let mut likelihood = None;
    let mut impact = None;
    for (key, value) in url::form_urlencoded::parse(form.as_bytes()) {
        let target = match key.as_ref() {
            "csrf_token" => &mut csrf,
            "title" => &mut title,
            "description" => &mut description,
            "severity" => &mut severity,
            "likelihood" => &mut likelihood,
            "impact" => &mut impact,
            _ => return Err(StatusCode::FORBIDDEN),
        };
        if target.replace(value.into_owned()).is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let (Some(csrf), Some(title), Some(description), Some(severity)) =
        (csrf, title, description, severity)
    else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let title = title.trim().to_owned();
    let description = description.trim().to_owned();
    let severity = severity.trim().to_owned();
    if !(3..=200).contains(&title.encode_utf16().count())
        || !(10..=10_000).contains(&description.encode_utf16().count())
        || !matches!(
            severity.as_str(),
            "informational" | "low" | "moderate" | "high" | "critical"
        )
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let parse_score = |value: Option<String>| -> Result<Option<i16>, StatusCode> {
        let Some(value) = value.filter(|value| !value.trim().is_empty()) else {
            return Ok(None);
        };
        let score = value.parse::<i16>().map_err(|_| StatusCode::BAD_REQUEST)?;
        if !(1..=5).contains(&score) {
            return Err(StatusCode::BAD_REQUEST);
        }
        Ok(Some(score))
    };
    Ok((
        csrf,
        title,
        description,
        severity,
        parse_score(likelihood)?,
        parse_score(impact)?,
    ))
}

async fn tenant_findings(
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    let mut cookies = request.headers().get_all(COOKIE).iter();
    let Some(cookie) = cookies.next() else {
        return Redirect::to("/auth/entra/start").into_response();
    };
    if cookies.next().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !bff::valid_uuid(&tenant_id) || !bff::valid_uuid(&engagement_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let membership = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .and_then(|memberships| {
            memberships.iter().find(|membership| {
                membership
                    .get("tenantId")
                    .and_then(serde_json::Value::as_str)
                    == Some(tenant_id.as_str())
            })
        });
    let Some(membership) = membership else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let role = membership
        .get("role")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if !can_view_remediation_actions(role) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let cookie_header = match cookie.to_str() {
        Ok(value) => value,
        Err(_) => return StatusCode::UNAUTHORIZED.into_response(),
    };
    let csrf_token = if matches!(
        role,
        "tenant_administrator" | "engagement_manager" | "assessor"
    ) {
        global_line_assessment_portal::session_tokens::csrf_token_from_cookie_header(cookie_header)
    } else {
        None
    };
    let payload = match state
        .portal_findings(cookie, &tenant_id, &engagement_id)
        .await
    {
        Ok(payload) => payload,
        Err(()) => {
            return (
                StatusCode::BAD_GATEWAY,
                Html(render_tenant_workspace_document(
                    &identity,
                    &format!("/portal/tenants/{tenant_id}/engagements"),
                    render_findings(&identity, &tenant_id, &engagement_id, None, csrf_token),
                )),
            )
                .into_response();
        }
    };
    Html(render_tenant_workspace_document(
        &identity,
        &format!("/portal/tenants/{tenant_id}/engagements"),
        render_findings(
            &identity,
            &tenant_id,
            &engagement_id,
            Some(&payload),
            csrf_token,
        ),
    ))
    .into_response()
}

async fn create_tenant_finding(
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    if !bff::valid_uuid(&tenant_id) || !bff::valid_uuid(&engagement_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let can_assess = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.get("tenantId").and_then(serde_json::Value::as_str) == Some(tenant_id.as_str())
                    && item
                        .get("role")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|role| {
                            matches!(
                                role,
                                "tenant_administrator" | "engagement_manager" | "assessor"
                            )
                        })
            })
        });
    if !can_assess {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (parts, body) = request.into_parts();
    let cookies = parts.headers.get_all(COOKIE).iter().collect::<Vec<_>>();
    if cookies.len() != 1 {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let Ok(cookie_header) = cookies[0].to_str() else {
        return StatusCode::UNAUTHORIZED.into_response();
    };
    if global_line_assessment_portal::session_tokens::token_from_cookie_header(cookie_header)
        .is_none()
    {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    let origins = parts.headers.get_all(ORIGIN).iter().collect::<Vec<_>>();
    if origins.len() != 1 {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(origin) = origins[0].to_str() else {
        return StatusCode::FORBIDDEN.into_response();
    };
    let content_types = parts
        .headers
        .get_all(CONTENT_TYPE)
        .iter()
        .collect::<Vec<_>>();
    if content_types.len() != 1
        || content_types[0]
            .to_str()
            .ok()
            .and_then(|v| v.split(';').next())
            .map(str::trim)
            != Some("application/x-www-form-urlencoded")
    {
        return StatusCode::UNSUPPORTED_MEDIA_TYPE.into_response();
    }
    let body = match to_bytes(body, 16 * 1024).await {
        Ok(body) => body,
        Err(_) => return StatusCode::BAD_REQUEST.into_response(),
    };
    let Ok(form) = std::str::from_utf8(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let (csrf, title, description, severity, likelihood, impact) =
        match parse_finding_create_form(form) {
            Ok(values) => values,
            Err(status) => return status.into_response(),
        };
    if !global_line_assessment_portal::session_tokens::csrf_token_matches(
        &[csrf.as_str()],
        cookie_header,
    ) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut payload =
        serde_json::json!({"title": title, "description": description, "severity": severity});
    if let Some(value) = likelihood {
        payload["likelihood"] = serde_json::json!(value);
    }
    if let Some(value) = impact {
        payload["impact"] = serde_json::json!(value);
    }
    let upstream = match axum::http::Request::builder()
        .method("POST")
        .uri(format!(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/findings"
        ))
        .header(COOKIE, cookie_header)
        .header(ORIGIN, origin)
        .header(
            global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME,
            csrf,
        )
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
    {
        Ok(request) => request,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let response = bff::proxy(upstream, state).await;
    if response.status().is_success() {
        Redirect::to(&format!(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/findings"
        ))
        .into_response()
    } else {
        response
    }
}

async fn read_portal_csrf_form(
    request: axum::extract::Request,
) -> Result<(String, String, String), StatusCode> {
    let (parts, body) = request.into_parts();
    let cookies = parts.headers.get_all(COOKIE).iter().collect::<Vec<_>>();
    if cookies.len() != 1 {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let cookie = cookies[0]
        .to_str()
        .map_err(|_| StatusCode::UNAUTHORIZED)?
        .to_owned();
    if global_line_assessment_portal::session_tokens::token_from_cookie_header(&cookie).is_none() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let origins = parts.headers.get_all(ORIGIN).iter().collect::<Vec<_>>();
    if origins.len() != 1 {
        return Err(StatusCode::FORBIDDEN);
    }
    let origin = origins[0]
        .to_str()
        .map_err(|_| StatusCode::FORBIDDEN)?
        .to_owned();
    let content_types = parts
        .headers
        .get_all(CONTENT_TYPE)
        .iter()
        .collect::<Vec<_>>();
    if content_types.len() != 1
        || content_types[0]
            .to_str()
            .ok()
            .and_then(|v| v.split(';').next())
            .map(str::trim)
            != Some("application/x-www-form-urlencoded")
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let body = to_bytes(body, 16 * 1024)
        .await
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let form = std::str::from_utf8(&body)
        .map_err(|_| StatusCode::BAD_REQUEST)?
        .to_owned();
    Ok((cookie, origin, form))
}

fn parse_remediation_create_form(
    form: &str,
) -> Result<(String, String, Option<String>, Option<String>), StatusCode> {
    let (mut csrf, mut description, mut due_date, mut owner) = (None, None, None, None);
    for (key, value) in url::form_urlencoded::parse(form.as_bytes()) {
        let target = match key.as_ref() {
            "csrf_token" => &mut csrf,
            "description" => &mut description,
            "due_date" => &mut due_date,
            "owner_user_id" => &mut owner,
            _ => return Err(StatusCode::FORBIDDEN),
        };
        if target.replace(value.into_owned()).is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let (Some(csrf), Some(description)) = (csrf, description) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let description = description.trim().to_owned();
    if !(5..=5000).contains(&description.encode_utf16().count()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let due_date = due_date.filter(|v| !v.is_empty());
    if due_date.as_deref().is_some_and(|v| !valid_portal_date(v)) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let owner = owner.filter(|v| !v.is_empty());
    if owner.as_deref().is_some_and(|v| !bff::valid_uuid(v)) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok((csrf, description, due_date, owner))
}

fn parse_remediation_update_form(form: &str) -> Result<(String, serde_json::Value), StatusCode> {
    let (mut csrf, mut description, mut due_date, mut owner, mut status) =
        (None, None, None, None, None);
    for (key, value) in url::form_urlencoded::parse(form.as_bytes()) {
        let target = match key.as_ref() {
            "csrf_token" => &mut csrf,
            "description" => &mut description,
            "due_date" => &mut due_date,
            "owner_user_id" => &mut owner,
            "status" => &mut status,
            _ => return Err(StatusCode::FORBIDDEN),
        };
        if target.replace(value.into_owned()).is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let csrf = csrf.ok_or(StatusCode::BAD_REQUEST)?;
    let mut payload = serde_json::Map::new();
    if let Some(value) = description.filter(|v| !v.trim().is_empty()) {
        let value = value.trim().to_owned();
        if !(5..=5000).contains(&value.encode_utf16().count()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        payload.insert("description".into(), serde_json::json!(value));
    }
    if let Some(value) = due_date.filter(|v| !v.is_empty()) {
        if !valid_portal_date(&value) {
            return Err(StatusCode::BAD_REQUEST);
        }
        payload.insert("dueDate".into(), serde_json::json!(value));
    }
    if let Some(value) = owner.filter(|v| !v.is_empty()) {
        if !bff::valid_uuid(&value) {
            return Err(StatusCode::BAD_REQUEST);
        }
        payload.insert("ownerUserId".into(), serde_json::json!(value));
    }
    if let Some(value) = status.filter(|value| !value.is_empty()) {
        if !matches!(
            value.as_str(),
            "planned" | "in_progress" | "blocked" | "completed" | "cancelled"
        ) {
            return Err(StatusCode::BAD_REQUEST);
        }
        payload.insert("status".into(), serde_json::json!(value));
    }
    if payload.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok((csrf, serde_json::Value::Object(payload)))
}

fn valid_portal_date(value: &str) -> bool {
    let b = value.as_bytes();
    if b.len() != 10
        || b[4] != b'-'
        || b[7] != b'-'
        || !b
            .iter()
            .enumerate()
            .all(|(i, c)| i == 4 || i == 7 || c.is_ascii_digit())
    {
        return false;
    }
    let (Ok(y), Ok(m), Ok(d)) = (
        value[0..4].parse::<u32>(),
        value[5..7].parse::<u32>(),
        value[8..10].parse::<u32>(),
    ) else {
        return false;
    };
    if y == 0 || !(1..=12).contains(&m) || d == 0 {
        return false;
    }
    let leap = y % 4 == 0 && (y % 100 != 0 || y % 400 == 0);
    let max = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    d <= max
}

fn can_view_remediation_actions(role: &str) -> bool {
    matches!(
        role,
        "tenant_administrator" | "engagement_manager" | "assessor" | "reviewer"
    )
}

fn can_manage_remediation_actions(role: &str) -> bool {
    matches!(
        role,
        "tenant_administrator" | "engagement_manager" | "assessor"
    )
}

async fn tenant_remediation_actions(
    Path((tenant_id, finding_id)): Path<(String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    let mut cookies = request.headers().get_all(COOKIE).iter();
    let Some(cookie) = cookies.next() else {
        return Redirect::to("/auth/entra/start").into_response();
    };
    if cookies.next().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !bff::valid_uuid(&tenant_id) || !bff::valid_uuid(&finding_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let membership = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .and_then(|memberships| {
            memberships.iter().find(|membership| {
                membership
                    .get("tenantId")
                    .and_then(serde_json::Value::as_str)
                    == Some(tenant_id.as_str())
            })
        });
    let Some(membership) = membership else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let role = membership
        .get("role")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    if !matches!(
        role,
        "tenant_administrator" | "engagement_manager" | "assessor" | "reviewer"
    ) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let csrf = cookie
        .to_str()
        .ok()
        .and_then(global_line_assessment_portal::session_tokens::csrf_token_from_cookie_header);
    let payload = match state
        .portal_remediation_actions(cookie, &tenant_id, &finding_id)
        .await
    {
        Ok(payload) => payload,
        Err(()) => {
            return (
                StatusCode::BAD_GATEWAY,
                Html(render_remediation_actions(
                    &identity,
                    &tenant_id,
                    &finding_id,
                    None,
                    csrf,
                    role,
                )),
            )
                .into_response();
        }
    };
    Html(render_remediation_actions(
        &identity,
        &tenant_id,
        &finding_id,
        Some(&payload),
        csrf,
        role,
    ))
    .into_response()
}

async fn create_tenant_remediation_action(
    Path((tenant_id, finding_id)): Path<(String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    if !bff::valid_uuid(&tenant_id) || !bff::valid_uuid(&finding_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let can_assess = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.get("tenantId").and_then(serde_json::Value::as_str) == Some(tenant_id.as_str())
                    && item
                        .get("role")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(can_manage_remediation_actions)
            })
        });
    if !can_assess {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (cookie, origin, form) = match read_portal_csrf_form(request).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let (csrf, description, due_date, owner) = match parse_remediation_create_form(&form) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    if !global_line_assessment_portal::session_tokens::csrf_token_matches(&[csrf.as_str()], &cookie)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut payload = serde_json::json!({"description": description});
    if let Some(v) = due_date {
        payload["dueDate"] = serde_json::json!(v);
    }
    if let Some(v) = owner {
        payload["ownerUserId"] = serde_json::json!(v);
    }
    let upstream = match axum::http::Request::builder()
        .method("POST")
        .uri(format!(
            "/api/v1/tenants/{tenant_id}/findings/{finding_id}/remediation-actions"
        ))
        .header(COOKIE, cookie)
        .header(ORIGIN, origin)
        .header(
            global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME,
            csrf,
        )
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
    {
        Ok(v) => v,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let response = bff::proxy(upstream, state).await;
    if response.status().is_success() {
        Redirect::to(&format!(
            "/portal/tenants/{tenant_id}/findings/{finding_id}/remediation-actions"
        ))
        .into_response()
    } else {
        response
    }
}

async fn update_tenant_remediation_action(
    Path((tenant_id, finding_id, action_id)): Path<(String, String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    if !bff::valid_uuid(&tenant_id) || !bff::valid_uuid(&finding_id) || !bff::valid_uuid(&action_id)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let can_assess = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|items| {
            items.iter().any(|item| {
                item.get("tenantId").and_then(serde_json::Value::as_str) == Some(tenant_id.as_str())
                    && item
                        .get("role")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|r| {
                            matches!(
                                r,
                                "tenant_administrator" | "engagement_manager" | "assessor"
                            )
                        })
            })
        });
    if !can_assess {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (cookie, origin, form) = match read_portal_csrf_form(request).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let (csrf, payload) = match parse_remediation_update_form(&form) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    if !global_line_assessment_portal::session_tokens::csrf_token_matches(&[csrf.as_str()], &cookie)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let upstream = match axum::http::Request::builder()
        .method("PATCH")
        .uri(format!(
            "/api/v1/tenants/{tenant_id}/findings/{finding_id}/remediation-actions/{action_id}"
        ))
        .header(COOKIE, cookie)
        .header(ORIGIN, origin)
        .header(
            global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME,
            csrf,
        )
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
    {
        Ok(v) => v,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let response = bff::proxy(upstream, state).await;
    if response.status().is_success() {
        Redirect::to(&format!(
            "/portal/tenants/{tenant_id}/findings/{finding_id}/remediation-actions"
        ))
        .into_response()
    } else {
        response
    }
}

fn render_remediation_actions(
    identity: &serde_json::Value,
    tenant_id: &str,
    finding_id: &str,
    payload: Option<&serde_json::Value>,
    csrf_token: Option<&str>,
    role: &str,
) -> String {
    let tenant_name = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .and_then(|memberships| {
            memberships.iter().find(|membership| {
                membership
                    .get("tenantId")
                    .and_then(serde_json::Value::as_str)
                    == Some(tenant_id)
            })
        })
        .and_then(|membership| membership.get("tenantName"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("سازمان");
    let can_edit = can_manage_remediation_actions(role);
    let csrf = csrf_token.map(escape_html).unwrap_or_default();
    let content = match payload.and_then(|value| value.get("items")).and_then(serde_json::Value::as_array) {
        Some(items) if items.is_empty() => "<p>برای این یافته اقدام اصلاحی ثبت نشده است.</p>".to_owned(),
        Some(items) => items.iter().map(|item| {
            let field = |key: &str, fallback: &str| -> String {
                item.get(key)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or(fallback)
                    .to_owned()
            };
            let mut html = format!("<li><h3>{}</h3><p>وضعیت: {}</p><p>مسئول: {}</p><p>موعد: {}</p><p>تکمیل: {}</p>",
                escape_html(&field("description", "اقدام اصلاحی")), escape_html(&field("status", "نامشخص")),
                escape_html(&field("owner_user_id", "تعیین نشده")), escape_html(&field("due_date", "تعیین نشده")),
                escape_html(&field("completed_at", "—")));
            if can_edit {
                let id = escape_html(&field("id", ""));
                html.push_str(&format!("<form method=\"post\" action=\"/portal/tenants/{}/findings/{}/remediation-actions/{}\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><label>شرح جدید (اختیاری)<input name=\"description\" maxlength=\"5000\"></label><label>مسئول (UUID، اختیاری)<input name=\"owner_user_id\"></label><label>موعد (YYYY-MM-DD، اختیاری)<input type=\"date\" name=\"due_date\"></label><label>وضعیت<select name=\"status\"><option value=\"\" selected>بدون تغییر</option><option value=\"planned\">برنامه‌ریزی‌شده</option><option value=\"in_progress\">در حال اجرا</option><option value=\"blocked\">مسدود</option><option value=\"completed\">تکمیل‌شده</option><option value=\"cancelled\">لغوشده</option></select></label><button type=\"submit\">به‌روزرسانی</button></form>", escape_html(tenant_id), escape_html(finding_id), id, csrf));
            }
            html.push_str("</li>"); html
        }).collect::<Vec<_>>().join("\n"),
        None => "<p>دریافت اقدامات اصلاحی ممکن نشد؛ اتصال سرویس را بررسی کنید.</p>".to_owned(),
    };
    let create_form = if can_edit && csrf_token.is_some() {
        format!(
            "<section class=\"panel\"><h2>ثبت اقدام اصلاحی</h2><form method=\"post\" action=\"/portal/tenants/{}/findings/{}/remediation-actions\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><label>شرح اقدام (حداقل ۵ نویسه)<textarea name=\"description\" required minlength=\"5\" maxlength=\"5000\"></textarea></label><label>مسئول (UUID عضویت تخصیص‌یافته، اختیاری)<input name=\"owner_user_id\"></label><label>موعد اجرا<input type=\"date\" name=\"due_date\"></label><button type=\"submit\">ثبت اقدام</button></form></section>",
            escape_html(tenant_id),
            escape_html(finding_id),
            csrf
        )
    } else {
        String::new()
    };
    format!(
        "<!doctype html><html lang=\"fa\" dir=\"rtl\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>اقدامات اصلاحی | Global Line</title><link rel=\"stylesheet\" href=\"/assets/app.css\"></head><body><main class=\"main\" id=\"main-content\"><a href=\"/portal/findings\">بازگشت به یافته‌ها</a><section class=\"hero\"><h1>اقدامات اصلاحی</h1><p>سازمان: {}</p><p>شناسه یافته: {}</p></section><section class=\"panel\"><h2>فهرست اقدامات اصلاحی</h2><ul>{}</ul></section>{}</main></body></html>",
        escape_html(tenant_name),
        escape_html(finding_id),
        content,
        create_form
    )
}

async fn tenant_controls(
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    let mut cookies = request.headers().get_all(COOKIE).iter();
    let Some(cookie) = cookies.next() else {
        return Redirect::to("/auth/entra/start").into_response();
    };
    if cookies.next().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !bff::valid_uuid(&tenant_id) || !bff::valid_uuid(&engagement_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let membership = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .and_then(|memberships| {
            memberships.iter().find(|membership| {
                membership
                    .get("tenantId")
                    .and_then(serde_json::Value::as_str)
                    == Some(tenant_id.as_str())
            })
        });
    let Some(membership) = membership else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if membership.get("role").and_then(serde_json::Value::as_str) == Some("client_viewer") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let role = membership
        .get("role")
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default();
    let csrf_token = cookie
        .to_str()
        .ok()
        .and_then(global_line_assessment_portal::session_tokens::csrf_token_from_cookie_header);
    let payload = match state
        .portal_control_assessments(cookie, &tenant_id, &engagement_id)
        .await
    {
        Ok(payload) => payload,
        Err(()) => {
            return (
                StatusCode::BAD_GATEWAY,
                Html(render_tenant_workspace_document(
                    &identity,
                    &format!("/portal/tenants/{tenant_id}/engagements"),
                    render_controls(
                        &identity,
                        &tenant_id,
                        &engagement_id,
                        ControlRenderData {
                            payload: None,
                            definitions: None,
                            reviewers: None,
                        },
                        csrf_token,
                        role,
                    ),
                )),
            )
                .into_response();
        }
    };
    let definitions = state
        .portal_control_definitions(cookie, &tenant_id)
        .await
        .ok();
    let reviewers = state
        .portal_control_reviewers(cookie, &tenant_id, &engagement_id)
        .await
        .ok();
    Html(render_tenant_workspace_document(
        &identity,
        &format!("/portal/tenants/{tenant_id}/engagements"),
        render_controls(
            &identity,
            &tenant_id,
            &engagement_id,
            ControlRenderData {
                payload: Some(&payload),
                definitions: definitions.as_ref(),
                reviewers: reviewers.as_ref(),
            },
            csrf_token,
            role,
        ),
    ))
    .into_response()
}

fn parse_control_form(form: &str, mode: &str) -> Result<(String, serde_json::Value), StatusCode> {
    let (
        mut csrf,
        mut definition,
        mut reviewer,
        mut scope,
        mut maturity,
        mut status,
        mut notes,
        mut decision,
    ) = (None, None, None, None, None, None, None, None);
    for (key, value) in url::form_urlencoded::parse(form.as_bytes()) {
        let target = match key.as_ref() {
            "csrf_token" => &mut csrf,
            "control_definition_id" if mode == "create" => &mut definition,
            "assigned_reviewer_user_id" if mode == "create" => &mut reviewer,
            "scope_item_id" if mode == "create" => &mut scope,
            "maturity_level" if mode != "review" => &mut maturity,
            "status" if mode != "review" => &mut status,
            "notes" if mode != "review" => &mut notes,
            "decision" if mode == "review" => &mut decision,
            "review_notes" if mode == "review" => &mut notes,
            _ => return Err(StatusCode::FORBIDDEN),
        };
        if target.replace(value.into_owned()).is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let csrf = csrf.ok_or(StatusCode::BAD_REQUEST)?;
    let mut payload = serde_json::Map::new();
    if mode == "create" {
        let definition = definition
            .filter(|v| !v.is_empty())
            .ok_or(StatusCode::BAD_REQUEST)?;
        let reviewer = reviewer
            .filter(|v| !v.is_empty())
            .ok_or(StatusCode::BAD_REQUEST)?;
        if !bff::valid_uuid(&definition) || !bff::valid_uuid(&reviewer) {
            return Err(StatusCode::BAD_REQUEST);
        }
        payload.insert(
            "control_definition_id".into(),
            serde_json::json!(definition),
        );
        payload.insert(
            "assigned_reviewer_user_id".into(),
            serde_json::json!(reviewer),
        );
        if let Some(v) = scope.filter(|v| !v.is_empty()) {
            if !bff::valid_uuid(&v) {
                return Err(StatusCode::BAD_REQUEST);
            }
            payload.insert("scope_item_id".into(), serde_json::json!(v));
        }
    }
    if mode != "review" {
        if let Some(v) = maturity.filter(|v| !v.is_empty()) {
            let level = v.parse::<i16>().map_err(|_| StatusCode::BAD_REQUEST)?;
            if !(0..=5).contains(&level) {
                return Err(StatusCode::BAD_REQUEST);
            }
            payload.insert("maturity_level".into(), serde_json::json!(level));
        }
        if let Some(v) = status.filter(|v| !v.is_empty()) {
            if ControlAssessmentStatus::parse(&v).is_none() {
                return Err(StatusCode::BAD_REQUEST);
            }
            payload.insert("status".into(), serde_json::json!(v));
        }
        if let Some(v) = notes {
            if v.chars().count() > 5000 {
                return Err(StatusCode::BAD_REQUEST);
            }
            payload.insert("notes".into(), serde_json::json!(v));
        }
    } else {
        let decision = decision.ok_or(StatusCode::BAD_REQUEST)?;
        if !matches!(decision.as_str(), "accepted" | "rejected") {
            return Err(StatusCode::BAD_REQUEST);
        }
        let notes = notes.filter(|v| !v.is_empty());
        if notes.as_deref().is_some_and(|v| v.chars().count() > 5000) {
            return Err(StatusCode::BAD_REQUEST);
        }
        payload.insert("decision".into(), serde_json::json!(decision));
        payload.insert("review_notes".into(), serde_json::json!(notes));
    }
    if mode == "update" && payload.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok((csrf, serde_json::Value::Object(payload)))
}

async fn submit_control_assessment_form(
    request: axum::extract::Request,
    tenant_id: &str,
    engagement_id: &str,
    assessment_id: Option<&str>,
    mode: &str,
    state: bff::BffState,
) -> Response {
    let (cookie, origin, form) = match read_portal_csrf_form(request).await {
        Ok(values) => values,
        Err(status) => return status.into_response(),
    };
    let (csrf, payload) = match parse_control_form(&form, mode) {
        Ok(values) => values,
        Err(status) => return status.into_response(),
    };
    if !global_line_assessment_portal::session_tokens::csrf_token_matches(&[csrf.as_str()], &cookie)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (method, path) = match mode {
        "create" => (
            "POST",
            format!("/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/control-assessments"),
        ),
        "update" => (
            "PATCH",
            format!(
                "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/control-assessments/{}",
                assessment_id.unwrap_or_default()
            ),
        ),
        "review" => (
            "POST",
            format!(
                "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/control-assessments/{}/review",
                assessment_id.unwrap_or_default()
            ),
        ),
        _ => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let upstream = match axum::http::Request::builder()
        .method(method)
        .uri(path)
        .header(COOKIE, cookie)
        .header(ORIGIN, origin)
        .header(
            global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME,
            csrf,
        )
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
    {
        Ok(request) => request,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let response = bff::proxy(upstream, state).await;
    if response.status().is_success() {
        Redirect::to(&format!(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/controls"
        ))
        .into_response()
    } else {
        response
    }
}

async fn create_tenant_control_assessment(
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    if !bff::valid_uuid(&tenant_id) || !bff::valid_uuid(&engagement_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if !matches!(
        membership_role(identity, &tenant_id),
        Some("tenant_administrator" | "engagement_manager" | "assessor")
    ) {
        return StatusCode::FORBIDDEN.into_response();
    }
    submit_control_assessment_form(request, &tenant_id, &engagement_id, None, "create", state).await
}

async fn update_tenant_control_assessment(
    Path((tenant_id, engagement_id, assessment_id)): Path<(String, String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    if !bff::valid_uuid(&tenant_id)
        || !bff::valid_uuid(&engagement_id)
        || !bff::valid_uuid(&assessment_id)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if !matches!(
        membership_role(identity, &tenant_id),
        Some("tenant_administrator" | "engagement_manager" | "assessor")
    ) {
        return StatusCode::FORBIDDEN.into_response();
    }
    submit_control_assessment_form(
        request,
        &tenant_id,
        &engagement_id,
        Some(&assessment_id),
        "update",
        state,
    )
    .await
}

async fn review_tenant_control_assessment(
    Path((tenant_id, engagement_id, assessment_id)): Path<(String, String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    if !bff::valid_uuid(&tenant_id)
        || !bff::valid_uuid(&engagement_id)
        || !bff::valid_uuid(&assessment_id)
    {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if !matches!(
        membership_role(identity, &tenant_id),
        Some("tenant_administrator" | "reviewer")
    ) {
        return StatusCode::FORBIDDEN.into_response();
    }
    submit_control_assessment_form(
        request,
        &tenant_id,
        &engagement_id,
        Some(&assessment_id),
        "review",
        state,
    )
    .await
}

type EvidenceCreateForm = (String, String, String, String, i64, String);

fn parse_evidence_create_form(form: &str) -> Result<EvidenceCreateForm, StatusCode> {
    let (mut csrf, mut evidence_type, mut filename, mut media_type, mut byte_size, mut sensitivity) =
        (None, None, None, None, None, None);
    for (key, value) in url::form_urlencoded::parse(form.as_bytes()) {
        let target = match key.as_ref() {
            "csrf_token" => &mut csrf,
            "evidence_type" => &mut evidence_type,
            "filename" => &mut filename,
            "media_type" => &mut media_type,
            "byte_size" => &mut byte_size,
            "sensitivity" => &mut sensitivity,
            _ => return Err(StatusCode::FORBIDDEN),
        };
        if target.replace(value.into_owned()).is_some() {
            return Err(StatusCode::FORBIDDEN);
        }
    }
    let (
        Some(csrf),
        Some(evidence_type),
        Some(filename),
        Some(media_type),
        Some(byte_size),
        Some(sensitivity),
    ) = (
        csrf,
        evidence_type,
        filename,
        media_type,
        byte_size,
        sensitivity,
    )
    else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let byte_size = byte_size
        .parse::<i64>()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    if !(1..=25_000_000).contains(&byte_size)
        || !matches!(
            evidence_type.as_str(),
            "configuration"
                | "screenshot"
                | "log_export"
                | "policy_document"
                | "interview_note"
                | "other"
        )
        || !matches!(
            media_type.as_str(),
            "application/pdf"
                | "text/plain"
                | "text/csv"
                | "application/json"
                | "image/png"
                | "image/jpeg"
                | "image/webp"
                | "application/zip"
        )
        || !matches!(
            sensitivity.as_str(),
            "internal" | "confidential" | "restricted"
        )
        || filename.trim().is_empty()
        || filename.contains('/')
        || filename.contains('\\')
        || filename.chars().any(char::is_control)
        || filename.chars().count() > 255
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok((
        csrf,
        evidence_type,
        filename.trim().to_owned(),
        media_type,
        byte_size,
        sensitivity,
    ))
}

async fn create_tenant_evidence(
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    if !bff::valid_uuid(&tenant_id) || !bff::valid_uuid(&engagement_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if !matches!(
        membership_role(identity, &tenant_id),
        Some("tenant_administrator" | "engagement_manager" | "assessor")
    ) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let (cookie, origin, form) = match read_portal_csrf_form(request).await {
        Ok(values) => values,
        Err(status) => return status.into_response(),
    };
    let (csrf, evidence_type, filename, media_type, byte_size, sensitivity) =
        match parse_evidence_create_form(&form) {
            Ok(values) => values,
            Err(status) => return status.into_response(),
        };
    if !global_line_assessment_portal::session_tokens::csrf_token_matches(&[csrf.as_str()], &cookie)
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let payload = serde_json::json!({
        "evidenceType": evidence_type,
        "filename": filename,
        "mediaType": media_type,
        "byteSize": byte_size,
        "sensitivity": sensitivity
    });
    let upstream = match axum::http::Request::builder()
        .method("POST")
        .uri(format!(
            "/api/v1/tenants/{tenant_id}/engagements/{engagement_id}/evidence"
        ))
        .header(COOKIE, &cookie)
        .header(ORIGIN, &origin)
        .header(
            global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME,
            csrf,
        )
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(payload.to_string()))
    {
        Ok(request) => request,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let response = bff::proxy(upstream, state).await;
    if response.status().is_success() {
        Redirect::to(&format!(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/evidence"
        ))
        .into_response()
    } else {
        response
    }
}

async fn tenant_evidence(
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    State(state): State<bff::BffState>,
    request: axum::extract::Request,
) -> Response {
    let mut cookies = request.headers().get_all(COOKIE).iter();
    let Some(cookie) = cookies.next() else {
        return Redirect::to("/auth/entra/start").into_response();
    };
    if cookies.next().is_some() {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if !bff::valid_uuid(&tenant_id) || !bff::valid_uuid(&engagement_id) {
        return StatusCode::BAD_REQUEST.into_response();
    }
    let Some(identity) = request.extensions().get::<serde_json::Value>().cloned() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    let membership = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .and_then(|memberships| {
            memberships.iter().find(|membership| {
                membership
                    .get("tenantId")
                    .and_then(serde_json::Value::as_str)
                    == Some(tenant_id.as_str())
            })
        });
    let Some(membership) = membership else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if membership.get("role").and_then(serde_json::Value::as_str) == Some("client_viewer") {
        return StatusCode::FORBIDDEN.into_response();
    }
    let csrf_token = cookie
        .to_str()
        .ok()
        .and_then(global_line_assessment_portal::session_tokens::csrf_token_from_cookie_header);
    let payload = match state
        .portal_evidence(cookie, &tenant_id, &engagement_id)
        .await
    {
        Ok(payload) => payload,
        Err(()) => {
            return (
                StatusCode::BAD_GATEWAY,
                Html(render_tenant_workspace_document(
                    &identity,
                    &format!("/portal/tenants/{tenant_id}/engagements"),
                    render_evidence(&identity, &tenant_id, &engagement_id, None, csrf_token),
                )),
            )
                .into_response();
        }
    };
    Html(render_tenant_workspace_document(
        &identity,
        &format!("/portal/tenants/{tenant_id}/engagements"),
        render_evidence(
            &identity,
            &tenant_id,
            &engagement_id,
            Some(&payload),
            csrf_token,
        ),
    ))
    .into_response()
}

fn render_evidence(
    identity: &serde_json::Value,
    tenant_id: &str,
    engagement_id: &str,
    payload: Option<&serde_json::Value>,
    csrf_token: Option<&str>,
) -> String {
    let tenant_name = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .and_then(|memberships| {
            memberships.iter().find(|membership| {
                membership
                    .get("tenantId")
                    .and_then(serde_json::Value::as_str)
                    == Some(tenant_id)
            })
        })
        .and_then(|membership| membership.get("tenantName"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("سازمان");
    let can_create = matches!(
        membership_role(identity, tenant_id),
        Some("tenant_administrator" | "engagement_manager" | "assessor")
    );
    let create_form = match (can_create, csrf_token) {
        (true, Some(token)) => format!(
            "<section class=\"panel\"><h2>ثبت مشخصات مدرک</h2><p>این فرم فقط فراداده را ثبت می‌کند؛ فایل تا راه‌اندازی ذخیره‌سازی خصوصی و اسکن بدافزار بارگذاری نمی‌شود.</p><form method=\"post\" action=\"/portal/tenants/{}/{}/evidence\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><label>نوع مدرک<select name=\"evidence_type\"><option value=\"configuration\">پیکربندی</option><option value=\"screenshot\">تصویر</option><option value=\"log_export\">خروجی لاگ</option><option value=\"policy_document\">سند سیاست</option><option value=\"interview_note\">یادداشت مصاحبه</option><option value=\"other\">سایر</option></select></label><label>نام فایل<input name=\"filename\" maxlength=\"255\" required></label><label>نوع محتوا<select name=\"media_type\"><option>application/pdf</option><option>text/plain</option><option>text/csv</option><option>application/json</option><option>image/png</option><option>image/jpeg</option><option>image/webp</option><option>application/zip</option></select></label><label>اندازه به بایت<input name=\"byte_size\" type=\"number\" min=\"1\" max=\"25000000\" required></label><label>حساسیت<select name=\"sensitivity\"><option>internal</option><option selected>confidential</option><option>restricted</option></select></label><button type=\"submit\">ثبت فراداده</button></form></section>",
            escape_html(tenant_id),
            escape_html(engagement_id),
            escape_html(token)
        ),
        _ => String::new(),
    };
    let content = match payload.and_then(|value| value.get("items")).and_then(serde_json::Value::as_array) {
        Some(items) if items.is_empty() => "<p>برای این ارزیابی مدرکی ثبت نشده است.</p>".to_owned(),
        Some(items) => items.iter().map(|item| {
            let field = |key: &str, fallback: &str| -> String {
                item.get(key).and_then(serde_json::Value::as_str).unwrap_or(fallback).to_owned()
            };
            let size = item.get("byte_size").and_then(serde_json::Value::as_i64)
                .map(|value| format!("{value} بایت"))
                .unwrap_or_else(|| "نامشخص".to_owned());
            format!(
                "<li><h3>{}</h3><span>نوع: {}</span><span>حساسیت: {}</span><span>حجم: {}</span><span>وضعیت بارگذاری: {}</span><span>اسکن: {}</span><span>تأیید: {}</span></li>",
                escape_html(&field("original_filename", "بدون نام")),
                escape_html(&field("evidence_type", "نامشخص")),
                escape_html(&field("sensitivity", "نامشخص")),
                escape_html(&size),
                escape_html(&field("upload_status", "نامشخص")),
                escape_html(&field("scan_status", "نامشخص")),
                escape_html(&field("verification_status", "نامشخص")),
            )
        }).collect::<Vec<_>>().join("\n"),
        None => "<p>دریافت فهرست مدارک ممکن نشد؛ اتصال سرویس را بررسی کنید.</p>".to_owned(),
    };
    format!(
        "<!doctype html><html lang=\"fa\" dir=\"rtl\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>مدارک شواهد | Global Line</title><link rel=\"stylesheet\" href=\"/assets/app.css\"></head><body><main class=\"main\" id=\"main-content\"><a href=\"/portal/tenants/{}/engagements\">بازگشت به ارزیابی‌ها</a><section class=\"hero\"><h1>مدارک و شواهد امنیتی</h1><p>سازمان: {}</p><p>شناسه ارزیابی: {}</p></section>{}<section class=\"panel\"><h2>فهرست مدارک ثبت‌شده</h2><ul>{}</ul><p>فایل‌ها و کلیدهای ذخیره‌سازی خصوصی از این صفحه ارائه نمی‌شوند.</p></section></main></body></html>",
        escape_html(tenant_id),
        escape_html(tenant_name),
        escape_html(engagement_id),
        create_form,
        content
    )
}

struct ControlRenderData<'a> {
    payload: Option<&'a serde_json::Value>,
    definitions: Option<&'a serde_json::Value>,
    reviewers: Option<&'a serde_json::Value>,
}

fn render_controls(
    identity: &serde_json::Value,
    tenant_id: &str,
    engagement_id: &str,
    data: ControlRenderData<'_>,
    csrf_token: Option<&str>,
    role: &str,
) -> String {
    let ControlRenderData {
        payload,
        definitions,
        reviewers,
    } = data;
    let tenant_name = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .and_then(|items| {
            items.iter().find(|item| {
                item.get("tenantId").and_then(serde_json::Value::as_str) == Some(tenant_id)
            })
        })
        .and_then(|item| item.get("tenantName"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("سازمان");
    let can_assess = matches!(
        role,
        "tenant_administrator" | "engagement_manager" | "assessor"
    );
    let can_review = matches!(role, "tenant_administrator" | "reviewer");
    let csrf = csrf_token.map(escape_html).unwrap_or_default();
    let content = match payload.and_then(|v| v.get("items")).and_then(serde_json::Value::as_array) {
        Some(items) if items.is_empty() => "<p>برای این ارزیابی کنترل ثبت نشده است.</p>".to_owned(),
        Some(items) => items.iter().map(|item| {
            let field = |key: &str| item.get(key).and_then(serde_json::Value::as_str).unwrap_or("—").to_owned();
            let id = field("id");
            let maturity = item.get("maturity_level").and_then(serde_json::Value::as_i64).map(|v| v.to_string()).unwrap_or_else(|| "ثبت نشده".to_owned());
            let mut html = format!("<li><h3>{} — {}</h3><p>چارچوب: {} / {}</p><p>بلوغ: {} | وضعیت: {} | بازبینی: {}</p><p>ارزیاب: {}</p><p>یادداشت: {}</p>",
                escape_html(&field("control_code")), escape_html(&field("title")),
                escape_html(&field("framework")), escape_html(&field("framework_version")),
                escape_html(&maturity), escape_html(&field("status")), escape_html(&field("review_status")),
                escape_html(&field("assessor_user_id")), escape_html(&field("notes")));
            if can_assess {
                html.push_str(&format!("<form method=\"post\" action=\"/portal/tenants/{}/engagements/{}/controls/{}\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><label>سطح بلوغ<input type=\"number\" min=\"0\" max=\"5\" name=\"maturity_level\"></label><label>وضعیت<select name=\"status\"><option value=\"\">بدون تغییر</option><option value=\"not_assessed\">ارزیابی‌نشده</option><option value=\"in_progress\">در حال اجرا</option><option value=\"needs_improvement\">نیازمند بهبود</option><option value=\"meets_expectation\">مطابق انتظار</option><option value=\"out_of_scope\">خارج از دامنه</option></select></label><label>یادداشت<textarea name=\"notes\" maxlength=\"5000\"></textarea></label><button type=\"submit\">به‌روزرسانی ارزیابی</button></form>", escape_html(tenant_id), escape_html(engagement_id), escape_html(&id), csrf));
            }
            if can_review {
                html.push_str(&format!("<form method=\"post\" action=\"/portal/tenants/{}/engagements/{}/controls/{}/review\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><label>تصمیم بازبینی<select name=\"decision\"><option value=\"accepted\">تأیید</option><option value=\"rejected\">رد</option></select></label><label>یادداشت بازبینی<textarea name=\"review_notes\" maxlength=\"5000\"></textarea></label><button type=\"submit\">ثبت تصمیم بازبینی</button></form>", escape_html(tenant_id), escape_html(engagement_id), escape_html(&id), csrf));
            }
            html.push_str("</li>"); html
        }).collect::<Vec<_>>().join("\n"),
        None => "<p>دریافت کنترل‌ها ممکن نشد؛ دسترسی یا اتصال سرویس را بررسی کنید.</p>".to_owned(),
    };
    let definition_options = definitions
        .and_then(|value| value.get("items"))
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    let id = item
                        .get("id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    let framework = item
                        .get("framework")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    let version = item
                        .get("framework_version")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    let code = item
                        .get("control_code")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    let title = item
                        .get("title")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    format!(
                        "<option value=\"{}\">{} · {} {} · {}</option>",
                        escape_html(id),
                        escape_html(framework),
                        escape_html(version),
                        escape_html(code),
                        escape_html(title)
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    let reviewer_options = reviewers
        .and_then(|value| value.get("items"))
        .and_then(serde_json::Value::as_array)
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    let user_id = item
                        .get("user_id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    let display_name = item
                        .get("display_name")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    let email = item
                        .get("email")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or_default();
                    let label = if email.is_empty() {
                        display_name.to_owned()
                    } else {
                        format!("{display_name} · {email}")
                    };
                    format!(
                        "<option value=\"{}\">{}</option>",
                        escape_html(user_id),
                        escape_html(&label)
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        })
        .unwrap_or_default();
    let reviewer_select = if reviewer_options.is_empty() {
        "<p role=\"status\">بازبین فعال تخصیص‌یافته برای این ارزیابی پیدا نشد؛ ثبت ارزیابی جدید غیرفعال است.</p>".to_owned()
    } else {
        format!(
            "<label>بازبین تخصیص‌یافته<select name=\"assigned_reviewer_user_id\" required><option value=\"\">انتخاب بازبین</option>{}</select></label>",
            reviewer_options
        )
    };
    let definition_select = if definition_options.is_empty() {
        "<p role=\"status\">فهرست تعریف‌های کنترل در دسترس نیست؛ ثبت ارزیابی جدید موقتاً غیرفعال است.</p>".to_owned()
    } else {
        format!(
            "<label>تعریف کنترل<select name=\"control_definition_id\" required><option value=\"\">انتخاب کنید</option>{}</select></label>",
            definition_options
        )
    };
    let create_form = if can_assess && csrf_token.is_some() {
        if definition_options.is_empty() || reviewer_options.is_empty() {
            let reason = if definition_options.is_empty() {
                "فهرست تعریف‌های کنترل در دسترس نیست؛ ثبت ارزیابی جدید موقتاً غیرفعال است."
            } else {
                "بازبین فعال تخصیص‌یافته برای این ارزیابی پیدا نشد؛ ثبت ارزیابی جدید غیرفعال است."
            };
            format!(
                "<section class=\"panel\"><p role=\"status\">{}</p></section>",
                reason
            )
        } else {
            format!(
                "<section class=\"panel\"><h2>ثبت ارزیابی کنترل جدید</h2><form method=\"post\" action=\"/portal/tenants/{}/engagements/{}/controls\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\">{}{}<label>شناسه مورد دامنه (اختیاری)<input name=\"scope_item_id\"></label><label>سطح بلوغ (۰ تا ۵)<input type=\"number\" min=\"0\" max=\"5\" name=\"maturity_level\"></label><label>وضعیت<select name=\"status\"><option value=\"in_progress\">در حال اجرا</option><option value=\"not_assessed\">ارزیابی‌نشده</option><option value=\"needs_improvement\">نیازمند بهبود</option><option value=\"meets_expectation\">مطابق انتظار</option><option value=\"out_of_scope\">خارج از دامنه</option></select></label><label>یادداشت<textarea name=\"notes\" maxlength=\"5000\"></textarea></label><button type=\"submit\">ثبت ارزیابی</button></form></section>",
                escape_html(tenant_id),
                escape_html(engagement_id),
                csrf,
                definition_select,
                reviewer_select
            )
        }
    } else {
        String::new()
    };
    format!(
        "<!doctype html><html lang=\"fa\" dir=\"rtl\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>کنترل‌های امنیتی | Global Line</title><link rel=\"stylesheet\" href=\"/assets/app.css\"></head><body><main class=\"main\" id=\"main-content\"><a href=\"/portal/tenants/{}/engagements\">بازگشت به ارزیابی‌ها</a><section class=\"hero\"><h1>ارزیابی کنترل‌های امنیتی</h1><p>سازمان: {}</p><p>شناسه ارزیابی: {}</p></section><section class=\"panel\"><h2>کنترل‌های ثبت‌شده</h2><ul>{}</ul></section>{}</main></body></html>",
        escape_html(tenant_id),
        escape_html(tenant_name),
        escape_html(engagement_id),
        content,
        create_form
    )
}

fn render_findings(
    identity: &serde_json::Value,
    tenant_id: &str,
    engagement_id: &str,
    payload: Option<&serde_json::Value>,
    csrf_token: Option<&str>,
) -> String {
    let tenant_name = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .and_then(|memberships| {
            memberships.iter().find(|membership| {
                membership
                    .get("tenantId")
                    .and_then(serde_json::Value::as_str)
                    == Some(tenant_id)
            })
        })
        .and_then(|membership| membership.get("tenantName"))
        .and_then(serde_json::Value::as_str)
        .unwrap_or("سازمان");
    let content = match payload
        .and_then(|value| value.get("items"))
        .and_then(serde_json::Value::as_array)
    {
        Some(items) if items.is_empty() => {
            "<p>برای این ارزیابی یافته‌ای ثبت نشده است.</p>".to_owned()
        }
        Some(items) => items
            .iter()
            .map(|item| {
                let field = |key: &str, fallback: &str| -> String {
                    item.get(key)
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(fallback)
                        .to_owned()
                };
                let finding_id = item.get("id").and_then(serde_json::Value::as_str).unwrap_or_default();
                format!(
                    "<li><h3>{}</h3><p>{}</p><span>شدت: {}</span><span>وضعیت: {}</span><span>احتمال: {}</span><span>اثر: {}</span><a href=\"/portal/tenants/{}/findings/{}/remediation-actions\">مشاهده اقدامات اصلاحی</a></li>",
                    escape_html(&field("title", "یافته")),
                    escape_html(&field("description", "—")),
                    escape_html(&field("severity", "نامشخص")),
                    escape_html(&field("status", "نامشخص")),
                    item.get("likelihood").and_then(serde_json::Value::as_i64).map(|v| v.to_string()).unwrap_or_else(|| "—".to_owned()),
                    item.get("impact").and_then(serde_json::Value::as_i64).map(|v| v.to_string()).unwrap_or_else(|| "—".to_owned()),
                    escape_html(tenant_id),
                    escape_html(finding_id)
                )
            })
            .collect::<Vec<_>>()
            .join("\n"),
        None => {
            "<p>دریافت یافته‌ها ممکن نشد؛ سطح دسترسی یا اتصال سرویس را بررسی کنید.</p>"
                .to_owned()
        }
    };
    let create_form = if let Some(token) = csrf_token {
        format!(
            "<section class=\"panel\"><h2>ثبت یافته جدید</h2><form method=\"post\" action=\"/portal/tenants/{}/{}/findings\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><label>عنوان یافته<input name=\"title\" minlength=\"3\" maxlength=\"200\" required></label><label>شرح یافته<textarea name=\"description\" minlength=\"10\" maxlength=\"10000\" required></textarea></label><label>شدت<select name=\"severity\" required><option value=\"low\">کم</option><option value=\"moderate\">متوسط</option><option value=\"high\" selected>زیاد</option><option value=\"critical\">بحرانی</option><option value=\"informational\">اطلاعاتی</option></select></label><label>احتمال (۱ تا ۵)<input type=\"number\" name=\"likelihood\" min=\"1\" max=\"5\"></label><label>اثر (۱ تا ۵)<input type=\"number\" name=\"impact\" min=\"1\" max=\"5\"></label><button type=\"submit\">ثبت یافته</button></form></section>",
            escape_html(tenant_id),
            escape_html(engagement_id),
            escape_html(token)
        )
    } else {
        String::new()
    };
    format!(
        "<!doctype html><html lang=\"fa\" dir=\"rtl\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"><title>یافته‌های امنیتی | Global Line</title><link rel=\"stylesheet\" href=\"/assets/app.css\"></head><body><main class=\"main\" id=\"main-content\"><a href=\"/portal/tenants/{}/engagements\">بازگشت به ارزیابی‌ها</a><section class=\"hero\"><h1>یافته‌های امنیتی</h1><p>سازمان: {}</p><p>شناسه ارزیابی: {}</p></section>{}<section class=\"panel\"><h2>یافته‌های ارزیابی</h2><ul>{}</ul></section></main></body></html>",
        escape_html(tenant_id),
        escape_html(tenant_name),
        escape_html(engagement_id),
        create_form,
        content
    )
}

async fn home(request: axum::extract::Request) -> Response {
    authenticated_page("overview", request).await
}
async fn section(Path(section): Path<String>, request: axum::extract::Request) -> Response {
    if SECTIONS.iter().any(|(key, _, _)| *key == section) {
        authenticated_page(&section, request).await
    } else {
        (StatusCode::NOT_FOUND, Html(render_page("overview", None))).into_response()
    }
}
fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}
fn identity_summary(identity: Option<&serde_json::Value>) -> String {
    let Some(identity) = identity else {
        return "<p>برای نمایش هویت سازمانی، نشست معتبر لازم است.</p>".to_owned();
    };
    let user = identity.get("user").expect("validated identity user");
    let display_name = user
        .get("displayName")
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.trim().is_empty())
        .or_else(|| user.get("email").and_then(serde_json::Value::as_str))
        .unwrap_or("کاربر سازمانی");
    let email = user
        .get("email")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("ایمیل ثبت نشده");
    let memberships = identity
        .get("memberships")
        .and_then(serde_json::Value::as_array)
        .expect("validated identity memberships");
    let rows = memberships
        .iter()
        .map(|membership| {
            let tenant = membership
                .get("tenantName")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("سازمان بدون نام");
            let role = membership
                .get("role")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("نقش نامشخص");
            let tenant_id = membership
                .get("tenantId")
                .and_then(serde_json::Value::as_str)
                .filter(|value| bff::valid_uuid(value))
                .unwrap_or("");
            let members_link = if role == "tenant_administrator" && !tenant_id.is_empty() {
                format!("<a href=\"/portal/tenants/{}/members\">مدیریت اعضای سازمان</a>", escape_html(tenant_id))
            } else {
                String::new()
            };
            let audit_link = if matches!(role, "tenant_administrator" | "reviewer") && !tenant_id.is_empty() {
                format!("<a href=\"/portal/tenants/{}/audit\">مشاهده رویدادهای حسابرسی</a>", escape_html(tenant_id))
            } else {
                String::new()
            };
            format!(
                "<li><strong>{}</strong><span>{}</span><a href=\"/portal/tenants/{}/engagements\">مشاهده ارزیابی‌ها</a>{}{}</li>",
                escape_html(tenant),
                escape_html(role),
                escape_html(tenant_id),
                members_link,
                audit_link
            )
        })
        .collect::<Vec<_>>()
        .join("\n");
    let membership_content = if rows.is_empty() {
        "<li>عضویت فعال سازمانی ثبت نشده است.</li>".to_owned()
    } else {
        rows
    };
    format!(
        "<section class=\"panel identity-panel\"><h2>هویت سازمانی</h2><p><strong>{}</strong> · {}</p><h3>عضویت‌های فعال</h3><ul>{}</ul></section>",
        escape_html(display_name),
        escape_html(email),
        membership_content
    )
}
fn render_page(active: &str, identity: Option<&serde_json::Value>) -> String {
    render_page_with_csrf(active, identity, None)
}

fn render_workspace_navigation(identity: Option<&serde_json::Value>, active: &str) -> String {
    let overview_class = if active == "overview" {
        "nav active"
    } else {
        "nav"
    };
    let overview_current = if active == "overview" {
        " aria-current=\"page\""
    } else {
        ""
    };
    let mut links = vec![format!(
        "<a class=\"{overview_class}\" href=\"/\"{overview_current}>نمای کلی</a>"
    )];

    if active != "overview"
        && let Some((key, label, _)) = SECTIONS.iter().find(|(key, _, _)| *key == active)
    {
        links.push(format!(
            "<a class=\"nav active\" href=\"/portal/{key}\" aria-current=\"page\">{}</a>",
            escape_html(label)
        ));
    }

    if let Some(memberships) = identity
        .and_then(|value| value.get("memberships"))
        .and_then(serde_json::Value::as_array)
    {
        for membership in memberships {
            let Some(tenant_id) = membership
                .get("tenantId")
                .and_then(serde_json::Value::as_str)
                .filter(|value| bff::valid_uuid(value))
            else {
                continue;
            };
            let tenant_name = membership
                .get("tenantName")
                .and_then(serde_json::Value::as_str)
                .filter(|value| !value.trim().is_empty())
                .unwrap_or("سازمان");
            let tenant_label = escape_html(tenant_name);
            let engagement_path = format!("/portal/tenants/{tenant_id}/engagements");
            let engagement_active = if active == engagement_path {
                "nav active"
            } else {
                "nav"
            };
            let engagement_current = if active == engagement_path {
                " aria-current=\"page\""
            } else {
                ""
            };
            links.push(format!(
                "<a class=\"{engagement_active}\" href=\"{}\"{engagement_current}>ارزیابی‌ها · {}</a>",
                escape_html(&engagement_path),
                tenant_label
            ));
            let role = membership
                .get("role")
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default();
            if role == "tenant_administrator" {
                let members_path = format!("/portal/tenants/{tenant_id}/members");
                let members_active = if active == members_path {
                    "nav active"
                } else {
                    "nav"
                };
                let members_current = if active == members_path {
                    " aria-current=\"page\""
                } else {
                    ""
                };
                links.push(format!(
                    "<a class=\"{members_active}\" href=\"{}\"{members_current}>اعضای سازمان · {}</a>",
                    escape_html(&members_path),
                    tenant_label
                ));
            }
            if matches!(role, "tenant_administrator" | "reviewer") {
                let audit_path = format!("/portal/tenants/{tenant_id}/audit");
                let audit_active = if active == audit_path {
                    "nav active"
                } else {
                    "nav"
                };
                let audit_current = if active == audit_path {
                    " aria-current=\"page\""
                } else {
                    ""
                };
                links.push(format!(
                    "<a class=\"{audit_active}\" href=\"{}\"{audit_current}>حسابرسی · {}</a>",
                    escape_html(&audit_path),
                    tenant_label
                ));
            }
        }
    }

    links.join("\n")
}

fn render_tenant_workspace_document(
    identity: &serde_json::Value,
    active_path: &str,
    mut document: String,
) -> String {
    let navigation = render_workspace_navigation(Some(identity), active_path);
    let sidebar = format!(
        "<a class=\"skip-link\" href=\"#main-content\">رفتن به محتوای اصلی</a><div class=\"shell\"><aside class=\"sidebar\"><a class=\"brand\" href=\"/\"><span class=\"brand-mark\">GL</span><span><b>GLOBAL LINE</b><small>RUST ENTERPRISE PORTAL</small></span></a><nav aria-label=\"ناوبری اصلی\">{navigation}</nav><div class=\"side-bottom\"><span class=\"status-dot\"></span>سرویس Rust فعال</div></aside>"
    );
    if let Some(body) = document.find("<body>") {
        document.insert_str(body + "<body>".len(), &sidebar);
    } else {
        return document;
    }
    if let Some(body_end) = document.rfind("</body>") {
        document.insert_str(body_end, "</div>");
    }
    document
}

fn render_page_with_csrf(
    active: &str,
    identity: Option<&serde_json::Value>,
    csrf_token: Option<&str>,
) -> String {
    let current = SECTIONS
        .iter()
        .find(|(key, _, _)| *key == active)
        .unwrap_or(&SECTIONS[0]);
    let navigation = render_workspace_navigation(identity, active);
    let notice = if active == "overview" {
        "اتصال انتقالی ورود Entra و درخواست‌های API از طریق BFF سمت سرور Rust پیاده‌سازی شده است؛ جریان کامل کاربری، صفحات داده‌محور سازمانی و اعتبارسنجی Staging هنوز تکمیل نشده‌اند."
    } else {
        "این بخش فعلاً پوستهٔ نمایشی است. انتقال امن درخواست‌ها به API از طریق BFF فراهم شده، اما اتصال این صفحه به داده‌های واقعی، مجوزهای سازمانی و گردش‌کارهای کامل هنوز باید تکمیل و آزموده شود."
    };
    let identity_panel = identity_summary(identity);
    let logout_form = csrf_token
        .map(|token| {
            format!(
                "<form method=\"post\" action=\"/auth/logout\"><input type=\"hidden\" name=\"csrf_token\" value=\"{}\"><button type=\"submit\">خروج امن</button></form>",
                escape_html(token)
            )
        })
        .unwrap_or_default();
    format!(
        r##"<!doctype html>
<html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="theme-color" content="#101d35"><title>Global Line | {}</title><link rel="stylesheet" href="/assets/app.css"></head>
<body><a class="skip-link" href="#main-content">رفتن به محتوای اصلی</a><div class="shell"><aside class="sidebar"><a class="brand" href="/"><span class="brand-mark">GL</span><span><b>GLOBAL LINE</b><small>RUST ENTERPRISE PORTAL</small></span></a><nav aria-label="ناوبری اصلی">{navigation}</nav><div class="side-bottom"><span class="status-dot"></span>سرویس Rust فعال</div></aside>
<main class="main" id="main-content" tabindex="-1"><header class="topbar"><div><div class="eyebrow">GLOBAL LINE LTD · RUST / AXUM</div><h1>{}</h1></div><a class="tag" href="/auth/entra/start">ورود سازمانی با Microsoft Entra ID</a></header>
<section class="hero"><span class="hero-kicker">ENTERPRISE SECURITY GOVERNANCE</span><h2>{}</h2><p>{}</p></section>
{identity_panel}{logout_form}<section class="panel"><h2>وضعیت مهاجرت</h2><p>{}</p><ul><li>رندر صفحات در سمت سرور با Rust و Axum</li><li>بدون Node.js، npm، Vite یا JavaScript در مرورگر</li><li>BFF سمت سرور مسیرهای ورود Entra و API را به API Rust متصل می‌کند؛ تکمیل گردش‌کارهای سازمانی و آزمون Staging باقی مانده است</li><li>تا تأیید برابری قابلیت‌ها، نسخهٔ فعلی حذف یا جایگزین نمی‌شود</li></ul></section><footer>© 2026 Global Line LTD · Enterprise Security Assessment Platform</footer></main></div></body></html>"##,
        escape_html(current.1),
        escape_html(current.1),
        escape_html(current.2),
        escape_html(current.2),
        escape_html(notice)
    )
}
fn bff_routes(state: bff::BffState) -> Router {
    Router::new()
        .route("/auth/entra/start", get(bff::entra_start))
        .route("/auth/entra/callback", get(bff::entra_callback))
        .route("/auth/entra/logout", post(bff::entra_logout))
        .route("/api/v1/{*path}", any(bff::api_request))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            std::time::Duration::from_secs(15),
        ))
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        .layer(middleware::from_fn(security_headers))
        .with_state(state)
}
fn build_app(session_state: bff::BffState) -> Router {
    Router::new()
        .route("/", get(home))
        .route("/portal/{section}", get(section))
        .route(
            "/portal/tenants/{tenant_id}/engagements",
            get(tenant_engagements).post(create_tenant_engagement),
        )
        .route(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/status",
            post(transition_tenant_engagement),
        )
        .route(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/assignments",
            get(tenant_assignments).post(create_tenant_assignment),
        )
        .route(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/assignments/{assignment_id}/revoke",
            post(revoke_tenant_assignment),
        )
        .route(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/reports",
            get(tenant_reports).post(create_tenant_report),
        )
        .route(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/reports/{report_id}/{action}",
            post(transition_tenant_report),
        )
        .route(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/findings",
            get(tenant_findings).post(create_tenant_finding),
        )
        .route(
            "/portal/tenants/{tenant_id}/findings/{finding_id}/remediation-actions",
            get(tenant_remediation_actions).post(create_tenant_remediation_action),
        )
        .route(
            "/portal/tenants/{tenant_id}/findings/{finding_id}/remediation-actions/{action_id}",
            post(update_tenant_remediation_action),
        )
        .route(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/controls",
            get(tenant_controls).post(create_tenant_control_assessment),
        )
        .route(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/controls/{assessment_id}",
            post(update_tenant_control_assessment),
        )
        .route(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/controls/{assessment_id}/review",
            post(review_tenant_control_assessment),
        )
        .route(
            "/portal/tenants/{tenant_id}/engagements/{engagement_id}/evidence",
            get(tenant_evidence).post(create_tenant_evidence),
        )
        .route("/portal/tenants/{tenant_id}/members", get(tenant_members))
        .route(
            "/portal/tenants/{tenant_id}/members/{membership_id}",
            post(update_tenant_member),
        )
        .route("/portal/tenants/{tenant_id}/audit", get(tenant_audit))
        .route_layer(middleware::from_fn_with_state(
            session_state.clone(),
            require_portal_session,
        ))
        // Logout validates the session and CSRF at the API, allowing expired
        // sessions to receive the API's explicit 401 and cookie-clearing response.
        .route("/auth/logout", post(portal_logout))
        .route("/assets/app.css", get(stylesheet))
        .route("/health/live", get(live))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            std::time::Duration::from_secs(15),
        ))
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        // Avoid logging authentication callback query strings (code/state).
        .layer(middleware::from_fn(security_headers))
        .with_state(session_state)
}

async fn shutdown_signal() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        let mut signal = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler");
        let _ = signal.recv().await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = interrupt => {},
        _ = terminate => {},
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();
    let config = config::PortalConfig::from_env()?;
    let listener = TcpListener::bind((config.bind_address, config.port)).await?;
    let api_base_url = config
        .api_base_url
        .ok_or("PORTAL_API_BASE_URL is required to enable the API BFF")?;
    let bff_state = bff::BffState::new(api_base_url)?;
    let app = build_app(bff_state.clone()).merge(bff_routes(bff_state));
    tracing::info!(bind_address = %config.bind_address, port = config.port, "Rust portal listening");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assignment_create_and_revoke_form_parsers_reject_ambiguous_input() {
        let valid = "csrf_token=token&membership_id=33333333-3333-4333-8333-333333333333&assignment_role=assessor";
        assert_eq!(
            parse_assignment_create_form(valid).unwrap(),
            (
                "token".to_owned(),
                "33333333-3333-4333-8333-333333333333".to_owned(),
                "assessor".to_owned()
            )
        );
        for invalid in [
            "csrf_token=a&csrf_token=b&membership_id=33333333-3333-4333-8333-333333333333&assignment_role=assessor",
            "csrf_token=a&membership_id=bad&assignment_role=assessor",
            "csrf_token=a&membership_id=33333333-3333-4333-8333-333333333333&assignment_role=tenant_administrator",
            "csrf_token=a&membership_id=33333333-3333-4333-8333-333333333333&assignment_role=assessor&extra=1",
        ] {
            assert!(parse_assignment_create_form(invalid).is_err(), "{invalid}");
        }
        assert_eq!(
            parse_assignment_revoke_form("csrf_token=token").unwrap(),
            "token"
        );
        assert!(parse_assignment_revoke_form("csrf_token=a&csrf_token=b").is_err());
        assert!(parse_assignment_revoke_form("csrf_token=a&unexpected=1").is_err());
    }

    #[test]
    fn assignment_page_limits_engagement_manager_grants_and_escapes_member_fields() {
        let tenant_id = "22222222-2222-4222-8222-222222222222";
        let engagement_id = "33333333-3333-4333-8333-333333333333";
        let identity = serde_json::json!({
            "memberships": [{
                "tenantId": tenant_id,
                "tenantName": "Example",
                "role": "engagement_manager"
            }]
        });
        let payload = serde_json::json!({
            "items": [{
                "id": "44444444-4444-4444-8444-444444444444",
                "membership_id": "55555555-5555-4555-8555-555555555555",
                "user_id": "66666666-6666-4666-8666-666666666666",
                "email": "member@example.test",
                "display_name": "<script>alert(1)</script>",
                "assignment_role": "assessor",
                "status": "active",
                "assigned_at": "2026-12-28T12:30:45.123456Z",
                "revoked_at": null
            }]
        });
        let html = render_assignments(
            &identity,
            tenant_id,
            engagement_id,
            Some(&payload),
            Some("csrf-token"),
            Some("engagement_manager"),
            None,
        );
        assert!(html.contains("name=\"membership_id\""));
        assert!(html.contains("value=\"assessor\""));
        assert!(html.contains("value=\"client_viewer\""));
        assert!(!html.contains("value=\"reviewer\""));
        assert!(html.contains("/assignments/44444444-4444-4444-8444-444444444444/revoke"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<script>alert(1)</script>"));
    }

    #[test]
    fn assignment_page_escapes_untrusted_member_fields() {
        let identity = serde_json::json!({
            "memberships": [{
                "tenantId": "22222222-2222-4222-8222-222222222222",
                "tenantName": "Tenant <script>alert(1)</script>",
                "role": "tenant_administrator"
            }]
        });
        let payload = serde_json::json!({
            "items": [{
                "id": "88888888-8888-4888-8888-888888888888",
                "membership_id": "77777777-7777-4777-8777-777777777777",
                "user_id": "11111111-1111-4111-8111-111111111111",
                "email": "<img src=x onerror=alert(1)>@example.test",
                "display_name": "<script>alert('xss')</script>",
                "assignment_role": "reviewer",
                "status": "active",
                "assigned_at": "2027-01-01T12:30:45.123456Z",
                "revoked_at": null
            }]
        });

        let html = render_assignments(
            &identity,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
            Some(&payload),
            Some("csrf-test-token"),
            Some("tenant_administrator"),
            None,
        );

        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("&lt;img"));
        assert!(html.contains("dir=\"rtl\""));
    }

    #[test]
    fn assignment_page_shows_safe_unavailable_state_without_member_data() {
        let identity = serde_json::json!({
            "memberships": [{
                "tenantId": "22222222-2222-4222-8222-222222222222",
                "tenantName": "Example Tenant"
            }]
        });
        let html = render_assignments(
            &identity,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
            None,
            Some("csrf-test-token"),
            Some("tenant_administrator"),
            None,
        );

        assert!(html.contains("دریافت تخصیص‌ها ممکن نشد"));
        assert!(!html.contains("reviewer@example.test"));
    }

    #[test]
    fn control_assessment_forms_reject_unknown_duplicate_and_invalid_values() {
        let valid = "csrf_token=token&control_definition_id=66666666-6666-4666-8666-666666666666&assigned_reviewer_user_id=77777777-7777-4777-8777-777777777777&maturity_level=4&status=meets_expectation&notes=Reviewed";
        let (_, create) = parse_control_form(valid, "create").expect("valid create");
        assert_eq!(
            create["control_definition_id"],
            "66666666-6666-4666-8666-666666666666"
        );
        assert_eq!(
            create["assigned_reviewer_user_id"],
            "77777777-7777-4777-8777-777777777777"
        );
        assert_eq!(create["maturity_level"], 4);
        assert_eq!(create["status"], "meets_expectation");
        assert!(parse_control_form("csrf_token=x&control_definition_id=bad&assigned_reviewer_user_id=77777777-7777-4777-8777-777777777777", "create").is_err());
        assert!(parse_control_form("csrf_token=x&control_definition_id=66666666-6666-4666-8666-666666666666&assigned_reviewer_user_id=77777777-7777-4777-8777-777777777777&unexpected=x", "create").is_err());
        assert!(parse_control_form("csrf_token=x&control_definition_id=66666666-6666-4666-8666-666666666666&control_definition_id=66666666-6666-4666-8666-666666666666&assigned_reviewer_user_id=77777777-7777-4777-8777-777777777777", "create").is_err());
        let (_, update) = parse_control_form(
            "csrf_token=x&maturity_level=5&status=&notes=Updated",
            "update",
        )
        .expect("valid update");
        assert_eq!(update["maturity_level"], 5);
        assert!(update.get("status").is_none());
        assert!(parse_control_form("csrf_token=x&maturity_level=6", "update").is_err());
        assert!(parse_control_form("csrf_token=x", "update").is_err());
        let (_, review) = parse_control_form(
            "csrf_token=x&decision=rejected&review_notes=Needs+evidence",
            "review",
        )
        .expect("valid review");
        assert_eq!(review["decision"], "rejected");
        assert_eq!(review["review_notes"], "Needs evidence");
        assert!(parse_control_form("csrf_token=x&decision=pending", "review").is_err());
        assert!(
            parse_control_form("csrf_token=x&decision=accepted&unexpected=x", "review").is_err()
        );
    }

    #[test]
    fn control_renderer_escapes_fields_and_separates_assessor_and_reviewer_forms() {
        let tenant_id = "22222222-2222-4222-8222-222222222222";
        let engagement_id = "33333333-3333-4333-8333-333333333333";
        let identity = serde_json::json!({"memberships":[{"tenantId":tenant_id,"tenantName":"<svg onload=alert(1)>","role":"assessor"}]});
        let payload = serde_json::json!({"items":[{
            "id":"55555555-5555-4555-8555-555555555555",
            "control_code":"A.5.1","title":"<script>bad()</script>","framework":"ISO",
            "framework_version":"2022","maturity_level":2,"status":"in_progress",
            "review_status":"pending","assessor_user_id":"11111111-1111-4111-8111-111111111111",
            "notes":"safe note"
        }]});
        let definitions = serde_json::json!({"items":[{"id":"66666666-6666-4666-8666-666666666666","framework":"ISO27001","framework_version":"2022","control_code":"A.5.1","title":"Security policy","description":"Policy"}]});
        let reviewers = serde_json::json!({"items":[{"user_id":"77777777-7777-4777-8777-777777777777","display_name":"Review Member","email":"reviewer@example.invalid"}]});
        let assessor = render_controls(
            &identity,
            tenant_id,
            engagement_id,
            ControlRenderData {
                payload: Some(&payload),
                definitions: Some(&definitions),
                reviewers: Some(&reviewers),
            },
            Some("csrf-token"),
            "assessor",
        );
        assert!(assessor.contains(r#"name="csrf_token""#));
        assert!(assessor.contains("به‌روزرسانی ارزیابی"));
        assert!(assessor.contains(r#"name="control_definition_id""#));
        assert!(assessor.contains("ISO27001 · 2022 A.5.1 · Security policy"));
        assert!(assessor.contains("Review Member · reviewer@example.invalid"));
        assert!(assessor.contains("77777777-7777-4777-8777-777777777777"));
        let no_reviewers = render_controls(
            &identity,
            tenant_id,
            engagement_id,
            ControlRenderData {
                payload: Some(&payload),
                definitions: Some(&definitions),
                reviewers: Some(&serde_json::json!({"items":[]})),
            },
            Some("csrf-token"),
            "assessor",
        );
        assert!(!no_reviewers.contains("ثبت ارزیابی کنترل جدید"));
        assert!(no_reviewers.contains("بازبین فعال تخصیص‌یافته"));
        assert!(assessor.contains("&lt;script&gt;bad()&lt;/script&gt;"));
        assert!(!assessor.contains("ثبت تصمیم بازبینی"));
        let reviewer = render_controls(
            &identity,
            tenant_id,
            engagement_id,
            ControlRenderData {
                payload: Some(&payload),
                definitions: Some(&definitions),
                reviewers: Some(&reviewers),
            },
            Some("csrf-token"),
            "reviewer",
        );
        assert!(reviewer.contains("ثبت تصمیم بازبینی"));
        assert!(!reviewer.contains("ثبت ارزیابی کنترل جدید"));
        let no_csrf = render_controls(
            &identity,
            tenant_id,
            engagement_id,
            ControlRenderData {
                payload: Some(&payload),
                definitions: Some(&definitions),
                reviewers: Some(&reviewers),
            },
            None,
            "assessor",
        );
        assert!(!no_csrf.contains("ثبت ارزیابی کنترل جدید"));
        let no_definitions = render_controls(
            &identity,
            tenant_id,
            engagement_id,
            ControlRenderData {
                payload: Some(&payload),
                definitions: None,
                reviewers: None,
            },
            Some("csrf-token"),
            "assessor",
        );
        assert!(!no_definitions.contains("ثبت ارزیابی کنترل جدید"));
        assert!(no_definitions.contains("فهرست تعریف‌های کنترل در دسترس نیست"));
    }

    #[test]
    fn findings_renderer_only_emits_create_form_when_authorized_csrf_is_available() {
        let identity = serde_json::json!({
            "memberships": [{
                "tenantId": "22222222-2222-4222-8222-222222222222",
                "tenantName": "Example",
                "role": "assessor"
            }]
        });
        let payload = serde_json::json!({"items":[]});
        let html = render_findings(
            &identity,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
            Some(&payload),
            Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
        );
        assert!(html.contains("name=\"csrf_token\""));
        assert!(html.contains("name=\"title\""));
        assert!(html.contains("name=\"description\""));

        let read_only = render_findings(
            &identity,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
            Some(&payload),
            None,
        );
        assert!(!read_only.contains("ثبت یافته جدید"));
    }

    #[test]
    fn finding_create_form_rejects_unknown_duplicate_and_invalid_fields() {
        let valid = "csrf_token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&title=Test+finding&description=A+valid+security+finding+description&severity=high&likelihood=3&impact=4";
        let parsed = parse_finding_create_form(valid).expect("valid finding form");
        assert_eq!(parsed.1, "Test finding");
        assert_eq!(parsed.3, "high");
        assert_eq!(parsed.4, Some(3));
        assert_eq!(parsed.5, Some(4));

        assert_eq!(
            parse_finding_create_form(
                "csrf_token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&title=One&title=Two&description=Long+enough+description&severity=high"
            ),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            parse_finding_create_form(
                "csrf_token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&title=Valid&description=Long+enough+description&severity=high&unexpected=x"
            ),
            Err(StatusCode::FORBIDDEN)
        );
        for invalid in [
            "csrf_token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&title=Valid&description=Long+enough+description&severity=admin",
            "csrf_token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&title=Valid&description=Long+enough+description&severity=high&likelihood=6",
            "csrf_token=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA&title=Valid&description=Long+enough+description&severity=high&impact=0",
        ] {
            assert_eq!(
                parse_finding_create_form(invalid),
                Err(StatusCode::BAD_REQUEST)
            );
        }
    }

    type CapturedMembershipPatch =
        std::sync::Arc<std::sync::Mutex<Option<(String, String, String, String, String, String)>>>;

    async fn mock_membership_patch(
        State(captured): State<CapturedMembershipPatch>,
        request: axum::extract::Request,
    ) -> Response {
        let (parts, body) = request.into_parts();
        let body = match to_bytes(body, 8 * 1024).await {
            Ok(body) => body,
            Err(_) => return StatusCode::BAD_REQUEST.into_response(),
        };
        let header = |name: &str| {
            parts
                .headers
                .get(name)
                .and_then(|value| value.to_str().ok())
                .unwrap_or_default()
                .to_owned()
        };
        *captured.lock().expect("capture mutex") = Some((
            parts.method.to_string(),
            parts.uri.path().to_owned(),
            header(COOKIE.as_str()),
            header(ORIGIN.as_str()),
            header(global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME),
            String::from_utf8_lossy(&body).into_owned(),
        ));
        StatusCode::NO_CONTENT.into_response()
    }

    async fn membership_update_test_state() -> (
        bff::BffState,
        tokio::task::JoinHandle<()>,
        CapturedMembershipPatch,
    ) {
        use axum::routing::get;
        let captured: CapturedMembershipPatch = std::sync::Arc::new(std::sync::Mutex::new(None));
        let upstream = Router::new()
            .route("/api/v1/me", get(mock_portal_identity))
            .route(
                "/api/v1/tenants/22222222-2222-4222-8222-222222222222/memberships/33333333-3333-4333-8333-333333333333",
                axum::routing::patch(mock_membership_patch),
            )
            .with_state(captured.clone());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, upstream).await.unwrap();
        });
        let state =
            bff::BffState::new(url::Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        (state, task, captured)
    }

    fn test_bff_state() -> bff::BffState {
        bff::BffState::new(url::Url::parse("http://127.0.0.1:1/").unwrap())
            .expect("test BFF client")
    }

    async fn mock_logout(
        State(calls): State<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
        headers: axum::http::HeaderMap,
    ) -> Response {
        calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let cookie = headers.get(COOKIE).and_then(|value| value.to_str().ok());
        let origin = headers.get(ORIGIN).and_then(|value| value.to_str().ok());
        let csrf = headers
            .get(global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME)
            .and_then(|value| value.to_str().ok());
        if origin != Some("https://portal.example.org")
            || cookie.is_none()
            || csrf.is_none()
            || !global_line_assessment_portal::session_tokens::csrf_token_matches(
                &[csrf.unwrap_or_default()],
                cookie.unwrap_or_default(),
            )
        {
            return StatusCode::FORBIDDEN.into_response();
        }
        let mut response = StatusCode::NO_CONTENT.into_response();
        response.headers_mut().append(
            axum::http::header::SET_COOKIE,
            HeaderValue::from_static(
                "__Host-gl_session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict",
            ),
        );
        response.headers_mut().append(
            axum::http::header::SET_COOKIE,
            HeaderValue::from_static("__Host-gl_csrf=; Path=/; Max-Age=0; Secure; SameSite=Strict"),
        );
        response
    }

    async fn logout_test_state() -> (
        bff::BffState,
        tokio::task::JoinHandle<()>,
        std::sync::Arc<std::sync::atomic::AtomicUsize>,
    ) {
        use axum::routing::post;
        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let upstream = Router::new()
            .route("/auth/entra/logout", post(mock_logout))
            .with_state(std::sync::Arc::clone(&calls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, upstream).await.unwrap();
        });
        let state =
            bff::BffState::new(url::Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        (state, task, calls)
    }

    fn logout_request(origin: Option<&str>, form: &str) -> axum::http::Request<Body> {
        let mut builder = axum::http::Request::builder()
            .method("POST")
            .uri("/auth/logout")
            .header(
                COOKIE,
                format!(
                    "__Host-gl_session={}; __Host-gl_csrf={}",
                    "A".repeat(43),
                    "Q".repeat(43)
                ),
            )
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
        if let Some(origin) = origin {
            builder = builder.header(ORIGIN, origin);
        }
        builder.body(Body::from(form.to_owned())).unwrap()
    }

    async fn mock_portal_identity() -> Response {
        let body = r#"{"user":{"id":"11111111-1111-4111-8111-111111111111","email":"admin@example.org","displayName":"Portal Admin"},"memberships":[{"tenantId":"22222222-2222-4222-8222-222222222222","tenantName":"Example Tenant","role":"tenant_administrator"}]}"#;
        let mut response = body.into_response();
        response.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&body.len().to_string()).unwrap(),
        );
        response
    }

    async fn counted_portal_identity(
        State(calls): State<std::sync::Arc<std::sync::atomic::AtomicUsize>>,
    ) -> Response {
        calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        mock_portal_identity().await
    }

    async fn mock_portal_engagements() -> Response {
        let body = r#"{"items":[{"id":"33333333-3333-4333-8333-333333333333","name":"Annual security assessment","status":"active","start_date":"2026-01-01","end_date":"2026-12-31","created_at":"2026-01-01T12:30:45.123456Z"}]}"#;
        let mut response = body.into_response();
        response.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&body.len().to_string()).unwrap(),
        );
        response
    }

    async fn mock_portal_evidence() -> Response {
        let body = r#"{"items":[{"id":"88888888-8888-4888-8888-888888888888","evidence_type":"screenshot","original_filename":"network.png","media_type":"image/png","byte_size":1024,"sensitivity":"confidential","verification_status":"unverified","upload_status":"quarantined","scan_status":"pending","control_assessment_id":null,"collected_at":null,"uploaded_at":"2026-01-01T12:30:45.123456Z","retention_until":null,"created_at":"2026-01-01T12:30:45.123456Z"}]}"#;
        let mut response = body.into_response();
        response.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&body.len().to_string()).unwrap(),
        );
        response
    }

    async fn mock_portal_control_assessments() -> Response {
        let body = r#"{"items":[{"id":"55555555-5555-4555-8555-555555555555","tenant_id":"22222222-2222-4222-8222-222222222222","engagement_id":"33333333-3333-4333-8333-333333333333","scope_item_id":null,"control_definition_id":"66666666-6666-4666-8666-666666666666","framework":"ISO27001","framework_version":"2022","control_code":"A.5.1","title":"Policies for information security","maturity_level":3,"status":"in_progress","assessor_user_id":"11111111-1111-4111-8111-111111111111","assigned_reviewer_user_id":"77777777-7777-4777-8777-777777777777","reviewer_user_id":null,"assessed_at":null,"review_status":"pending","notes":"Evidence reviewed","review_notes":null,"created_at":"2026-01-01T12:30:45.123456Z"}]}"#;
        let mut response = body.into_response();
        response.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&body.len().to_string()).unwrap(),
        );
        response
    }

    async fn mock_portal_findings() -> Response {
        let body = r#"{"items":[{"id":"55555555-5555-4555-8555-555555555555","tenant_id":"22222222-2222-4222-8222-222222222222","engagement_id":"33333333-3333-4333-8333-333333333333","control_assessment_id":null,"title":"Unpatched server software","description":"A supported security update is not installed.","severity":"high","status":"open","likelihood":3,"impact":4,"owner_user_id":null,"created_at":"2026-01-01T12:30:45.123456Z"}]}"#;
        let mut response = body.into_response();
        response.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&body.len().to_string()).unwrap(),
        );
        response
    }

    async fn mock_client_viewer_identity() -> Response {
        let body = r#"{"user":{"id":"11111111-1111-4111-8111-111111111111","email":"viewer@example.org","displayName":"Client Viewer"},"memberships":[{"tenantId":"22222222-2222-4222-8222-222222222222","tenantName":"Example Tenant","role":"client_viewer"}]}"#;
        let mut response = body.into_response();
        response.headers_mut().insert(
            axum::http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        response.headers_mut().insert(
            axum::http::header::CONTENT_LENGTH,
            HeaderValue::from_str(&body.len().to_string()).unwrap(),
        );
        response
    }

    async fn client_viewer_test_state() -> (bff::BffState, tokio::task::JoinHandle<()>) {
        use axum::routing::get;
        let upstream = Router::new().route("/api/v1/me", get(mock_client_viewer_identity));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, upstream).await.unwrap();
        });
        let state =
            bff::BffState::new(url::Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        (state, task)
    }

    async fn authenticated_test_state() -> (bff::BffState, tokio::task::JoinHandle<()>) {
        use axum::routing::get;
        let upstream = Router::new()
            .route("/api/v1/me", get(mock_portal_identity))
            .route(
                "/api/v1/tenants/22222222-2222-4222-8222-222222222222/engagements",
                get(mock_portal_engagements),
            )
            .route(
                "/api/v1/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/findings",
                get(mock_portal_findings),
            )
            .route(
                "/api/v1/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/control-assessments",
                get(mock_portal_control_assessments),
            )
            .route(
                "/api/v1/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/evidence",
                get(mock_portal_evidence),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, upstream).await.unwrap();
        });
        let state =
            bff::BffState::new(url::Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        (state, task)
    }

    fn session_request(uri: &str) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .uri(uri)
            .header(
                COOKIE,
                format!(
                    "__Host-gl_session={}; __Host-gl_csrf={}",
                    "A".repeat(43),
                    "Q".repeat(43)
                ),
            )
            .body(axum::body::Body::empty())
            .unwrap()
    }

    #[tokio::test]
    async fn portal_logout_rejects_ambiguous_cookies_invalid_content_type_extra_fields_and_oversized_body()
     {
        use tower::ServiceExt;

        let (state, upstream, calls) = logout_test_state().await;
        let duplicate_cookies = axum::http::Request::builder()
            .method("POST")
            .uri("/auth/logout")
            .header(COOKIE, format!("__Host-gl_session={}", "A".repeat(43)))
            .header(COOKIE, format!("__Host-gl_session={}", "A".repeat(43)))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ORIGIN, "https://portal.example.org")
            .body(Body::from(format!("csrf_token={}", "Q".repeat(43))))
            .unwrap();
        let invalid_content_type = axum::http::Request::builder()
            .method("POST")
            .uri("/auth/logout")
            .header(
                COOKIE,
                format!(
                    "__Host-gl_session={}; __Host-gl_csrf={}",
                    "A".repeat(43),
                    "Q".repeat(43)
                ),
            )
            .header(CONTENT_TYPE, "application/json")
            .header(ORIGIN, "https://portal.example.org")
            .body(Body::from(format!("csrf_token={}", "Q".repeat(43))))
            .unwrap();

        for (request, expected) in [
            (duplicate_cookies, StatusCode::UNAUTHORIZED),
            (invalid_content_type, StatusCode::UNSUPPORTED_MEDIA_TYPE),
            (
                logout_request(
                    Some("https://portal.example.org"),
                    &format!("csrf_token={}&unexpected=value", "Q".repeat(43)),
                ),
                StatusCode::FORBIDDEN,
            ),
            (
                logout_request(
                    Some("https://portal.example.org"),
                    &format!("csrf_token={}", "Q".repeat(43)).repeat(400),
                ),
                StatusCode::BAD_REQUEST,
            ),
        ] {
            let response = build_app(state.clone()).oneshot(request).await.unwrap();
            assert_eq!(response.status(), expected);
        }

        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        upstream.abort();
    }

    #[tokio::test]
    async fn portal_logout_relays_expired_session_status_and_cookie_revocation() {
        use axum::routing::post;
        use tower::ServiceExt;

        async fn expired_logout() -> Response {
            let mut response = StatusCode::UNAUTHORIZED.into_response();
            response.headers_mut().insert(
                axum::http::header::CONTENT_LENGTH,
                HeaderValue::from_static("0"),
            );
            response.headers_mut().append(
                axum::http::header::SET_COOKIE,
                HeaderValue::from_static(
                    "__Host-gl_session=; Path=/; Max-Age=0; Secure; HttpOnly; SameSite=Strict",
                ),
            );
            response.headers_mut().append(
                axum::http::header::SET_COOKIE,
                HeaderValue::from_static(
                    "__Host-gl_csrf=; Path=/; Max-Age=0; Secure; SameSite=Strict",
                ),
            );
            response
        }

        let upstream = Router::new().route("/auth/entra/logout", post(expired_logout));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, upstream).await.unwrap();
        });
        let state =
            bff::BffState::new(url::Url::parse(&format!("http://{address}/")).unwrap()).unwrap();

        let request = logout_request(
            Some("https://portal.example.org"),
            &format!("csrf_token={}", "Q".repeat(43)),
        );
        let response = build_app(state).oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            response
                .headers()
                .get_all(axum::http::header::SET_COOKIE)
                .iter()
                .count(),
            2
        );
        task.abort();
    }

    #[tokio::test]
    async fn portal_logout_returns_gateway_error_when_upstream_is_unavailable() {
        use tower::ServiceExt;

        let state = test_bff_state();
        let request = logout_request(
            Some("https://portal.example.org"),
            &format!("csrf_token={}", "Q".repeat(43)),
        );
        let response = build_app(state).oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], b"Upstream service unavailable.");
    }

    #[tokio::test]
    async fn portal_logout_sanitizes_upstream_server_error_body() {
        use axum::routing::post;
        use tower::ServiceExt;

        async fn failing_logout() -> Response {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                "internal database connection string must not leak",
            )
                .into_response()
        }

        let upstream = Router::new().route("/auth/entra/logout", post(failing_logout));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, upstream).await.unwrap();
        });
        let state =
            bff::BffState::new(url::Url::parse(&format!("http://{address}/")).unwrap()).unwrap();

        let request = logout_request(
            Some("https://portal.example.org"),
            &format!("csrf_token={}", "Q".repeat(43)),
        );
        let response = build_app(state).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(&body[..], b"Upstream service failed.");
        task.abort();
    }

    #[tokio::test]
    async fn portal_logout_forwards_origin_and_csrf_then_clears_both_auth_cookies() {
        use tower::ServiceExt;

        let (state, upstream, calls) = logout_test_state().await;
        let request = logout_request(
            Some("https://portal.example.org"),
            &format!("csrf_token={}", "Q".repeat(43)),
        );
        let response = build_app(state).oneshot(request).await.unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        assert_eq!(
            response
                .headers()
                .get_all(axum::http::header::SET_COOKIE)
                .iter()
                .count(),
            2
        );
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        upstream.abort();
    }

    #[tokio::test]
    async fn portal_logout_rejects_missing_origin_mismatched_csrf_and_duplicate_csrf() {
        use tower::ServiceExt;

        let (state, upstream, calls) = logout_test_state().await;
        for request in [
            logout_request(None, &format!("csrf_token={}", "Q".repeat(43))),
            logout_request(
                Some("https://portal.example.org"),
                &format!("csrf_token={}", "A".repeat(43)),
            ),
            logout_request(
                Some("https://portal.example.org"),
                &format!(
                    "csrf_token={}&csrf_token={}",
                    "Q".repeat(43),
                    "Q".repeat(43)
                ),
            ),
        ] {
            let response = build_app(state.clone()).oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        upstream.abort();
    }

    #[tokio::test]
    async fn portal_logout_rejects_duplicate_origin_headers() {
        use tower::ServiceExt;

        let (state, upstream, calls) = logout_test_state().await;
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/auth/logout")
            .header(
                COOKIE,
                format!(
                    "__Host-gl_session={}; __Host-gl_csrf={}",
                    "A".repeat(43),
                    "Q".repeat(43)
                ),
            )
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(ORIGIN, "https://portal.example.org")
            .header(ORIGIN, "https://attacker.example")
            .body(Body::from(format!("csrf_token={}", "Q".repeat(43))))
            .unwrap();
        let response = build_app(state).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 0);
        upstream.abort();
    }

    #[tokio::test]
    async fn tenant_engagements_page_requires_membership_and_renders_api_data() {
        use tower::ServiceExt;

        let (state, upstream) = authenticated_test_state().await;
        let response = build_app(state.clone())
            .oneshot(session_request(
                "/portal/tenants/22222222-2222-4222-8222-222222222222/engagements",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("Annual security assessment"));
        assert!(html.contains("وضعیت: active"));
        assert!(html.contains("مشاهده یافته‌های امنیتی"));
        assert!(html.contains("مشاهده کنترل‌های امنیتی"));
        assert!(html.contains("مشاهده مدارک شواهد"));
        assert!(html.contains("<nav aria-label=\"ناوبری اصلی\">"));
        assert!(html.contains("href=\"/portal/tenants/22222222-2222-4222-8222-222222222222/engagements\" aria-current=\"page\""));

        // A valid UUID is only a lookup selector; it does not grant tenant access.
        let outsider = build_app(state)
            .oneshot(session_request(
                "/portal/tenants/44444444-4444-4444-8444-444444444444/engagements",
            ))
            .await
            .unwrap();
        assert_eq!(outsider.status(), StatusCode::NOT_FOUND);
        upstream.abort();
    }

    #[tokio::test]
    async fn tenant_findings_page_requires_membership_and_renders_escaped_api_data() {
        use tower::ServiceExt;

        let (state, upstream) = authenticated_test_state().await;
        let response = build_app(state.clone())
            .oneshot(session_request(
                "/portal/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/findings",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("Unpatched server software"));
        assert!(html.contains("A supported security update is not installed."));
        assert!(html.contains("شدت: high"));

        let outsider = build_app(state)
            .oneshot(session_request(
                "/portal/tenants/44444444-4444-4444-8444-444444444444/engagements/33333333-3333-4333-8333-333333333333/findings",
            ))
            .await
            .unwrap();
        assert_eq!(outsider.status(), StatusCode::NOT_FOUND);
        upstream.abort();
    }

    #[tokio::test]
    async fn tenant_controls_page_requires_membership_and_renders_api_data() {
        use tower::ServiceExt;
        let (state, upstream) = authenticated_test_state().await;
        let response = build_app(state.clone())
            .oneshot(session_request(
                "/portal/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/controls",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("Policies for information security"));
        assert!(html.contains("ISO27001"));
        assert!(html.contains("بلوغ: 3"));
        let outsider = build_app(state)
            .oneshot(session_request(
                "/portal/tenants/44444444-4444-4444-8444-444444444444/engagements/33333333-3333-4333-8333-333333333333/controls",
            ))
            .await
            .unwrap();
        assert_eq!(outsider.status(), StatusCode::NOT_FOUND);
        upstream.abort();
    }

    #[tokio::test]
    async fn client_viewer_cannot_open_restricted_findings_page() {
        use tower::ServiceExt;

        let (state, upstream) = client_viewer_test_state().await;
        let response = build_app(state)
            .oneshot(session_request(
                "/portal/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/findings",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        upstream.abort();
    }

    #[tokio::test]
    async fn tenant_evidence_page_requires_membership_and_renders_metadata() {
        use tower::ServiceExt;
        let (state, upstream) = authenticated_test_state().await;
        let response = build_app(state.clone())
            .oneshot(session_request(
                "/portal/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/evidence",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("network.png"));
        assert!(html.contains("quarantined"));
        assert!(html.contains("1024 بایت"));
        assert!(!html.contains("storage_object_key"));
        let outsider = build_app(state)
            .oneshot(session_request(
                "/portal/tenants/44444444-4444-4444-8444-444444444444/engagements/33333333-3333-4333-8333-333333333333/evidence",
            ))
            .await
            .unwrap();
        assert_eq!(outsider.status(), StatusCode::NOT_FOUND);
        upstream.abort();
    }

    #[tokio::test]
    async fn client_viewer_cannot_open_restricted_evidence_page() {
        use tower::ServiceExt;
        let (state, upstream) = client_viewer_test_state().await;
        let response = build_app(state)
            .oneshot(session_request(
                "/portal/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/evidence",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        upstream.abort();
    }

    #[tokio::test]
    async fn client_viewer_cannot_open_restricted_controls_page() {
        use tower::ServiceExt;
        let (state, upstream) = client_viewer_test_state().await;
        let response = build_app(state)
            .oneshot(session_request(
                "/portal/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/controls",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        upstream.abort();
    }

    #[test]
    fn evidence_renderer_escapes_untrusted_metadata_and_never_exposes_storage_keys() {
        let identity = serde_json::json!({
            "memberships": [{
                "tenantId": "22222222-2222-4222-8222-222222222222",
                "tenantName": "<svg onload=alert(1)>",
                "role": "tenant_administrator"
            }]
        });
        let payload = serde_json::json!({"items":[{
            "original_filename":"<img src=x onerror=alert(1)>",
            "evidence_type":"screenshot",
            "sensitivity":"confidential",
            "byte_size":1024,
            "upload_status":"quarantined",
            "scan_status":"pending",
            "verification_status":"unverified"
        }]});
        let html = render_evidence(
            &identity,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
            Some(&payload),
            None,
        );
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("&lt;svg onload=alert(1)&gt;"));
        assert!(html.contains("1024 بایت"));
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(!html.contains("storage_object_key"));
    }

    #[test]
    fn controls_renderer_escapes_untrusted_control_fields() {
        let identity = serde_json::json!({
            "memberships": [{
                "tenantId": "22222222-2222-4222-8222-222222222222",
                "tenantName": "<svg onload=alert(1)>",
                "role": "tenant_administrator"
            }]
        });
        let payload = serde_json::json!({"items":[{
            "control_code":"<script>bad()</script>",
            "title":"<img src=x onerror=alert(1)>",
            "framework":"ISO27001",
            "framework_version":"2022",
            "maturity_level":3,
            "status":"in_progress",
            "review_status":"pending"
        }]});
        let html = render_controls(
            &identity,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
            ControlRenderData {
                payload: Some(&payload),
                definitions: None,
                reviewers: None,
            },
            Some("csrf-test"),
            "assessor",
        );
        assert!(html.contains("&lt;script&gt;bad()&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("&lt;svg onload=alert(1)&gt;"));
        assert!(html.contains("شناسه ارزیابی: 33333333-3333-4333-8333-333333333333"));
        assert!(!html.contains("<script>bad()</script>"));
    }

    #[test]
    fn findings_renderer_escapes_untrusted_finding_fields() {
        let identity = serde_json::json!({
            "memberships": [{
                "tenantId": "22222222-2222-4222-8222-222222222222",
                "tenantName": "<svg onload=alert(1)>",
                "role": "tenant_administrator"
            }]
        });
        let payload = serde_json::json!({"items":[{
            "title":"<script>alert(1)</script>",
            "description":"<img src=x onerror=alert(1)>",
            "severity":"high",
            "status":"open",
            "likelihood":2,
            "impact":3
        }]});
        let html = render_findings(
            &identity,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
            Some(&payload),
            None,
        );
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("&lt;svg onload=alert(1)&gt;"));
        assert!(html.contains("شناسه ارزیابی: 33333333-3333-4333-8333-333333333333"));
        assert!(!html.contains("<script>alert(1)</script>"));
    }

    #[tokio::test]
    async fn tenant_engagement_page_requires_membership_and_renders_api_data() {
        use tower::ServiceExt;

        let (state, upstream) = authenticated_test_state().await;
        let response = build_app(state.clone())
            .oneshot(session_request(
                "/portal/tenants/22222222-2222-4222-8222-222222222222/engagements",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("Annual security assessment"));
        assert!(html.contains("Example Tenant"));
        assert!(html.contains("وضعیت: active"));

        let outsider = build_app(state)
            .oneshot(session_request(
                "/portal/tenants/44444444-4444-4444-8444-444444444444/engagements",
            ))
            .await
            .unwrap();
        assert_eq!(outsider.status(), StatusCode::NOT_FOUND);
        upstream.abort();
    }

    #[tokio::test]
    async fn tenant_engagement_page_rejects_malformed_tenant_identifier() {
        use tower::ServiceExt;

        let (state, upstream) = authenticated_test_state().await;
        let response = build_app(state)
            .oneshot(session_request("/portal/tenants/not-a-uuid/engagements"))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        upstream.abort();
    }

    #[test]
    fn html_escaping_encodes_all_markup_delimiters() {
        assert_eq!(
            escape_html("<script a=\"x\">Tom & 'Ada'</script>"),
            "&lt;script a=&quot;x&quot;&gt;Tom &amp; &#39;Ada&#39;&lt;/script&gt;"
        );
    }

    #[test]
    fn identity_summary_escapes_untrusted_profile_and_membership_text() {
        let identity = serde_json::json!({
            "user": {
                "id": "11111111-1111-4111-8111-111111111111",
                "email": "<iframe src=x onload=alert(1)>",
                "displayName": "<img src=x onerror=alert(1)>"
            },
            "memberships": [{
                "tenantId": "22222222-2222-4222-8222-222222222222",
                "tenantName": "<svg onload=alert(1)>",
                "role": "<object data=x>"
            }]
        });
        let html = identity_summary(Some(&identity));
        assert!(html.contains("&lt;iframe src=x onload=alert(1)&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("&lt;svg onload=alert(1)&gt;"));
        assert!(html.contains("&lt;object data=x&gt;"));
        assert!(!html.contains("<iframe"));
        assert!(!html.contains("<img"));
        assert!(!html.contains("<svg"));
        assert!(!html.contains("<object"));
    }

    #[test]
    fn identity_summary_handles_empty_memberships_without_inventing_a_tenant() {
        let identity = serde_json::json!({
            "user": {
                "id": "11111111-1111-4111-8111-111111111111",
                "email": null,
                "displayName": null
            },
            "memberships": []
        });
        let html = identity_summary(Some(&identity));
        assert!(html.contains("کاربر سازمانی"));
        assert!(html.contains("عضویت فعال سازمانی ثبت نشده است."));
        assert!(!html.contains("Example Tenant"));
    }

    #[test]
    fn output_is_rtl_and_has_no_script() {
        let html = render_page("overview", None);
        assert!(html.contains("lang=\"fa\" dir=\"rtl\""));
        assert!(!html.contains("<script"));
        assert!(html.contains("RUST / AXUM"));
        assert!(html.contains("اتصال انتقالی ورود Entra و درخواست‌های API از طریق BFF"));
        assert!(!html.contains("اتصال این پوستهٔ مستقل"));
        assert!(html.contains("ورود سازمانی با Microsoft Entra ID"));
        assert!(html.contains("BFF سمت سرور مسیرهای ورود Entra و API را به API Rust متصل می‌کند"));
        assert!(!html.contains("اتصال امن به هویت سازمانی و API هنوز در دست پیاده‌سازی است"));
        assert!(html.contains("href=\"#main-content\""));
        assert!(html.contains("id=\"main-content\" tabindex=\"-1\""));
    }

    #[tokio::test]
    async fn protected_portal_page_resolves_identity_with_one_upstream_request() {
        use tower::ServiceExt;

        let calls = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let upstream = Router::new()
            .route("/api/v1/me", get(counted_portal_identity))
            .with_state(std::sync::Arc::clone(&calls));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            axum::serve(listener, upstream).await.unwrap();
        });
        let state =
            bff::BffState::new(url::Url::parse(&format!("http://{address}/")).unwrap()).unwrap();

        let response = build_app(state)
            .oneshot(session_request("/"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        task.abort();
    }

    #[tokio::test]
    async fn unauthenticated_portal_html_redirects_to_entra_without_calling_upstream() {
        use axum::http::Request;
        use tower::ServiceExt;

        for path in ["/", "/portal/overview", "/portal/members"] {
            let response = build_app(test_bff_state())
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::SEE_OTHER, "{path}");
            assert_eq!(
                response
                    .headers()
                    .get(axum::http::header::LOCATION)
                    .unwrap(),
                "/auth/entra/start"
            );
        }
    }

    #[tokio::test]
    async fn root_returns_rtl_portal_and_security_headers() {
        use axum::body::to_bytes;
        use tower::ServiceExt;

        let (state, upstream_task) = authenticated_test_state().await;
        let response = build_app(state)
            .oneshot(session_request("/"))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            response.headers().get(REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
        assert_eq!(
            response.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(response.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            response.headers().get("x-robots-tag").unwrap(),
            "noindex, nofollow, noarchive"
        );
        assert!(
            response
                .headers()
                .get(CONTENT_SECURITY_POLICY)
                .unwrap()
                .to_str()
                .unwrap()
                .contains("default-src 'none'")
        );
        let csp = response
            .headers()
            .get(CONTENT_SECURITY_POLICY)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("object-src 'none'"));
        assert!(csp.contains("frame-src 'none'"));
        assert!(csp.contains("connect-src 'self'"));
        assert_eq!(
            response.headers().get("permissions-policy").unwrap(),
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        );
        assert_eq!(
            response
                .headers()
                .get("cross-origin-opener-policy")
                .unwrap(),
            "same-origin"
        );
        assert_eq!(
            response
                .headers()
                .get("cross-origin-resource-policy")
                .unwrap(),
            "same-origin"
        );
        assert_eq!(
            response
                .headers()
                .get("x-permitted-cross-domain-policies")
                .unwrap(),
            "none"
        );
        assert_eq!(
            response.headers().get("origin-agent-cluster").unwrap(),
            "?1"
        );

        let body = to_bytes(response.into_body(), 64 * 1024).await.unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        assert!(html.contains("lang=\"fa\" dir=\"rtl\""));
        assert!(!html.contains("<script"));
        assert!(html.contains("action=\"/auth/logout\""));
        assert!(html.contains("name=\"csrf_token\""));
        assert!(html.contains(&format!("value=\"{}\"", "Q".repeat(43))));
        upstream_task.abort();
    }

    #[tokio::test]
    async fn stylesheet_is_same_origin_nocache_and_protected_by_security_headers() {
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_app(test_bff_state())
            .oneshot(
                Request::builder()
                    .uri("/assets/app.css")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CONTENT_TYPE)
                .unwrap(),
            "text/css; charset=utf-8"
        );
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(
            response.headers().get(REFERRER_POLICY).unwrap(),
            "no-referrer"
        );
        assert_eq!(
            response.headers().get(X_CONTENT_TYPE_OPTIONS).unwrap(),
            "nosniff"
        );
        assert_eq!(response.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            response
                .headers()
                .get("cross-origin-resource-policy")
                .unwrap(),
            "same-origin"
        );
    }

    #[tokio::test]
    async fn known_sections_render_and_unknown_sections_return_404() {
        use axum::body::to_bytes;
        use tower::ServiceExt;

        let (state, upstream_task) = authenticated_test_state().await;
        let valid = build_app(state.clone())
            .oneshot(session_request("/portal/findings"))
            .await
            .unwrap();
        assert_eq!(valid.status(), StatusCode::OK);
        let valid_body = to_bytes(valid.into_body(), 64 * 1024).await.unwrap();
        let valid_html = String::from_utf8(valid_body.to_vec()).unwrap();
        assert!(valid_html.contains("یافته‌های امنیتی"));
        assert!(valid_html.contains("href=\"/portal/findings\" aria-current=\"page\""));
        assert!(!valid_html.contains("href=\"/portal/overview\" aria-current=\"page\""));

        let invalid = build_app(state)
            .oneshot(session_request("/portal/not-a-section"))
            .await
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::NOT_FOUND);
        assert_eq!(invalid.headers().get(CACHE_CONTROL).unwrap(), "no-store");
        assert_eq!(invalid.headers().get("x-frame-options").unwrap(), "DENY");
        assert_eq!(
            invalid.headers().get("permissions-policy").unwrap(),
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        );
        upstream_task.abort();
    }

    #[tokio::test]
    async fn liveness_endpoint_is_available_and_nocache() {
        use axum::http::Request;
        use tower::ServiceExt;

        let response = build_app(test_bff_state())
            .oneshot(
                Request::builder()
                    .uri("/health/live")
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers().get(CACHE_CONTROL).unwrap(), "no-store");
    }

    #[tokio::test]
    async fn security_header_policy_covers_every_portal_response_class() {
        use axum::http::Request;
        use tower::ServiceExt;

        for path in [
            "/",
            "/portal/findings",
            "/assets/app.css",
            "/health/live",
            "/portal/unknown-section",
        ] {
            let response = build_app(test_bff_state())
                .oneshot(
                    Request::builder()
                        .uri(path)
                        .body(axum::body::Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();

            let headers = response.headers();
            assert_eq!(headers.get(CACHE_CONTROL).unwrap(), "no-store", "{path}");
            assert_eq!(
                headers.get(REFERRER_POLICY).unwrap(),
                "no-referrer",
                "{path}"
            );
            assert_eq!(
                headers.get(X_CONTENT_TYPE_OPTIONS).unwrap(),
                "nosniff",
                "{path}"
            );
            assert_eq!(headers.get("x-frame-options").unwrap(), "DENY", "{path}");
            assert_eq!(
                headers.get("x-robots-tag").unwrap(),
                "noindex, nofollow, noarchive",
                "{path}"
            );
            assert_eq!(
                headers.get("permissions-policy").unwrap(),
                "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
                "{path}"
            );
            assert_eq!(
                headers.get("cross-origin-opener-policy").unwrap(),
                "same-origin",
                "{path}"
            );
            assert_eq!(
                headers.get("cross-origin-resource-policy").unwrap(),
                "same-origin",
                "{path}"
            );
            assert_eq!(
                headers.get("x-permitted-cross-domain-policies").unwrap(),
                "none",
                "{path}"
            );
            assert_eq!(headers.get("origin-agent-cluster").unwrap(), "?1", "{path}");

            let csp = headers
                .get(CONTENT_SECURITY_POLICY)
                .expect("CSP must be present on every response")
                .to_str()
                .unwrap();
            for directive in [
                "default-src 'none'",
                "script-src 'none'",
                "style-src 'self'",
                "img-src 'self'",
                "connect-src 'self'",
                "font-src 'self'",
                "frame-src 'none'",
                "object-src 'none'",
                "worker-src 'none'",
                "manifest-src 'self'",
                "frame-ancestors 'none'",
                "base-uri 'none'",
                "form-action 'self'",
            ] {
                assert!(csp.contains(directive), "missing {directive} on {path}");
            }
        }
    }

    #[test]
    fn authenticated_identity_panel_escapes_user_and_tenant_content() {
        let identity = serde_json::json!({
            "user": {
                "displayName": "<script>alert(1)</script>",
                "email": "admin@example.org"
            },
            "memberships": [{
                "tenantId": "22222222-2222-4222-8222-222222222222",
                "tenantName": "<img src=x onerror=alert(1)>",
                "role": "tenant_administrator"
            }]
        });
        let html = render_page("overview", Some(&identity));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(html.contains("admin@example.org"));
        assert!(html.contains("tenant_administrator"));
    }

    #[test]
    fn engagement_create_form_rejects_duplicate_unknown_and_invalid_fields() {
        let valid = "csrf_token=token&name=Annual+security+review&start_date=2026-01-01&end_date=2026-12-31";
        assert_eq!(
            parse_engagement_create_form(valid).unwrap(),
            (
                "token".to_owned(),
                "Annual security review".to_owned(),
                Some("2026-01-01".to_owned()),
                Some("2026-12-31".to_owned())
            )
        );
        for invalid in [
            "csrf_token=token&name=Valid+name&name=Other+name",
            "csrf_token=token&name=Valid+name&unexpected=1",
            "csrf_token=token&name=x",
            "csrf_token=token&name=Valid+name&start_date=2025-02-29",
            "csrf_token=token&name=Valid+name&start_date=2026-12-31&end_date=2026-01-01",
            "csrf_token=token&name=Valid+name&end_date=2026-13-01",
        ] {
            assert!(parse_engagement_create_form(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn engagement_create_form_is_rendered_only_for_authorized_roles_with_csrf() {
        let tenant_id = "22222222-2222-4222-8222-222222222222";
        for (role, csrf, expected) in [
            ("tenant_administrator", Some("csrf-token"), true),
            ("engagement_manager", Some("csrf-token"), true),
            ("assessor", Some("csrf-token"), false),
            ("tenant_administrator", None, false),
        ] {
            let identity = serde_json::json!({
                "memberships": [{
                    "tenantId": tenant_id,
                    "tenantName": "Example tenant",
                    "role": role
                }]
            });
            let payload = serde_json::json!({"items": []});
            let html = render_engagements(&identity, tenant_id, Some(&payload), csrf);
            assert_eq!(
                html.contains("name=\"csrf_token\""),
                expected,
                "unexpected create form visibility for role={role}, csrf={csrf:?}"
            );
            assert_eq!(
                html.contains(
                    "action=\"/portal/tenants/22222222-2222-4222-8222-222222222222/engagements\""
                ),
                expected
            );
        }
    }

    #[test]
    fn tenant_engagement_page_escapes_untrusted_api_fields() {
        let tenant_id = "22222222-2222-4222-8222-222222222222";
        let identity = serde_json::json!({
            "user": {"id": "11111111-1111-4111-8111-111111111111", "email": null, "displayName": null},
            "memberships": [{
                "tenantId": tenant_id,
                "tenantName": "<img src=x onerror=alert(1)>",
                "role": "assessor"
            }]
        });
        let payload = serde_json::json!({
            "items": [{
                "id": "33333333-3333-4333-8333-333333333333",
                "name": "<script>alert(1)</script>",
                "status": "active",
                "start_date": "2026-01-01",
                "end_date": null,
                "created_at": "2026-01-01T00:00:00.000000Z"
            }]
        });
        let html = render_engagements(&identity, tenant_id, Some(&payload), None);
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("2026-01-01"));
    }

    #[test]
    fn escaping_encodes_markup() {
        assert_eq!(escape_html("<script>&"), "&lt;script&gt;&amp;");
    }

    #[test]
    fn every_portal_section_has_a_unique_key_and_navigation_target() {
        let mut keys = std::collections::HashSet::new();
        for (key, label, description) in SECTIONS {
            assert!(!key.is_empty());
            assert!(!label.is_empty());
            assert!(!description.is_empty());
            assert!(keys.insert(*key), "duplicate portal section key: {key}");
            let html = render_page(key, None);
            if *key == "overview" {
                assert!(html.contains("href=\"/\" aria-current=\"page\""));
            } else {
                assert!(html.contains(&format!("href=\"/portal/{key}\" aria-current=\"page\"")));
            }
            assert!(html.contains(&escape_html(label)));
        }
    }

    #[test]
    fn workspace_navigation_marks_exactly_one_current_page() {
        for (active, _, _) in SECTIONS {
            let html = render_page(active, None);
            assert_eq!(
                html.matches("aria-current=\"page\"").count(),
                1,
                "unexpected current-page count for {active}"
            );
        }
    }

    #[test]
    fn workspace_navigation_links_only_to_valid_tenant_workflows() {
        let identity = serde_json::json!({
            "memberships": [
                {
                    "tenantId": "22222222-2222-4222-8222-222222222222",
                    "tenantName": "Research <Tenant>",
                    "role": "tenant_administrator"
                },
                {
                    "tenantId": "33333333-3333-4333-8333-333333333333",
                    "tenantName": "Review Tenant",
                    "role": "reviewer"
                },
                {
                    "tenantId": "not-a-uuid",
                    "tenantName": "Invalid Tenant",
                    "role": "tenant_administrator"
                }
            ]
        });
        let html = render_workspace_navigation(Some(&identity), "overview");
        assert!(html.contains("/portal/tenants/22222222-2222-4222-8222-222222222222/engagements"));
        assert!(html.contains("/portal/tenants/22222222-2222-4222-8222-222222222222/members"));
        assert!(html.contains("/portal/tenants/22222222-2222-4222-8222-222222222222/audit"));
        assert!(html.contains("/portal/tenants/33333333-3333-4333-8333-333333333333/audit"));
        assert!(!html.contains("/portal/tenants/33333333-3333-4333-8333-333333333333/members"));
        assert!(!html.contains("not-a-uuid"));
        assert!(html.contains("Research &lt;Tenant&gt;"));
    }

    #[test]
    fn tenant_navigation_marks_the_matching_workspace_route_as_current() {
        let tenant_id = "22222222-2222-4222-8222-222222222222";
        let identity = serde_json::json!({
            "memberships": [{
                "tenantId": tenant_id,
                "tenantName": "Example Tenant",
                "role": "tenant_administrator"
            }]
        });
        for active in [
            format!("/portal/tenants/{tenant_id}/engagements"),
            format!("/portal/tenants/{tenant_id}/members"),
            format!("/portal/tenants/{tenant_id}/audit"),
        ] {
            let html = render_workspace_navigation(Some(&identity), &active);
            assert_eq!(html.matches("aria-current=\"page\"").count(), 1);
            assert!(html.contains(&format!("href=\"{active}\" aria-current=\"page\"")));
        }
    }

    #[test]
    fn tenant_workspace_wrapper_preserves_document_and_adds_accessible_navigation() {
        let tenant_id = "22222222-2222-4222-8222-222222222222";
        let identity = serde_json::json!({
            "memberships": [{
                "tenantId": tenant_id,
                "tenantName": "Example Tenant",
                "role": "tenant_administrator"
            }]
        });
        let document = "<!doctype html><html lang=\"fa\" dir=\"rtl\"><head></head><body><main class=\"main\" id=\"main-content\"><h1>ارزیابی‌ها</h1></main></body></html>".to_owned();
        let wrapped = render_tenant_workspace_document(
            &identity,
            &format!("/portal/tenants/{tenant_id}/engagements"),
            document,
        );
        assert!(wrapped.contains("<div class=\"shell\">"));
        assert!(wrapped.contains("<nav aria-label=\"ناوبری اصلی\">"));
        assert!(wrapped.contains("href=\"/portal/tenants/22222222-2222-4222-8222-222222222222/engagements\" aria-current=\"page\""));
        assert!(wrapped.contains("<main class=\"main\" id=\"main-content\">"));
        assert!(wrapped.contains("</main></div></body>"));
        assert_eq!(wrapped.matches("aria-current=\"page\"").count(), 1);
    }

    #[test]
    fn report_create_form_parser_rejects_unknown_duplicate_and_missing_fields() {
        assert_eq!(
            parse_report_create_form("csrf_token=valid-token").unwrap(),
            "valid-token"
        );
        for invalid in [
            "",
            "csrf_token=one&csrf_token=two",
            "csrf_token=valid-token&unexpected=value",
        ] {
            assert!(parse_report_create_form(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn tenant_report_page_escapes_api_fields_and_links_only_valid_report_ids() {
        let tenant_id = "22222222-2222-4222-8222-222222222222";
        let engagement_id = "33333333-3333-4333-8333-333333333333";
        let identity = serde_json::json!({
            "user": {"displayName": "Portal User", "email": "user@example.org"},
            "memberships": [{
                "tenantId": tenant_id,
                "tenantName": "<img src=x onerror=alert(1)>",
                "role": "reviewer"
            }]
        });
        let payload = serde_json::json!({
            "items": [{
                "id": "44444444-4444-4444-8444-444444444444",
                "engagement_id": engagement_id,
                "report_version": 2,
                "status": "<script>alert(1)</script>",
                "generated_by": null,
                "approved_by": null,
                "generated_at": null,
                "approved_at": null,
                "created_at": "2026-12-28T00:00:00.000000Z"
            }]
        });
        let html = render_reports(&identity, tenant_id, engagement_id, Some(&payload), None);
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("/api/v1/tenants/22222222-2222-4222-8222-222222222222/reports/44444444-4444-4444-8444-444444444444/preview"));
        assert!(html.contains("/api/v1/tenants/22222222-2222-4222-8222-222222222222/reports/44444444-4444-4444-8444-444444444444/pdf"));
        assert!(html.contains("دریافت PDF (متن لاتین)"));
        assert!(html.contains("انتشار نهایی"));
        assert!(!html.contains("ایجاد پیش‌نویس گزارش"));

        let assessor_identity = serde_json::json!({
            "memberships": [{
                "tenantId": tenant_id,
                "tenantName": "Example Tenant",
                "role": "assessor"
            }]
        });
        let create_html = render_reports(
            &assessor_identity,
            tenant_id,
            engagement_id,
            Some(&serde_json::json!({"items": []})),
            Some("csrf-report-token"),
        );
        assert!(create_html.contains("ایجاد پیش‌نویس گزارش"));
        assert!(create_html.contains("name=\"csrf_token\""));
        assert!(create_html.contains("csrf-report-token"));
    }

    #[test]
    fn tenant_audit_navigation_is_visible_only_to_authorized_roles() {
        let tenant_id = "22222222-2222-4222-8222-222222222222";
        for (role, expected) in [
            ("tenant_administrator", true),
            ("reviewer", true),
            ("assessor", false),
            ("client_viewer", false),
        ] {
            let identity = serde_json::json!({
                "user": {"displayName": "Portal User", "email": "user@example.org"},
                "memberships": [{
                    "tenantId": tenant_id,
                    "tenantName": "Example Tenant",
                    "role": role
                }]
            });
            let html = identity_summary(Some(&identity));
            assert_eq!(
                html.contains(&format!("/portal/tenants/{tenant_id}/audit")),
                expected,
                "incorrect audit navigation visibility for role {role}"
            );
        }
    }

    #[test]
    fn tenant_audit_navigation_escapes_untrusted_tenant_names() {
        let identity = serde_json::json!({
            "user": {"displayName": "Portal User", "email": "user@example.org"},
            "memberships": [{
                "tenantId": "22222222-2222-4222-8222-222222222222",
                "tenantName": "<img src=x onerror=alert(1)>",
                "role": "reviewer"
            }]
        });
        let html = identity_summary(Some(&identity));
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(!html.contains("<img src=x onerror=alert(1)>"));
        assert!(html.contains("/portal/tenants/22222222-2222-4222-8222-222222222222/audit"));
    }

    #[tokio::test]
    async fn membership_update_forwards_only_authenticated_csrf_protected_admin_changes() {
        use tower::ServiceExt;

        let (state, upstream, captured) = membership_update_test_state().await;
        let csrf = "Q".repeat(43);
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/portal/tenants/22222222-2222-4222-8222-222222222222/members/33333333-3333-4333-8333-333333333333")
            .header(
                COOKIE,
                format!(
                    "__Host-gl_session={}; __Host-gl_csrf={csrf}",
                    "A".repeat(43)
                ),
            )
            .header(ORIGIN, "https://portal.example.org")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "csrf_token={csrf}&role=reviewer&status=suspended"
            )))
            .unwrap();

        let response = build_app(state).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::SEE_OTHER);

        let captured = captured.lock().expect("capture mutex").clone();
        let (method, path, cookie, origin, csrf_header, body) =
            captured.expect("authorized update must reach the API");
        assert_eq!(method, "PATCH");
        assert_eq!(
            path,
            "/api/v1/tenants/22222222-2222-4222-8222-222222222222/memberships/33333333-3333-4333-8333-333333333333"
        );
        assert!(cookie.contains("__Host-gl_session="));
        assert_eq!(origin, "https://portal.example.org");
        assert_eq!(csrf_header, csrf);
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&body).unwrap(),
            serde_json::json!({"role": "reviewer", "status": "suspended"})
        );
        upstream.abort();
    }

    #[tokio::test]
    async fn membership_update_rejects_invalid_csrf_before_upstream_mutation() {
        use tower::ServiceExt;

        let (state, upstream, captured) = membership_update_test_state().await;
        let request = axum::http::Request::builder()
            .method("POST")
            .uri("/portal/tenants/22222222-2222-4222-8222-222222222222/members/33333333-3333-4333-8333-333333333333")
            .header(
                COOKIE,
                format!(
                    "__Host-gl_session={}; __Host-gl_csrf={}",
                    "A".repeat(43),
                    "Q".repeat(43)
                ),
            )
            .header(ORIGIN, "https://portal.example.org")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "csrf_token={}&role=reviewer&status=suspended",
                "R".repeat(43)
            )))
            .unwrap();

        let response = build_app(state).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            captured.lock().expect("capture mutex").is_none(),
            "invalid CSRF must never reach the upstream mutation endpoint"
        );
        upstream.abort();
    }

    #[test]
    fn membership_update_form_parser_rejects_duplicates_unknown_fields_and_invalid_values() {
        let valid = "csrf_token=token&role=reviewer&status=suspended";
        assert_eq!(
            parse_membership_update_form(valid).unwrap(),
            (
                "token".to_owned(),
                "reviewer".to_owned(),
                "suspended".to_owned()
            )
        );
        for invalid in [
            "csrf_token=token&role=reviewer&status=active&role=assessor",
            "csrf_token=token&role=reviewer&status=active&extra=1",
            "csrf_token=token&role=platform_superuser&status=active",
            "csrf_token=token&role=reviewer&status=deleted",
            "csrf_token=token&role=reviewer",
        ] {
            assert!(parse_membership_update_form(invalid).is_err(), "{invalid}");
        }
    }

    #[test]
    fn member_directory_query_validates_cursor_role_status_and_duplicates() {
        let valid = "cursor=2026-12-26T10%3A20%3A30.123456Z%2C11111111-2222-4333-8444-555555555555&role=assessor&status=active";
        let parsed = parse_member_directory_query(Some(valid)).unwrap();
        assert!(parsed.cursor.is_some());
        assert_eq!(parsed.role.as_deref(), Some("assessor"));
        assert_eq!(parsed.status.as_deref(), Some("active"));
        assert!(parse_member_directory_query(None).unwrap().cursor.is_none());
        let unfiltered = parse_member_directory_query(Some("role=&status=")).unwrap();
        assert!(unfiltered.role.is_none() && unfiltered.status.is_none());
        for invalid in [
            "cursor=one&cursor=two",
            "unexpected=value",
            "cursor=bad",
            "cursor=2026-02-30T10%3A20%3A30.123456Z%2C11111111-2222-4333-8444-555555555555",
            "cursor=2026-12-26T10%3A20%3A30.123456Z%2Cnot-a-uuid",
            "cursor=2026-12-26T10%3A20%3A30.123456Z%2C11111111-2222-4333-8444-555555555555%2Cextra",
            "role=owner",
            "status=pending",
            "role=assessor&role=reviewer",
            "status=active&status=revoked",
        ] {
            assert_eq!(
                parse_member_directory_query(Some(invalid)).unwrap_err(),
                StatusCode::BAD_REQUEST,
                "{invalid}"
            );
        }
    }

    #[test]
    fn tenant_member_page_escapes_untrusted_fields_and_renders_management_controls() {
        let tenant_id = "22222222-2222-4222-8222-222222222222";
        let identity = serde_json::json!({
            "user": {"displayName": "Admin", "email": "admin@example.org"},
            "memberships": [{
                "tenantId": tenant_id,
                "tenantName": "<img src=x onerror=alert(1)>",
                "role": "tenant_administrator"
            }]
        });
        let payload = serde_json::json!({
            "nextCursor": "2026-12-28T12:30:45.123456Z,33333333-3333-4333-8333-333333333333",
            "items": [{
                "id": "33333333-3333-4333-8333-333333333333",
                "user_id": "44444444-4444-4444-8444-444444444444",
                "email": "member@example.org",
                "display_name": "<script>alert(1)</script>",
                "role": "assessor",
                "status": "active",
                "created_at": "2026-12-28T12:30:45.123456Z"
            }]
        });
        let html = render_members(
            &identity,
            tenant_id,
            Some(&payload),
            Some("csrf-test-token"),
            Some("assessor"),
            Some("active"),
        );
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("member@example.org"));
        assert!(html.contains("حفاظت CSRF"));
        assert!(html.contains("name=\"csrf_token\""));
        assert!(html.contains("name=\"role\""));
        assert!(html.contains("name=\"status\""));
        assert!(html.contains("aria-label=\"فیلتر اعضا\""));
        assert!(html.contains("value=\"assessor\" selected"));
        assert!(html.contains("value=\"active\" selected"));
        assert!(html.contains("rel=\"next\""));
        assert!(html.contains("&amp;role=assessor&amp;status=active"));
        assert!(html.contains(
            "cursor=2026-12-28T12%3A30%3A45.123456Z%2C33333333-3333-4333-8333-333333333333"
        ));
    }

    #[test]
    fn membership_management_link_is_visible_only_to_tenant_administrators() {
        let tenant_id = "22222222-2222-4222-8222-222222222222";
        for (role, expected) in [
            ("tenant_administrator", true),
            ("reviewer", false),
            ("assessor", false),
            ("client_viewer", false),
        ] {
            let identity = serde_json::json!({
                "user": {"displayName": "User", "email": "user@example.org"},
                "memberships": [{
                    "tenantId": tenant_id,
                    "tenantName": "Example Tenant",
                    "role": role
                }]
            });
            let html = identity_summary(Some(&identity));
            assert_eq!(
                html.contains(&format!("/portal/tenants/{tenant_id}/members")),
                expected,
                "incorrect member-directory visibility for role {role}"
            );
        }
    }

    #[test]
    fn empty_membership_identity_is_rendered_without_fabricated_tenant() {
        let identity = serde_json::json!({
            "user": {
                "displayName": "Portal User",
                "email": "user@example.org"
            },
            "memberships": []
        });
        let html = identity_summary(Some(&identity));
        assert!(html.contains("Portal User"));
        assert!(html.contains("user@example.org"));
        assert!(html.contains("عضویت فعال سازمانی ثبت نشده است"));
        assert!(!html.contains("سازمان بدون نام"));
    }

    #[test]
    fn remediation_permissions_separate_read_and_write_roles() {
        for role in ["tenant_administrator", "engagement_manager", "assessor"] {
            assert!(can_view_remediation_actions(role), "{role} can read");
            assert!(can_manage_remediation_actions(role), "{role} can manage");
        }
        assert!(can_view_remediation_actions("reviewer"));
        assert!(!can_manage_remediation_actions("reviewer"));
        assert!(!can_view_remediation_actions("client_viewer"));
        assert!(!can_manage_remediation_actions("client_viewer"));
        assert!(!can_view_remediation_actions("unknown"));
        assert!(!can_manage_remediation_actions("unknown"));
    }

    #[test]
    fn remediation_create_form_rejects_duplicates_unknown_fields_and_invalid_values() {
        let valid = "csrf_token=token&description=Rotate+exposed+credentials&due_date=2027-02-28";
        let parsed = parse_remediation_create_form(valid).expect("valid create form");
        assert_eq!(parsed.1, "Rotate exposed credentials");
        assert_eq!(parsed.2.as_deref(), Some("2027-02-28"));
        assert!(
            parse_remediation_create_form(
                "csrf_token=a&csrf_token=b&description=valid+description"
            )
            .is_err()
        );
        assert!(
            parse_remediation_create_form(
                "csrf_token=a&description=valid+description&unexpected=x"
            )
            .is_err()
        );
        assert!(parse_remediation_create_form("csrf_token=a&description=tiny").is_err());
        assert!(
            parse_remediation_create_form(
                "csrf_token=a&description=valid+description&due_date=2027-02-30"
            )
            .is_err()
        );
        assert!(
            parse_remediation_create_form(
                "csrf_token=a&description=valid+description&owner_user_id=not-a-uuid"
            )
            .is_err()
        );
    }

    #[test]
    fn remediation_update_form_requires_a_supported_change_and_rejects_invalid_status() {
        let (csrf, payload) = parse_remediation_update_form("csrf_token=token&status=in_progress")
            .expect("valid status update");
        assert_eq!(csrf, "token");
        assert_eq!(payload["status"], "in_progress");
        let (_, description_only) = parse_remediation_update_form(
            "csrf_token=token&description=Updated+remediation&status=",
        )
        .expect("blank status must not overwrite an existing value");
        assert!(description_only.get("status").is_none());
        assert_eq!(description_only["description"], "Updated remediation");
        assert!(parse_remediation_update_form("csrf_token=token").is_err());
        assert!(parse_remediation_update_form("csrf_token=token&status=done").is_err());
        assert!(
            parse_remediation_update_form("csrf_token=token&status=blocked&status=completed")
                .is_err()
        );
        assert!(parse_remediation_update_form("csrf_token=token&owner_user_id=invalid").is_err());
        assert!(parse_remediation_update_form("csrf_token=token&due_date=2027-02-29").is_err());
        assert!(parse_remediation_update_form("csrf_token=token&unexpected=1").is_err());
    }

    #[test]
    fn portal_date_validation_enforces_real_calendar_dates() {
        assert!(valid_portal_date("2024-02-29"));
        assert!(valid_portal_date("2027-12-31"));
        assert!(!valid_portal_date("2027-02-29"));
        assert!(!valid_portal_date("2027-04-31"));
        assert!(!valid_portal_date("2027-12-31T12:00:00Z"));
        assert!(!valid_portal_date("0000-01-01"));
    }

    #[test]
    fn remediation_page_escapes_untrusted_fields_and_handles_empty_lists() {
        let tenant_id = "22222222-2222-4222-8222-222222222222";
        let finding_id = "55555555-5555-4555-8555-555555555555";
        let identity = serde_json::json!({"memberships":[{"tenantId":tenant_id,"tenantName":"<img src=x onerror=alert(1)>","role":"assessor"}]});
        let payload = serde_json::json!({"items":[{
            "description":"<script>alert(1)</script>",
            "status":"in_progress",
            "owner_user_id":null,
            "due_date":"2027-01-31",
            "completed_at":null
        }]});
        let html = render_remediation_actions(
            &identity,
            tenant_id,
            finding_id,
            Some(&payload),
            Some("csrf-test"),
            "assessor",
        );
        assert!(html.contains("&lt;img src=x onerror=alert(1)&gt;"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("2027-01-31"));
        let empty = render_remediation_actions(
            &identity,
            tenant_id,
            finding_id,
            Some(&serde_json::json!({"items":[]})),
            Some("csrf-test"),
            "assessor",
        );
        assert!(empty.contains("برای این یافته اقدام اصلاحی ثبت نشده است"));
    }

    #[test]
    fn tenant_admin_assignment_forms_bind_each_member_to_their_actual_role() {
        let tenant_id = "22222222-2222-4222-8222-222222222222";
        let engagement_id = "33333333-3333-4333-8333-333333333333";
        let identity = serde_json::json!({"memberships":[{
            "tenantId":tenant_id,"tenantName":"Example","role":"tenant_administrator"
        }]});
        let members = serde_json::json!({"items":[
            {"id":"44444444-4444-4444-8444-444444444444","display_name":"Assessor","email":"assessor@example.test","role":"assessor","status":"active"},
            {"id":"55555555-5555-4555-8555-555555555555","display_name":"Reviewer","email":"reviewer@example.test","role":"reviewer","status":"active"}
        ]});
        let html = render_assignments(
            &identity,
            tenant_id,
            engagement_id,
            Some(&serde_json::json!({"items":[]})),
            Some("csrf-token"),
            Some("tenant_administrator"),
            Some(&members),
        );
        assert!(html.contains("value=\"44444444-4444-4444-8444-444444444444\""));
        assert!(html.contains("value=\"assessor\""));
        assert!(html.contains("value=\"55555555-5555-4555-8555-555555555555\""));
        assert!(html.contains("value=\"reviewer\""));
        assert!(!html.contains("select id=\"assignment_role\""));
    }

    #[tokio::test]
    async fn assignment_create_and_revoke_forward_csrf_origin_and_exact_api_contract() {
        use axum::{
            body::Bytes,
            http::HeaderMap,
            routing::{delete, post},
        };
        use tower::ServiceExt;

        async fn create_upstream(headers: HeaderMap, body: Bytes) -> Response {
            let csrf = "Q".repeat(43);
            let payload: serde_json::Value =
                serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
            let valid = headers
                .get(COOKIE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("__Host-gl_session=") && v.contains("__Host-gl_csrf="))
                && headers.get(ORIGIN).and_then(|v| v.to_str().ok())
                    == Some("https://portal.example.org")
                && headers
                    .get(global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME)
                    .and_then(|v| v.to_str().ok())
                    == Some(csrf.as_str())
                && headers.get(CONTENT_TYPE).and_then(|v| v.to_str().ok())
                    == Some("application/json")
                && payload["membershipId"] == "33333333-3333-4333-8333-333333333333"
                && payload["assignmentRole"] == "assessor";
            if valid {
                (
                    StatusCode::CREATED,
                    axum::Json(serde_json::json!({"item":{}})),
                )
                    .into_response()
            } else {
                StatusCode::BAD_REQUEST.into_response()
            }
        }

        async fn revoke_upstream(headers: HeaderMap) -> Response {
            let csrf = "Q".repeat(43);
            let valid = headers
                .get(COOKIE)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.contains("__Host-gl_session=") && v.contains("__Host-gl_csrf="))
                && headers.get(ORIGIN).and_then(|v| v.to_str().ok())
                    == Some("https://portal.example.org")
                && headers
                    .get(global_line_assessment_portal::session_tokens::CSRF_HEADER_NAME)
                    .and_then(|v| v.to_str().ok())
                    == Some(csrf.as_str());
            if valid {
                StatusCode::OK.into_response()
            } else {
                StatusCode::BAD_REQUEST.into_response()
            }
        }

        let upstream = Router::new()
            .route("/api/v1/me", get(mock_portal_identity))
            .route(
                "/api/v1/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/assignments",
                post(create_upstream),
            )
            .route(
                "/api/v1/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/assignments/44444444-4444-4444-8444-444444444444",
                delete(revoke_upstream),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move { axum::serve(listener, upstream).await.unwrap() });
        let state =
            bff::BffState::new(url::Url::parse(&format!("http://{address}/")).unwrap()).unwrap();
        let cookie = format!(
            "__Host-gl_session={}; __Host-gl_csrf={}",
            "A".repeat(43),
            "Q".repeat(43)
        );
        let create = axum::http::Request::builder()
            .method("POST")
            .uri("/portal/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/assignments")
            .header(COOKIE, &cookie)
            .header(ORIGIN, "https://portal.example.org")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "csrf_token={}&membership_id=33333333-3333-4333-8333-333333333333&assignment_role=assessor",
                "Q".repeat(43)
            )))
            .unwrap();
        let created = build_app(state.clone()).oneshot(create).await.unwrap();
        assert_eq!(created.status(), StatusCode::SEE_OTHER);

        let revoke = axum::http::Request::builder()
            .method("POST")
            .uri("/portal/tenants/22222222-2222-4222-8222-222222222222/engagements/33333333-3333-4333-8333-333333333333/assignments/44444444-4444-4444-8444-444444444444/revoke")
            .header(COOKIE, &cookie)
            .header(ORIGIN, "https://portal.example.org")
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(format!("csrf_token={}", "Q".repeat(43))))
            .unwrap();
        let revoked = build_app(state).oneshot(revoke).await.unwrap();
        assert_eq!(revoked.status(), StatusCode::SEE_OTHER);
        server.abort();
    }

    #[test]
    fn engagement_transition_form_rejects_duplicate_and_unknown_fields() {
        let valid = format!(
            "csrf_token={}&expected_status=active&status=in_review",
            "Q".repeat(43)
        );
        assert!(parse_engagement_transition_form(&valid).is_ok());
        let duplicate = format!(
            "csrf_token={}&expected_status=active&expected_status=draft&status=in_review",
            "Q".repeat(43)
        );
        assert_eq!(
            parse_engagement_transition_form(&duplicate).unwrap_err(),
            StatusCode::FORBIDDEN
        );
        let extra = format!(
            "csrf_token={}&expected_status=active&status=in_review&tenant_id=other",
            "Q".repeat(43)
        );
        assert_eq!(
            parse_engagement_transition_form(&extra).unwrap_err(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn engagement_transition_form_rejects_terminal_and_unchanged_states() {
        let token = "Q".repeat(43);
        for (expected, status) in [
            ("completed", "active"),
            ("cancelled", "completed"),
            ("active", "active"),
            ("draft", "completed"),
        ] {
            let form = format!("csrf_token={token}&expected_status={expected}&status={status}");
            assert_eq!(
                parse_engagement_transition_form(&form).unwrap_err(),
                StatusCode::BAD_REQUEST
            );
        }
    }

    #[test]
    fn engagement_transition_form_accepts_only_supported_lifecycle_edges() {
        let token = "Q".repeat(43);
        for (expected, status) in [
            ("draft", "active"),
            ("draft", "cancelled"),
            ("active", "in_review"),
            ("active", "cancelled"),
            ("in_review", "active"),
            ("in_review", "completed"),
            ("in_review", "cancelled"),
        ] {
            let form = format!("csrf_token={token}&expected_status={expected}&status={status}");
            assert_eq!(
                parse_engagement_transition_form(&form).unwrap(),
                (token.clone(), expected.to_owned(), status.to_owned())
            );
        }
    }

    #[test]
    fn engagement_list_renders_lifecycle_form_only_for_managers_and_nonterminal_states() {
        let identity = serde_json::json!({
            "memberships": [{
                "tenantId": "22222222-2222-4222-8222-222222222222",
                "tenantName": "Example Tenant",
                "role": "engagement_manager"
            }]
        });
        let payload = serde_json::json!({
            "items": [{
                "id": "33333333-3333-4333-8333-333333333333",
                "name": "Security review",
                "status": "active",
                "start_date": "2027-01-01",
                "end_date": "2027-01-31"
            }]
        });
        let html = render_engagements(
            &identity,
            "22222222-2222-4222-8222-222222222222",
            Some(&payload),
            Some(&"Q".repeat(43)),
        );
        assert!(html.contains("/engagements/33333333-3333-4333-8333-333333333333/status"));
        assert!(html.contains(r#"name="expected_status" value="active""#));
        assert!(html.contains(r#"name="status""#));
    }

    #[test]
    fn report_workflow_forms_are_role_and_author_gated() {
        let tenant_id = "22222222-2222-4222-8222-222222222222";
        let engagement_id = "33333333-3333-4333-8333-333333333333";
        let report_id = "44444444-4444-4444-8444-444444444444";
        let token = "Q".repeat(43);
        let reviewer = serde_json::json!({
            "user": {"id": "55555555-5555-4555-8555-555555555555"},
            "memberships": [{
                "tenantId": tenant_id,
                "tenantName": "Example",
                "role": "reviewer"
            }]
        });
        let in_review = serde_json::json!({
            "items": [{
                "id": report_id,
                "report_version": 1,
                "status": "in_review",
                "created_at": "2027-01-02T00:00:00Z",
                "generated_by": "66666666-6666-4666-8666-666666666666"
            }]
        });
        let html = render_reports(
            &reviewer,
            tenant_id,
            engagement_id,
            Some(&in_review),
            Some(&token),
        );
        assert!(html.contains("/reports/44444444-4444-4444-8444-444444444444/approve"));
        let self_authored = serde_json::json!({
            "items": [{
                "id": report_id,
                "report_version": 1,
                "status": "in_review",
                "created_at": "2027-01-02T00:00:00Z",
                "generated_by": "55555555-5555-4555-8555-555555555555"
            }]
        });
        let html = render_reports(
            &reviewer,
            tenant_id,
            engagement_id,
            Some(&self_authored),
            Some(&token),
        );
        assert!(!html.contains("/reports/44444444-4444-4444-8444-444444444444/approve"));
    }

    #[test]
    fn report_submit_form_is_rendered_for_engagement_managers_on_drafts() {
        let tenant_id = "22222222-2222-4222-8222-222222222222";
        let engagement_id = "33333333-3333-4333-8333-333333333333";
        let report_id = "44444444-4444-4444-8444-444444444444";
        let identity = serde_json::json!({
            "user": {"id": "55555555-5555-4555-8555-555555555555"},
            "memberships": [{
                "tenantId": tenant_id,
                "tenantName": "Example",
                "role": "engagement_manager"
            }]
        });
        let payload = serde_json::json!({
            "items": [{
                "id": report_id,
                "report_version": 1,
                "status": "draft",
                "created_at": "2027-01-02T00:00:00Z",
                "generated_by": "55555555-5555-4555-8555-555555555555"
            }]
        });
        let html = render_reports(
            &identity,
            tenant_id,
            engagement_id,
            Some(&payload),
            Some(&"Q".repeat(43)),
        );
        assert!(html.contains("/reports/44444444-4444-4444-8444-444444444444/submit"));
    }

    #[test]
    fn evidence_metadata_form_rejects_unknown_fields_and_invalid_sizes() {
        let valid = format!(
            "csrf_token={}&evidence_type=configuration&filename=network.txt&media_type=text%2Fplain&byte_size=1024&sensitivity=confidential",
            "Q".repeat(43)
        );
        assert!(parse_evidence_create_form(&valid).is_ok());
        let too_large = format!(
            "csrf_token={}&evidence_type=configuration&filename=network.txt&media_type=text%2Fplain&byte_size=25000001&sensitivity=confidential",
            "Q".repeat(43)
        );
        assert_eq!(
            parse_evidence_create_form(&too_large).unwrap_err(),
            StatusCode::BAD_REQUEST
        );
        let extra = format!(
            "csrf_token={}&evidence_type=configuration&filename=network.txt&media_type=text%2Fplain&byte_size=1024&sensitivity=confidential&storage_key=private",
            "Q".repeat(43)
        );
        assert_eq!(
            parse_evidence_create_form(&extra).unwrap_err(),
            StatusCode::FORBIDDEN
        );
    }

    #[test]
    fn evidence_metadata_form_is_rendered_only_for_assessment_roles() {
        let identity = serde_json::json!({
            "memberships": [{
                "tenantId": "22222222-2222-4222-8222-222222222222",
                "tenantName": "Example",
                "role": "assessor"
            }]
        });
        let html = render_evidence(
            &identity,
            "22222222-2222-4222-8222-222222222222",
            "33333333-3333-4333-8333-333333333333",
            Some(&serde_json::json!({"items": []})),
            Some(&"Q".repeat(43)),
        );
        assert!(html.contains("ثبت مشخصات مدرک"));
        assert!(html.contains("این فرم فقط فراداده را ثبت می‌کند"));
    }
}
