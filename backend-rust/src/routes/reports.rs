use axum::{
    Json,
    body::Body,
    extract::{Path, State, rejection::JsonRejection},
    http::{
        StatusCode,
        header::{CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_TYPE, HeaderValue},
    },
    response::{Html, IntoResponse},
};
use printpdf::{BuiltinFont, Mm, Op, PdfDocument, PdfPage, PdfSaveOptions, Point, Pt, TextItem};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use global_line_assessment_portal::evidence_contract;

use crate::{
    auth::AuthenticatedPrincipal,
    state::AppState,
    tenant_context::{TenantContextError, TenantRole, begin_for_tenant, is_uuid},
};

#[derive(Debug, Serialize, FromRow)]
pub struct AssessmentReport {
    pub id: String,
    pub engagement_id: String,
    pub report_version: i32,
    pub status: String,
    pub generated_by: Option<String>,
    pub approved_by: Option<String>,
    pub rejected_by: Option<String>,
    pub rejection_reason: Option<String>,
    pub generated_at: Option<String>,
    pub approved_at: Option<String>,
    pub rejected_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize, FromRow)]
pub struct ReportListItem {
    pub id: String,
    pub engagement_id: String,
    pub report_version: i32,
    pub status: String,
    pub generated_by: Option<String>,
    pub approved_by: Option<String>,
    pub generated_at: Option<String>,
    pub approved_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct ReportList {
    pub items: Vec<ReportListItem>,
}
#[derive(Debug, Serialize, FromRow)]
pub struct ReportCreateItem {
    pub id: String,
    pub engagement_id: String,
    pub report_version: i32,
    pub status: String,
    pub generated_by: Option<String>,
    pub generated_at: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct ReportResponse {
    pub item: ReportCreateItem,
    pub note: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectReportRequest {
    pub reason: String,
}

fn valid_rejection(request: &RejectReportRequest) -> bool {
    // Zod's string min/max use JavaScript UTF-16 code-unit length. Match that
    // contract rather than Rust Unicode scalar-value counting so astral
    // characters (for example emoji) have the same boundary behavior.
    (5..=2000).contains(&request.reason.trim().encode_utf16().count())
}

fn map_error(error: sqlx::Error, operation: &'static str) -> StatusCode {
    if let Some(db) = error.as_database_error() {
        match db.code().as_deref() {
            Some("23503") | Some("23514") | Some("22P02") => return StatusCode::BAD_REQUEST,
            Some("42501") => return StatusCode::FORBIDDEN,
            Some("23505") => return StatusCode::CONFLICT,
            _ => {}
        }
    }
    tracing::error!(%error, operation, "report database operation failed");
    StatusCode::INTERNAL_SERVER_ERROR
}

async fn context(
    state: &AppState,
    principal: &crate::auth::Principal,
    tenant_id: &str,
) -> Result<crate::tenant_context::TenantScopedTransaction, StatusCode> {
    match begin_for_tenant(&state.db, principal, tenant_id).await {
        Ok(scoped) => Ok(scoped),
        Err(TenantContextError::Forbidden) => Err(StatusCode::NOT_FOUND),
        Err(TenantContextError::Database(error)) => {
            tracing::error!(%error, "report tenant authorization failed");
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

pub async fn list(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
) -> Result<Json<ReportList>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped = context(&state, &principal, &tenant_id).await?;
    scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let items = sqlx::query_as::<_, ReportListItem>(
        r#"SELECT id::text AS id, engagement_id::text AS engagement_id, report_version, status,
                  generated_by::text AS generated_by, approved_by::text AS approved_by,
                  to_char(generated_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS generated_at,
                  to_char(approved_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS approved_at,
                  to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
             FROM assessment_reports
            WHERE tenant_id=$1::uuid AND engagement_id=$2::uuid
              AND ($3::boolean OR status='published')
            ORDER BY report_version DESC, id DESC LIMIT 100"#
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .bind(can_list_all_reports(scoped.tenant.checked_role().map_err(|_| StatusCode::FORBIDDEN)?))
    .fetch_all(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report list"))?;
    scoped
        .tx
        .commit()
        .await
        .map_err(|e| map_error(e, "report list commit"))?;
    Ok(Json(ReportList { items }))
}

pub async fn create(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
) -> Result<(StatusCode, Json<ReportResponse>), StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped = context(&state, &principal, &tenant_id).await?;
    if !can_create_report(
        scoped
            .tenant
            .checked_role()
            .map_err(|_| StatusCode::FORBIDDEN)?,
    ) {
        return Err(StatusCode::FORBIDDEN);
    }
    let eligible = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM engagements WHERE tenant_id=$1::uuid AND id=$2::uuid AND status IN ('active','in_review','completed'))"
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .fetch_one(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report engagement validation"))?;
    if !eligible {
        return Err(StatusCode::NOT_FOUND);
    }

    sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 0))")
        .bind(format!("{}:{engagement_id}", scoped.tenant.tenant_id))
        .execute(&mut *scoped.tx)
        .await
        .map_err(|e| map_error(e, "report version lock"))?;

    let next_version = sqlx::query_scalar::<_, i32>(
        "SELECT COALESCE(MAX(report_version),0)::int + 1 FROM assessment_reports WHERE tenant_id=$1::uuid AND engagement_id=$2::uuid"
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .fetch_one(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report version allocation"))?;

    let item = sqlx::query_as::<_, ReportCreateItem>(
        r#"INSERT INTO assessment_reports (tenant_id, engagement_id, report_version, status, generated_by, generated_at)
           VALUES ($1::uuid,$2::uuid,$3,'draft',$4::uuid,now())
           RETURNING id::text AS id, engagement_id::text AS engagement_id, report_version, status,
             generated_by::text AS generated_by,
             to_char(generated_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS generated_at,
             to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at"#
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .bind(next_version)
    .bind(&scoped.tenant.user_id)
    .fetch_one(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report create"))?;
    record_report_audit(&mut scoped, &item.id, "report.created").await?;
    scoped
        .tx
        .commit()
        .await
        .map_err(|e| map_error(e, "report create commit"))?;
    Ok((
        StatusCode::CREATED,
        Json(ReportResponse {
            item,
            note: "Report workflow record created. On-demand PDF export is available; signed archival and evidence attachment are not configured.",
        }),
    ))
}

async fn record_report_audit(
    scoped: &mut crate::tenant_context::TenantScopedTransaction,
    report_id: &str,
    action: &'static str,
) -> Result<(), StatusCode> {
    sqlx::query("SELECT public.app_record_audit_event($2, 'report', $1::uuid, NULL)")
        .bind(report_id)
        .bind(action)
        .execute(&mut *scoped.tx)
        .await
        .map_err(|error| map_error(error, "report audit event insertion"))?;
    Ok(())
}

async fn lock_report_status(
    scoped: &mut crate::tenant_context::TenantScopedTransaction,
    report_id: &str,
) -> Result<evidence_contract::ReportStatus, StatusCode> {
    let status = sqlx::query_scalar::<_, String>(
        "SELECT status FROM assessment_reports WHERE tenant_id=$1::uuid AND id=$2::uuid FOR UPDATE",
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(report_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_error(error, "report lifecycle lock"))?
    .ok_or(StatusCode::NOT_FOUND)?;

    evidence_contract::ReportStatus::parse(&status).ok_or(StatusCode::CONFLICT)
}

pub async fn submit(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, report_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&report_id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped = context(&state, &principal, &tenant_id).await?;
    if !can_submit_report(
        scoped
            .tenant
            .checked_role()
            .map_err(|_| StatusCode::FORBIDDEN)?,
    ) {
        return Err(StatusCode::FORBIDDEN);
    }
    let current_status = lock_report_status(&mut scoped, &report_id).await?;
    let next_status = evidence_contract::ReportStatus::InReview;
    if !current_status.can_transition_to(next_status) {
        return Err(StatusCode::CONFLICT);
    }
    let changed = sqlx::query_scalar::<_, String>(
        "UPDATE assessment_reports SET status=$3 WHERE tenant_id=$1::uuid AND id=$2::uuid AND status=$4 RETURNING id::text"
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&report_id)
    .bind(next_status.as_str())
    .bind(current_status.as_str())
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report submit"))?;
    if changed.is_none() {
        return Err(StatusCode::CONFLICT);
    }
    record_report_audit(&mut scoped, &report_id, "report.submitted").await?;
    scoped
        .tx
        .commit()
        .await
        .map_err(|e| map_error(e, "report submit commit"))?;
    Ok(Json(serde_json::json!({"status":"in_review"})))
}

async fn ensure_reviewer_assignment(
    scoped: &mut crate::tenant_context::TenantScopedTransaction,
    report_id: &str,
) -> Result<(), StatusCode> {
    // Match membership lifecycle lock ordering first, then serialize
    // engagement assignment grants/revocations. This protects both the
    // membership status/role and the engagement-level reviewer assignment.
    sqlx::query(
        "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('tenant-membership:' || $1::uuid::text, 0))",
    )
    .bind(&scoped.tenant.tenant_id)
    .execute(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report reviewer membership serialization lock"))?;

    // The database trigger on engagement_assignments acquires the same
    // engagement-scoped lock before any assignment mutation.
    sqlx::query(
        r#"SELECT pg_catalog.pg_advisory_xact_lock(
             pg_catalog.hashtextextended(
               'engagement-assignment:' || r.tenant_id::text || ':' || r.engagement_id::text,
               0
             )
           )
           FROM assessment_reports r
          WHERE r.tenant_id=$1::uuid AND r.id=$2::uuid"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(report_id)
    .execute(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report reviewer assignment serialization lock"))?;

    let assigned = sqlx::query_scalar::<_, bool>(
        r#"SELECT EXISTS(
             SELECT 1 FROM assessment_reports r
             JOIN engagement_assignments ea
               ON ea.tenant_id=r.tenant_id AND ea.engagement_id=r.engagement_id
             JOIN memberships m
               ON m.tenant_id=ea.tenant_id AND m.id=ea.membership_id
            WHERE r.tenant_id=$1::uuid AND r.id=$2::uuid
              AND m.user_id=$3::uuid AND m.role='reviewer' AND m.status='active'
              AND ea.assignment_role='reviewer' AND ea.status='active'
           )"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(report_id)
    .bind(&scoped.tenant.user_id)
    .fetch_one(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report reviewer assignment"))?;
    if assigned {
        Ok(())
    } else {
        Err(StatusCode::FORBIDDEN)
    }
}

pub async fn approve(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, report_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&report_id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped = context(&state, &principal, &tenant_id).await?;
    let role = scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?;
    if !can_decide_report(role) {
        return Err(StatusCode::FORBIDDEN);
    }
    if role == TenantRole::Reviewer {
        ensure_reviewer_assignment(&mut scoped, &report_id).await?;
    }
    let current_status = lock_report_status(&mut scoped, &report_id).await?;
    let next_status = evidence_contract::ReportStatus::Approved;
    if !current_status.can_transition_to(next_status) {
        return Err(StatusCode::CONFLICT);
    }
    let changed = sqlx::query_scalar::<_, String>(
        "UPDATE assessment_reports SET status=$4,approved_by=$3::uuid,approved_at=now() WHERE tenant_id=$1::uuid AND id=$2::uuid AND status=$5 AND generated_by<>$3::uuid RETURNING id::text"
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&report_id)
    .bind(&scoped.tenant.user_id)
    .bind(next_status.as_str())
    .bind(current_status.as_str())
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report approve"))?;
    if changed.is_none() {
        return Err(StatusCode::CONFLICT);
    }
    record_report_audit(&mut scoped, &report_id, "report.approved").await?;
    scoped
        .tx
        .commit()
        .await
        .map_err(|e| map_error(e, "report approve commit"))?;
    Ok(Json(serde_json::json!({"status":"approved"})))
}

pub async fn reject(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, report_id)): Path<(String, String)>,
    payload: Result<Json<RejectReportRequest>, JsonRejection>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&tenant_id) || !is_uuid(&report_id) || !valid_rejection(&request) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped = context(&state, &principal, &tenant_id).await?;
    let role = scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?;
    if !can_decide_report(role) {
        return Err(StatusCode::FORBIDDEN);
    }
    if role == TenantRole::Reviewer {
        ensure_reviewer_assignment(&mut scoped, &report_id).await?;
    }
    let current_status = lock_report_status(&mut scoped, &report_id).await?;
    let next_status = evidence_contract::ReportStatus::Rejected;
    if !current_status.can_transition_to(next_status) {
        return Err(StatusCode::CONFLICT);
    }
    let changed = sqlx::query_scalar::<_, String>(
        "UPDATE assessment_reports SET status=$5,rejected_by=$3::uuid,rejected_at=now(),rejection_reason=$4 WHERE tenant_id=$1::uuid AND id=$2::uuid AND status=$6 AND generated_by<>$3::uuid RETURNING id::text"
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&report_id)
    .bind(&scoped.tenant.user_id)
    .bind(request.reason.trim())
    .bind(next_status.as_str())
    .bind(current_status.as_str())
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report reject"))?;
    if changed.is_none() {
        return Err(StatusCode::CONFLICT);
    }
    record_report_audit(&mut scoped, &report_id, "report.rejected").await?;
    scoped
        .tx
        .commit()
        .await
        .map_err(|e| map_error(e, "report reject commit"))?;
    Ok(Json(serde_json::json!({"status":"rejected"})))
}

fn can_create_report(role: TenantRole) -> bool {
    role.can_assess()
}

fn can_submit_report(role: TenantRole) -> bool {
    role.can_manage_engagements()
}

fn can_decide_report(role: TenantRole) -> bool {
    role.can_review()
}

fn can_list_all_reports(role: TenantRole) -> bool {
    role != TenantRole::ClientViewer
}

fn can_preview(role: TenantRole, report_status: evidence_contract::ReportStatus) -> bool {
    role != TenantRole::ClientViewer || report_status == evidence_contract::ReportStatus::Published
}

fn can_publish_report(role: TenantRole, report_status: evidence_contract::ReportStatus) -> bool {
    role == TenantRole::TenantAdministrator
        && report_status == evidence_contract::ReportStatus::Approved
}

#[derive(Debug, FromRow)]
struct ReportPreviewMetadata {
    report_version: i32,
    status: String,
    generated_at: Option<String>,
    engagement_name: String,
    start_date: Option<String>,
    end_date: Option<String>,
}

#[derive(Debug, FromRow)]
struct PreviewFinding {
    title: String,
    description: String,
    severity: String,
    status: String,
    likelihood: Option<i16>,
    impact: Option<i16>,
}

#[derive(Debug, FromRow)]
struct PreviewControl {
    framework: String,
    control_code: String,
    title: String,
    status: String,
    maturity_level: Option<i16>,
    review_status: String,
}

fn html_escape(value: &str) -> String {
    let mut escaped = String::with_capacity(value.len());
    for character in value.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn contains_rtl_text(value: &str) -> bool {
    value.chars().any(|character| {
        matches!(
            character,
            '\u{0600}'..='\u{08ff}' | '\u{fb50}'..='\u{fdff}' | '\u{fe70}'..='\u{feff}'
        )
    })
}

pub async fn preview(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, report_id)): Path<(String, String)>,
) -> Result<axum::response::Response, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&report_id) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut scoped = context(&state, &principal, &tenant_id).await?;
    let role = scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?;

    let report = sqlx::query_as::<_, ReportPreviewMetadata>(
        r#"SELECT r.report_version, r.status,
                  to_char(r.generated_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"') AS generated_at,
                  e.name AS engagement_name, e.start_date::text AS start_date,
                  e.end_date::text AS end_date
             FROM assessment_reports r
             JOIN engagements e
               ON e.tenant_id = r.tenant_id AND e.id = r.engagement_id
            WHERE r.tenant_id = $1::uuid AND r.id = $2::uuid
            LIMIT 1"#
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&report_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_error(error, "report preview metadata"))?
    .ok_or(StatusCode::NOT_FOUND)?;

    let report_status =
        evidence_contract::ReportStatus::parse(&report.status).ok_or(StatusCode::NOT_FOUND)?;
    if !can_preview(role, report_status) {
        return Err(StatusCode::NOT_FOUND);
    }

    let findings = sqlx::query_as::<_, PreviewFinding>(
        r#"SELECT title, description, severity, status, likelihood, impact
             FROM findings
            WHERE tenant_id = $1::uuid
              AND engagement_id = (
                SELECT engagement_id FROM assessment_reports
                 WHERE tenant_id = $1::uuid AND id = $2::uuid
              )
            ORDER BY created_at DESC, id DESC
            LIMIT 500"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&report_id)
    .fetch_all(&mut *scoped.tx)
    .await
    .map_err(|error| map_error(error, "report preview findings"))?;

    let controls = sqlx::query_as::<_, PreviewControl>(
        r#"SELECT cd.framework, cd.control_code, cd.title, ca.status,
                  ca.maturity_level, ca.review_status
             FROM control_assessments ca
             JOIN control_definitions cd ON cd.id = ca.control_definition_id
            WHERE ca.tenant_id = $1::uuid
              AND ca.engagement_id = (
                SELECT engagement_id FROM assessment_reports
                 WHERE tenant_id = $1::uuid AND id = $2::uuid
              )
            ORDER BY cd.framework, cd.framework_version, cd.control_code, ca.id
            LIMIT 500"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&report_id)
    .fetch_all(&mut *scoped.tx)
    .await
    .map_err(|error| map_error(error, "report preview controls"))?;

    scoped
        .tx
        .commit()
        .await
        .map_err(|error| map_error(error, "report preview commit"))?;

    let finding_rows = findings
        .iter()
        .map(|finding| {
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&finding.severity),
                html_escape(&finding.title),
                html_escape(&finding.description),
                html_escape(&finding.status),
                finding
                    .likelihood
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "—".into()),
                finding
                    .impact
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "—".into()),
            )
        })
        .collect::<String>();

    let control_rows = controls
        .iter()
        .map(|control| {
            format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                html_escape(&control.framework),
                html_escape(&control.control_code),
                html_escape(&control.title),
                html_escape(&control.status),
                control
                    .maturity_level
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "—".into()),
                html_escape(&control.review_status),
            )
        })
        .collect::<String>();

    let finding_rows = if finding_rows.is_empty() {
        "<tr><td colspan=\"6\">No findings recorded.</td></tr>".to_string()
    } else {
        finding_rows
    };
    let control_rows = if control_rows.is_empty() {
        "<tr><td colspan=\"6\">No control assessments recorded.</td></tr>".to_string()
    } else {
        control_rows
    };

    let has_rtl_content = contains_rtl_text(&report.engagement_name)
        || findings.iter().any(|finding| {
            contains_rtl_text(&finding.title) || contains_rtl_text(&finding.description)
        })
        || controls.iter().any(|control| {
            contains_rtl_text(&control.framework)
                || contains_rtl_text(&control.control_code)
                || contains_rtl_text(&control.title)
        });
    let (document_language, document_direction) = if has_rtl_content {
        ("fa", "rtl")
    } else {
        ("en", "ltr")
    };

    let html = format!(
        r#"<!doctype html>
<html lang="{document_language}" dir="{document_direction}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security Assessment Report</title>
<style>
:root{{color-scheme:light}}body{{font:15px/1.65 Arial,sans-serif;max-width:1120px;margin:32px auto;padding:0 22px;color:#172033;text-align:start;direction:{document_direction}}}
h1,h2{{color:#17345b}}header{{border-bottom:2px solid #17345b;padding-bottom:18px;margin-bottom:28px}}
.meta{{color:#526176}}table{{border-collapse:collapse;width:100%;margin:14px 0 30px;table-layout:fixed}}
th,td{{border:1px solid #cbd5e1;padding:8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}}
th{{background:#edf2f7}}.notice{{border-left:4px solid #64748b;padding:10px 14px;background:#f8fafc;color:#334155}}
@media print{{body{{margin:0;max-width:none}}h2{{break-after:avoid}}tr{{break-inside:avoid}}}}
</style>
</head>
<body>
<header>
<h1>Security Assessment Report</h1>
<p class="meta">Version {version} · Status: {status}</p>
</header>
<h2>Engagement</h2>
<p>{engagement}</p>
<p class="meta">Start: {start} · End: {end} · Generated: {generated}</p>
<h2>Executive Summary</h2>
<p>Recorded findings: {finding_count}. Control assessments: {control_count}.</p>
<h2>Findings</h2>
<table><thead><tr><th>Severity</th><th>Title</th><th>Description</th><th>Status</th><th>Likelihood</th><th>Impact</th></tr></thead>
<tbody>{finding_rows}</tbody></table>
<h2>Control Assessments</h2>
<table><thead><tr><th>Framework</th><th>Code</th><th>Control</th><th>Status</th><th>Maturity</th><th>Review</th></tr></thead>
<tbody>{control_rows}</tbody></table>
<p class="notice"><strong>Preview only:</strong> This page reflects current records. It is not a signed, immutable, or archived report artifact. Publication remains disabled until private immutable storage is configured.</p>
</body></html>"#,
        version = report.report_version,
        status = html_escape(&report.status),
        engagement = html_escape(&report.engagement_name),
        start = html_escape(report.start_date.as_deref().unwrap_or("Not set")),
        end = html_escape(report.end_date.as_deref().unwrap_or("Not set")),
        generated = html_escape(report.generated_at.as_deref().unwrap_or("Not recorded")),
        finding_count = findings.len(),
        control_count = controls.len(),
        finding_rows = finding_rows,
        control_rows = control_rows,
    );

    let mut response = Html(html).into_response();
    apply_preview_security_headers(&mut response);
    Ok(response)
}

fn apply_preview_security_headers(response: &mut axum::response::Response) {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store, private"));
    headers.insert(
        "x-content-type-options",
        HeaderValue::from_static("nosniff"),
    );
    headers.insert("x-frame-options", HeaderValue::from_static("DENY"));
    headers.insert("referrer-policy", HeaderValue::from_static("no-referrer"));
    headers.insert(
        "permissions-policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), payment=(), usb=()"),
    );
    headers.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "x-permitted-cross-domain-policies",
        HeaderValue::from_static("none"),
    );
    headers.insert(
        "content-security-policy",
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; object-src 'none'",
        ),
    );
}

/// PDF export intentionally fails closed until deterministic Unicode rendering,
/// private immutable artifact storage, and signed publication are implemented.
pub async fn pdf(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, report_id)): Path<(String, String)>,
) -> Result<axum::response::Response, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&report_id) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut scoped = context(&state, &principal, &tenant_id).await?;
    let role = scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?;

    let report = sqlx::query_as::<_, ReportPreviewMetadata>(
        r#"SELECT r.report_version, r.status,
                  to_char(r.generated_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"') AS generated_at,
                  e.name AS engagement_name, e.start_date::text AS start_date,
                  e.end_date::text AS end_date
             FROM assessment_reports r
             JOIN engagements e
               ON e.tenant_id = r.tenant_id AND e.id = r.engagement_id
            WHERE r.tenant_id = $1::uuid AND r.id = $2::uuid
            LIMIT 1"#
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&report_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_error(error, "report PDF metadata"))?
    .ok_or(StatusCode::NOT_FOUND)?;

    let report_status =
        evidence_contract::ReportStatus::parse(&report.status).ok_or(StatusCode::NOT_FOUND)?;
    if !can_preview(role, report_status) {
        return Err(StatusCode::NOT_FOUND);
    }

    let findings = sqlx::query_as::<_, PreviewFinding>(
        r#"SELECT title, description, severity, status, likelihood, impact
             FROM findings
            WHERE tenant_id = $1::uuid
              AND engagement_id = (
                SELECT engagement_id FROM assessment_reports
                 WHERE tenant_id = $1::uuid AND id = $2::uuid
              )
            ORDER BY created_at DESC, id DESC
            LIMIT 500"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&report_id)
    .fetch_all(&mut *scoped.tx)
    .await
    .map_err(|error| map_error(error, "report PDF findings"))?;

    let controls = sqlx::query_as::<_, PreviewControl>(
        r#"SELECT cd.framework, cd.control_code, cd.title, ca.status,
                  ca.maturity_level, ca.review_status
             FROM control_assessments ca
             JOIN control_definitions cd ON cd.id = ca.control_definition_id
            WHERE ca.tenant_id = $1::uuid
              AND ca.engagement_id = (
                SELECT engagement_id FROM assessment_reports
                 WHERE tenant_id = $1::uuid AND id = $2::uuid
              )
            ORDER BY cd.framework, cd.framework_version, cd.control_code, ca.id
            LIMIT 500"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&report_id)
    .fetch_all(&mut *scoped.tx)
    .await
    .map_err(|error| map_error(error, "report PDF controls"))?;

    // The current built-in PDF font cannot render Persian or other non-ASCII text.
    // Fail closed rather than silently replacing report content with question marks.
    if !pdf_content_supported(&report, &findings, &controls) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }

    // Render and validate the document before recording a successful export event.
    // This prevents the audit log from claiming success if the renderer fails.
    let pdf_bytes = render_report_pdf(&report_id, &report, &findings, &controls);
    if !pdf_bytes.starts_with(b"%PDF-") {
        tracing::error!(
            report_id,
            "report PDF renderer returned an invalid document"
        );
        return Err(StatusCode::INTERNAL_SERVER_ERROR);
    }

    sqlx::query("SELECT public.app_record_report_audit($1::uuid, $2)")
        .bind(&report_id)
        .bind("report.pdf_generated")
        .execute(&mut *scoped.tx)
        .await
        .map_err(|error| map_error(error, "report PDF audit event"))?;

    scoped
        .tx
        .commit()
        .await
        .map_err(|error| map_error(error, "report PDF commit"))?;
    let mut response = axum::response::Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, "application/pdf")
        .header(CACHE_CONTROL, "no-store, private")
        .header(
            CONTENT_DISPOSITION,
            format!("attachment; filename=\"global-line-assessment-{report_id}.pdf\""),
        )
        .body(Body::from(pdf_bytes))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    apply_preview_security_headers(&mut response);
    Ok(response)
}

struct PdfPageBuilder {
    pages: Vec<PdfPage>,
    operations: Vec<Op>,
    y: f32,
}

impl PdfPageBuilder {
    fn new() -> Self {
        Self {
            pages: Vec::new(),
            operations: vec![Op::StartTextSection],
            y: 276.0,
        }
    }

    fn finish_page(&mut self) {
        self.operations.push(Op::EndTextSection);
        self.pages.push(PdfPage::new(
            Mm(210.0),
            Mm(297.0),
            std::mem::take(&mut self.operations),
        ));
    }

    fn next_page(&mut self) {
        self.finish_page();
        self.operations = vec![Op::StartTextSection];
        self.y = 276.0;
    }

    fn line(&mut self, text: &str, size: f32, bold: bool) {
        if self.y < 18.0 {
            self.next_page();
        }
        let font = if bold {
            BuiltinFont::HelveticaBold
        } else {
            BuiltinFont::Helvetica
        };
        let safe_text = pdf_printable(text);
        self.operations.push(Op::SetTextCursor {
            pos: Point::new(Mm(17.0), Mm(self.y)),
        });
        self.operations.push(Op::SetFont {
            font: printpdf::PdfFontHandle::Builtin(font),
            size: Pt(size),
        });
        self.operations.push(Op::ShowText {
            items: vec![TextItem::Text(safe_text)],
        });
        self.y -= (size * 0.48).max(4.5) + 2.0;
    }

    fn paragraph(&mut self, text: &str, size: f32) {
        for line in wrap_pdf_text(&pdf_printable(text), 86) {
            self.line(&line, size, false);
        }
    }

    fn heading(&mut self, text: &str) {
        self.y -= 2.0;
        self.line(text, 13.0, true);
        self.y -= 1.0;
    }

    fn finish(mut self) -> Vec<PdfPage> {
        self.finish_page();
        self.pages
    }
}

fn pdf_printable(value: &str) -> String {
    value
        .chars()
        .map(|character| {
            if character.is_ascii_graphic() || character == ' ' {
                character
            } else {
                '?'
            }
        })
        .collect()
}

fn pdf_content_supported(
    report: &ReportPreviewMetadata,
    findings: &[PreviewFinding],
    controls: &[PreviewControl],
) -> bool {
    let mut values = vec![
        report.status.as_str(),
        report.generated_at.as_deref().unwrap_or(""),
        report.engagement_name.as_str(),
        report.start_date.as_deref().unwrap_or(""),
        report.end_date.as_deref().unwrap_or(""),
    ];

    for finding in findings {
        values.extend([
            finding.title.as_str(),
            finding.description.as_str(),
            finding.severity.as_str(),
            finding.status.as_str(),
        ]);
    }

    for control in controls {
        values.extend([
            control.framework.as_str(),
            control.control_code.as_str(),
            control.title.as_str(),
            control.status.as_str(),
            control.review_status.as_str(),
        ]);
    }

    values.into_iter().all(str::is_ascii)
}

fn wrap_pdf_text(value: &str, max_chars: usize) -> Vec<String> {
    let limit = max_chars.max(1);
    let mut lines = Vec::new();

    for paragraph in value.lines() {
        let mut current = String::new();

        for word in paragraph.split_whitespace() {
            let word_len = word.chars().count();

            if word_len > limit {
                if !current.is_empty() {
                    lines.push(std::mem::take(&mut current));
                }

                let characters = word.chars().collect::<Vec<_>>();
                let mut chunks = characters.chunks(limit).peekable();
                while let Some(chunk) = chunks.next() {
                    let part = chunk.iter().copied().collect::<String>();
                    if chunks.peek().is_some() {
                        lines.push(part);
                    } else {
                        current = part;
                    }
                }
            } else if current.is_empty() {
                current.push_str(word);
            } else if current.chars().count() + 1 + word_len <= limit {
                current.push(' ');
                current.push_str(word);
            } else {
                lines.push(std::mem::take(&mut current));
                current.push_str(word);
            }
        }

        if !current.is_empty() {
            lines.push(current);
        }
    }

    if lines.is_empty() {
        lines.push(String::new());
    }

    lines
}

fn render_report_pdf(
    report_id: &str,
    report: &ReportPreviewMetadata,
    findings: &[PreviewFinding],
    controls: &[PreviewControl],
) -> Vec<u8> {
    let mut page = PdfPageBuilder::new();
    page.line("GLOBAL LINE LTD", 20.0, true);
    page.line("SECURITY ASSESSMENT REPORT", 15.0, true);
    page.line(&format!("Report ID: {report_id}"), 9.0, false);
    page.line(
        &format!(
            "Version: {} | Status: {}",
            report.report_version, report.status
        ),
        9.0,
        false,
    );
    page.line(
        &format!(
            "Generated: {}",
            report.generated_at.as_deref().unwrap_or("Not recorded")
        ),
        9.0,
        false,
    );
    page.heading("Engagement");
    page.paragraph(&report.engagement_name, 10.0);
    page.paragraph(
        &format!(
            "Start: {} | End: {}",
            report.start_date.as_deref().unwrap_or("Not set"),
            report.end_date.as_deref().unwrap_or("Not set")
        ),
        9.0,
    );
    page.heading("Executive Summary");
    page.line(
        &format!("Recorded findings: {}", findings.len()),
        10.0,
        false,
    );
    page.line(
        &format!("Control assessments: {}", controls.len()),
        10.0,
        false,
    );
    page.heading("Findings");
    if findings.is_empty() {
        page.line("No findings recorded.", 9.0, false);
    }
    for (index, finding) in findings.iter().enumerate() {
        page.paragraph(
            &format!("{}. [{}] {}", index + 1, finding.severity, finding.title),
            10.0,
        );
        page.paragraph(&finding.description, 9.0);
        page.paragraph(
            &format!(
                "Status: {} | Likelihood: {} | Impact: {}",
                finding.status,
                finding
                    .likelihood
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "N/A".into()),
                finding
                    .impact
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "N/A".into())
            ),
            9.0,
        );
    }

    page.next_page();
    page.heading("Control Assessments");
    if controls.is_empty() {
        page.line("No control assessments recorded.", 9.0, false);
    }
    for (index, control) in controls.iter().enumerate() {
        page.paragraph(
            &format!(
                "{}. {} / {}",
                index + 1,
                control.framework,
                control.control_code
            ),
            10.0,
        );
        page.paragraph(&control.title, 9.0);
        page.paragraph(
            &format!(
                "Status: {} | Maturity: {} | Review: {}",
                control.status,
                control
                    .maturity_level
                    .map(|value| value.to_string())
                    .unwrap_or_else(|| "N/A".into()),
                control.review_status
            ),
            9.0,
        );
    }
    page.heading("Notice");
    page.paragraph(
        "On-demand PDF export. This file is not digitally signed or stored as an immutable archive.",
        9.0,
    );

    let mut warnings = Vec::new();
    PdfDocument::new(&format!(
        "Global Line Assessment Report v{}",
        report.report_version
    ))
    .with_pages(page.finish())
    .save(&PdfSaveOptions::default(), &mut warnings)
}

pub async fn publish_disabled(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, report_id)): Path<(String, String)>,
) -> Result<StatusCode, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&report_id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped = context(&state, &principal, &tenant_id).await?;
    let role = scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?;
    if role != TenantRole::TenantAdministrator {
        return Err(StatusCode::FORBIDDEN);
    }

    let status = sqlx::query_scalar::<_, String>(
        "SELECT status FROM assessment_reports WHERE tenant_id=$1::uuid AND id=$2::uuid",
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&report_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_error(error, "report publication precondition lookup"))?
    .ok_or(StatusCode::NOT_FOUND)?;

    let status = evidence_contract::ReportStatus::parse(&status).ok_or(StatusCode::CONFLICT)?;
    if !can_publish_report(role, status) {
        return Err(StatusCode::CONFLICT);
    }

    scoped
        .tx
        .commit()
        .await
        .map_err(|e| map_error(e, "report publish guard commit"))?;
    Err(StatusCode::SERVICE_UNAVAILABLE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn report_json_preserves_legacy_postgres_snake_case_contract() {
        let report = AssessmentReport {
            id: "33333333-3333-4333-8333-333333333333".into(),
            engagement_id: "22222222-2222-4222-8222-222222222222".into(),
            report_version: 3,
            status: "draft".into(),
            generated_by: None,
            approved_by: None,
            rejected_by: None,
            rejection_reason: None,
            generated_at: None,
            approved_at: None,
            rejected_at: None,
            created_at: "2026-12-28T00:00:00Z".into(),
        };
        let value = serde_json::to_value(report).expect("report serializes");
        assert_eq!(value["report_version"], 3);
        assert!(value.get("reportVersion").is_none());
        assert!(value.get("engagement_id").is_some());
        assert!(value.get("engagementId").is_none());
    }

    #[test]
    fn report_create_json_matches_legacy_insert_projection_exactly() {
        let item = ReportCreateItem {
            id: "33333333-3333-4333-8333-333333333333".into(),
            engagement_id: "22222222-2222-4222-8222-222222222222".into(),
            report_version: 1,
            status: "draft".into(),
            generated_by: Some("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".into()),
            generated_at: Some("2026-12-28T00:00:00Z".into()),
            created_at: "2026-12-28T00:00:00Z".into(),
        };
        let value = serde_json::to_value(ReportResponse {
            item,
            note: "Report workflow record created.",
        })
        .expect("create response serializes");
        let row = &value["item"];
        for field in [
            "id",
            "engagement_id",
            "report_version",
            "status",
            "generated_by",
            "generated_at",
            "created_at",
        ] {
            assert!(row.get(field).is_some(), "missing legacy field {field}");
        }
        for field in [
            "approved_by",
            "approved_at",
            "rejected_by",
            "rejected_at",
            "rejection_reason",
            "reportVersion",
        ] {
            assert!(row.get(field).is_none(), "unexpected create field {field}");
        }
        assert!(value.get("note").is_some());
    }

    #[test]
    fn report_list_json_matches_legacy_fields_and_excludes_internal_rejection_data() {
        let item = ReportListItem {
            id: "33333333-3333-4333-8333-333333333333".into(),
            engagement_id: "22222222-2222-4222-8222-222222222222".into(),
            report_version: 2,
            status: "published".into(),
            generated_by: None,
            approved_by: None,
            generated_at: None,
            approved_at: None,
            created_at: "2026-12-28T00:00:00Z".into(),
        };
        let value =
            serde_json::to_value(ReportList { items: vec![item] }).expect("list serializes");
        let row = &value["items"][0];
        for field in [
            "id",
            "engagement_id",
            "report_version",
            "status",
            "generated_by",
            "approved_by",
            "generated_at",
            "approved_at",
            "created_at",
        ] {
            assert!(row.get(field).is_some(), "missing legacy field {field}");
        }
        for field in [
            "rejected_by",
            "rejection_reason",
            "rejected_at",
            "engagementId",
            "reportVersion",
        ] {
            assert!(row.get(field).is_none(), "unexpected field {field}");
        }
    }

    #[test]
    fn report_workflow_role_matrix_matches_database_guard() {
        let cases = [
            (TenantRole::TenantAdministrator, true, true, true),
            (TenantRole::EngagementManager, true, true, false),
            (TenantRole::Assessor, true, false, false),
            (TenantRole::Reviewer, false, false, true),
            (TenantRole::ClientViewer, false, false, false),
        ];
        for (role, create, submit, decide) in cases {
            assert_eq!(can_create_report(role), create, "create: {role:?}");
            assert_eq!(can_submit_report(role), submit, "submit: {role:?}");
            assert_eq!(can_decide_report(role), decide, "decide: {role:?}");
        }
    }

    #[test]
    fn report_list_visibility_is_restricted_for_client_viewers() {
        assert!(!can_list_all_reports(TenantRole::ClientViewer));
        for role in [
            TenantRole::TenantAdministrator,
            TenantRole::EngagementManager,
            TenantRole::Assessor,
            TenantRole::Reviewer,
        ] {
            assert!(can_list_all_reports(role));
        }
    }

    #[test]
    fn rejection_reason_is_required_and_bounded() {
        assert!(valid_rejection(&RejectReportRequest {
            reason: "Evidence is incomplete.".into()
        }));
        assert!(!valid_rejection(&RejectReportRequest {
            reason: "no".into()
        }));
        assert!(!valid_rejection(&RejectReportRequest {
            reason: "x".repeat(2001)
        }));
    }

    #[test]
    fn rejection_reason_uses_trimmed_unicode_character_boundaries() {
        // Five Unicode scalar values satisfy the minimum; surrounding
        // whitespace does not inflate the accepted reason length.
        assert!(valid_rejection(&RejectReportRequest {
            reason: "  علت‌۱  ".into()
        }));
        assert!(!valid_rejection(&RejectReportRequest {
            reason: "  abc  ".into()
        }));
        assert!(!valid_rejection(&RejectReportRequest {
            reason: "     ".into()
        }));
    }

    #[test]
    fn rejection_reason_enforces_unicode_maximum_after_trimming() {
        let maximum = format!(" {} ", "ع".repeat(2000));
        let too_long = "ع".repeat(2001);
        assert!(valid_rejection(&RejectReportRequest { reason: maximum }));
        assert!(!valid_rejection(&RejectReportRequest { reason: too_long }));
    }

    #[test]
    fn publication_requires_tenant_administrator_and_approved_status() {
        assert!(can_publish_report(
            TenantRole::TenantAdministrator,
            evidence_contract::ReportStatus::Approved
        ));

        for role in [
            TenantRole::EngagementManager,
            TenantRole::Assessor,
            TenantRole::Reviewer,
            TenantRole::ClientViewer,
        ] {
            assert!(
                !can_publish_report(role, evidence_contract::ReportStatus::Approved),
                "non-administrator role {role:?} must not publish"
            );
        }

        for status in [
            evidence_contract::ReportStatus::Draft,
            evidence_contract::ReportStatus::InReview,
            evidence_contract::ReportStatus::Rejected,
            evidence_contract::ReportStatus::Published,
            evidence_contract::ReportStatus::Withdrawn,
        ] {
            assert!(!can_publish_report(TenantRole::TenantAdministrator, status));
        }
        for status in ["APPROVED", "", "unknown"] {
            assert!(evidence_contract::ReportStatus::parse(status).is_none());
        }
        assert_eq!(
            evidence_contract::ReportStatus::parse("withdrawn"),
            Some(evidence_contract::ReportStatus::Withdrawn)
        );
    }

    #[test]
    fn client_viewers_can_preview_only_published_reports() {
        for status in [
            evidence_contract::ReportStatus::Draft,
            evidence_contract::ReportStatus::InReview,
            evidence_contract::ReportStatus::Approved,
            evidence_contract::ReportStatus::Rejected,
        ] {
            assert!(!can_preview(TenantRole::ClientViewer, status));
        }
        assert!(can_preview(
            TenantRole::ClientViewer,
            evidence_contract::ReportStatus::Published
        ));
    }

    #[test]
    fn internal_tenant_roles_can_preview_non_published_reports() {
        for role in [
            TenantRole::TenantAdministrator,
            TenantRole::EngagementManager,
            TenantRole::Assessor,
            TenantRole::Reviewer,
        ] {
            assert!(can_preview(role, evidence_contract::ReportStatus::Draft));
            assert!(can_preview(role, evidence_contract::ReportStatus::InReview));
        }
    }

    #[test]
    fn report_preview_sets_private_and_browser_security_headers() {
        let mut response = Html("<html><body>preview</body></html>").into_response();
        apply_preview_security_headers(&mut response);
        let headers = response.headers();

        assert_eq!(headers.get(CACHE_CONTROL).unwrap(), "no-store, private");
        assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
        assert_eq!(
            headers.get("permissions-policy").unwrap(),
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        );
        assert_eq!(
            headers.get("cross-origin-resource-policy").unwrap(),
            "same-origin"
        );
        assert_eq!(
            headers.get("x-permitted-cross-domain-policies").unwrap(),
            "none"
        );
        let csp = headers
            .get("content-security-policy")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("object-src 'none'"));
    }

    #[test]
    fn report_pdf_renderer_returns_a_valid_pdf_document() {
        let report = ReportPreviewMetadata {
            report_version: 2,
            status: "approved".into(),
            generated_at: Some("2026-12-28T00:00:00Z".into()),
            engagement_name: "Annual security review".into(),
            start_date: Some("2026-01-01".into()),
            end_date: Some("2026-12-31".into()),
        };
        let bytes = render_report_pdf("33333333-3333-4333-8333-333333333333", &report, &[], &[]);
        assert!(bytes.starts_with(b"%PDF-"));
        assert!(bytes.len() > 500);
    }

    #[test]
    fn pdf_export_rejects_non_ascii_report_content_until_unicode_fonts_are_supported() {
        let report = ReportPreviewMetadata {
            report_version: 1,
            status: "approved".into(),
            generated_at: None,
            engagement_name: "ارزیابی امنیت".into(),
            start_date: None,
            end_date: None,
        };
        assert!(!pdf_content_supported(&report, &[], &[]));

        let ascii_report = ReportPreviewMetadata {
            engagement_name: "Security assessment".into(),
            ..report
        };
        assert!(pdf_content_supported(&ascii_report, &[], &[]));
    }

    #[test]
    fn pdf_export_checks_every_report_metadata_field_for_unicode() {
        let base = ReportPreviewMetadata {
            report_version: 1,
            status: "approved".into(),
            generated_at: Some("2026-12-28T00:00:00Z".into()),
            engagement_name: "Security assessment".into(),
            start_date: Some("2026-01-01".into()),
            end_date: Some("2026-12-31".into()),
        };
        assert!(pdf_content_supported(&base, &[], &[]));

        let non_ascii_status = ReportPreviewMetadata {
            status: "موافق".into(),
            ..base
        };
        assert!(!pdf_content_supported(&non_ascii_status, &[], &[]));

        let non_ascii_timestamp = ReportPreviewMetadata {
            generated_at: Some("زمان ثبت".into()),
            ..ReportPreviewMetadata {
                report_version: 1,
                status: "approved".into(),
                generated_at: None,
                engagement_name: "Security assessment".into(),
                start_date: Some("2026-01-01".into()),
                end_date: Some("2026-12-31".into()),
            }
        };
        assert!(!pdf_content_supported(&non_ascii_timestamp, &[], &[]));
    }

    #[test]
    fn pdf_export_rejects_unicode_in_every_rendered_report_field() {
        let report_cases = [
            ("status", "موافق", None, "Security assessment", None, None),
            (
                "generated_at",
                "approved",
                Some("زمان ثبت"),
                "Security assessment",
                None,
                None,
            ),
            (
                "engagement_name",
                "approved",
                None,
                "ارزیابی امنیت",
                None,
                None,
            ),
            (
                "start_date",
                "approved",
                None,
                "Security assessment",
                Some("۱۴۰۵-۰۱-۰۱"),
                None,
            ),
            (
                "end_date",
                "approved",
                None,
                "Security assessment",
                None,
                Some("۱۴۰۵-۱۲-۲۹"),
            ),
        ];

        for (field, status, generated_at, engagement_name, start_date, end_date) in report_cases {
            let report = ReportPreviewMetadata {
                report_version: 1,
                status: status.into(),
                generated_at: generated_at.map(str::to_owned),
                engagement_name: engagement_name.into(),
                start_date: start_date.map(str::to_owned),
                end_date: end_date.map(str::to_owned),
            };
            assert!(
                !pdf_content_supported(&report, &[], &[]),
                "Unicode in report {field} must block export"
            );
        }

        let report = ReportPreviewMetadata {
            report_version: 1,
            status: "approved".into(),
            generated_at: Some("2026-12-28T00:00:00Z".into()),
            engagement_name: "Security assessment".into(),
            start_date: Some("2026-01-01".into()),
            end_date: Some("2026-12-31".into()),
        };
        let finding_with =
            |title: &str, description: &str, severity: &str, status: &str| PreviewFinding {
                title: title.into(),
                description: description.into(),
                severity: severity.into(),
                status: status.into(),
                likelihood: Some(3),
                impact: Some(4),
            };
        let finding_cases = [
            ("title", "آسیب‌پذیری", "Description", "high", "open"),
            (
                "description",
                "Weak access",
                "شرح آسیب‌پذیری",
                "high",
                "open",
            ),
            ("severity", "Weak access", "Description", "شدید", "open"),
            ("status", "Weak access", "Description", "high", "باز"),
        ];

        for (field, title, description, severity, status) in finding_cases {
            let finding = finding_with(title, description, severity, status);
            assert!(
                !pdf_content_supported(&report, &[finding], &[]),
                "Unicode in finding {field} must block export"
            );
        }

        let control_with = |framework: &str,
                            control_code: &str,
                            title: &str,
                            status: &str,
                            review_status: &str| {
            PreviewControl {
                framework: framework.into(),
                control_code: control_code.into(),
                title: title.into(),
                status: status.into(),
                maturity_level: Some(3),
                review_status: review_status.into(),
            }
        };
        let control_cases = [
            (
                "framework",
                "استاندارد",
                "A.5",
                "Access control",
                "implemented",
                "reviewed",
            ),
            (
                "control_code",
                "ISO",
                "کنترل-۵",
                "Access control",
                "implemented",
                "reviewed",
            ),
            (
                "title",
                "ISO",
                "A.5",
                "کنترل دسترسی",
                "implemented",
                "reviewed",
            ),
            (
                "status",
                "ISO",
                "A.5",
                "Access control",
                "تکمیل‌شده",
                "reviewed",
            ),
            (
                "review_status",
                "ISO",
                "A.5",
                "Access control",
                "implemented",
                "بازبینی‌شده",
            ),
        ];

        for (field, framework, control_code, title, status, review_status) in control_cases {
            let control = control_with(framework, control_code, title, status, review_status);
            assert!(
                !pdf_content_supported(&report, &[], &[control]),
                "Unicode in control {field} must block export"
            );
        }

        let ascii_finding = finding_with("Weak access", "Description", "high", "open");
        let ascii_control = control_with("ISO", "A.5", "Access control", "implemented", "reviewed");
        assert!(pdf_content_supported(
            &report,
            &[ascii_finding],
            &[ascii_control]
        ));
    }

    #[test]
    fn pdf_text_is_safely_normalized_for_the_builtin_helvetica_font() {
        assert_eq!(pdf_printable("Report 2026 — آزمون"), "Report 2026 ? ?????");
        assert_eq!(
            wrap_pdf_text("alpha beta gamma", 10),
            vec!["alpha beta", "gamma"]
        );
        assert_eq!(
            wrap_pdf_text("abcdefghijklmnop", 5),
            vec!["abcde", "fghij", "klmno", "p"]
        );
        assert_eq!(wrap_pdf_text("سلامدنیا", 3), vec!["سلا", "مدن", "یا"]);
        assert_eq!(
            wrap_pdf_text("longword", 0),
            vec!["l", "o", "n", "g", "w", "o", "r", "d"]
        );
    }

    #[test]
    fn pdf_response_security_headers_are_not_cacheable() {
        let mut response = StatusCode::OK.into_response();
        apply_preview_security_headers(&mut response);
        let headers = response.headers();
        assert_eq!(headers.get(CACHE_CONTROL).unwrap(), "no-store, private");
        assert_eq!(headers.get("x-content-type-options").unwrap(), "nosniff");
        assert_eq!(headers.get("x-frame-options").unwrap(), "DENY");
        assert_eq!(headers.get("referrer-policy").unwrap(), "no-referrer");
        assert_eq!(
            headers.get("cross-origin-resource-policy").unwrap(),
            "same-origin"
        );
        assert_eq!(
            headers.get("permissions-policy").unwrap(),
            "camera=(), microphone=(), geolocation=(), payment=(), usb=()"
        );
    }

    #[test]
    fn report_preview_direction_detection_supports_persian_arabic_and_latin() {
        assert!(contains_rtl_text("ارزیابی امنیتی"));
        assert!(contains_rtl_text("اختبار أمني"));
        assert!(!contains_rtl_text("Security assessment"));
        assert!(!contains_rtl_text("Global Line 2027"));
    }

    #[test]
    fn html_preview_escapes_untrusted_report_content() {
        assert_eq!(
            html_escape("<script>alert('x')</script> & \"quoted\""),
            "&lt;script&gt;alert(&#39;x&#39;)&lt;/script&gt; &amp; &quot;quoted&quot;"
        );
    }

    #[test]
    fn report_rejection_length_matches_zod_utf16_code_unit_semantics() {
        let request = |reason: &str| RejectReportRequest {
            reason: reason.to_owned(),
        };

        assert!(
            !valid_rejection(&request("😀😀")),
            "two emoji occupy four UTF-16 code units"
        );
        assert!(
            valid_rejection(&request("😀😀😀")),
            "three emoji occupy six UTF-16 code units"
        );
        assert!(
            valid_rejection(&request(&"😀".repeat(1000))),
            "2000 UTF-16 code units are accepted"
        );
        assert!(
            !valid_rejection(&request(&"😀".repeat(1001))),
            "2002 UTF-16 code units exceed the limit"
        );
        assert!(valid_rejection(&request("  valid rejection reason  ")));
        assert!(
            !valid_rejection(&request("    ")),
            "trimmed whitespace-only input is rejected"
        );
    }
}
