use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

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

#[derive(Debug, Serialize)]
pub struct ReportList { pub items: Vec<AssessmentReport> }
#[derive(Debug, Serialize)]
pub struct ReportResponse { pub item: AssessmentReport }

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectReportRequest { pub reason: String }

fn valid_rejection(request: &RejectReportRequest) -> bool {
    (5..=2000).contains(&request.reason.trim().chars().count())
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

const REPORT_SELECT: &str = r#"
    SELECT id::text AS id, engagement_id::text AS engagement_id, report_version, status,
           generated_by::text AS generated_by, approved_by::text AS approved_by,
           rejected_by::text AS rejected_by, rejection_reason,
           to_char(generated_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS generated_at,
           to_char(approved_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS approved_at,
           to_char(rejected_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS rejected_at,
           to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
      FROM assessment_reports
"#;

pub async fn list(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
) -> Result<Json<ReportList>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) { return Err(StatusCode::BAD_REQUEST); }
    let mut scoped = context(&state, &principal, &tenant_id).await?;
    scoped.tenant.checked_role().map_err(|_| StatusCode::FORBIDDEN)?;
    let items = sqlx::query_as::<_, AssessmentReport>(&format!(
        "{REPORT_SELECT} WHERE tenant_id=$1::uuid AND engagement_id=$2::uuid ORDER BY report_version DESC LIMIT 100"
    ))
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .fetch_all(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report list"))?;
    scoped.tx.commit().await.map_err(|e| map_error(e, "report list commit"))?;
    Ok(Json(ReportList { items }))
}

pub async fn create(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
) -> Result<(StatusCode, Json<ReportResponse>), StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) { return Err(StatusCode::BAD_REQUEST); }
    let mut scoped = context(&state, &principal, &tenant_id).await?;
    if !scoped.tenant.checked_role().map_err(|_| StatusCode::FORBIDDEN)?.can_assess() {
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
    if !eligible { return Err(StatusCode::NOT_FOUND); }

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

    let item = sqlx::query_as::<_, AssessmentReport>(&format!(
        "{REPORT_SELECT} WHERE false"
    ));
    let _ = item; // Keep the response projection defined once in REPORT_SELECT.
    let item = sqlx::query_as::<_, AssessmentReport>(
        r#"INSERT INTO assessment_reports (tenant_id, engagement_id, report_version, status, generated_by, generated_at)
           VALUES ($1::uuid,$2::uuid,$3,'draft',$4::uuid,now())
           RETURNING id::text AS id, engagement_id::text AS engagement_id, report_version, status,
             generated_by::text AS generated_by, approved_by::text AS approved_by,
             rejected_by::text AS rejected_by, rejection_reason,
             to_char(generated_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS generated_at,
             to_char(approved_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS approved_at,
             to_char(rejected_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS rejected_at,
             to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at"#
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .bind(next_version)
    .bind(&scoped.tenant.user_id)
    .fetch_one(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report create"))?;
    scoped.tx.commit().await.map_err(|e| map_error(e, "report create commit"))?;
    Ok((StatusCode::CREATED, Json(ReportResponse { item })))
}

pub async fn submit(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, report_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&report_id) { return Err(StatusCode::BAD_REQUEST); }
    let mut scoped = context(&state, &principal, &tenant_id).await?;
    if !scoped.tenant.checked_role().map_err(|_| StatusCode::FORBIDDEN)?.can_manage_engagements() {
        return Err(StatusCode::FORBIDDEN);
    }
    let changed = sqlx::query_scalar::<_, String>(
        "UPDATE assessment_reports SET status='in_review' WHERE tenant_id=$1::uuid AND id=$2::uuid AND status='draft' RETURNING id::text"
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&report_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report submit"))?;
    if changed.is_none() { return Err(StatusCode::CONFLICT); }
    scoped.tx.commit().await.map_err(|e| map_error(e, "report submit commit"))?;
    Ok(Json(serde_json::json!({"status":"in_review"})))
}

async fn ensure_reviewer_assignment(
    scoped: &mut crate::tenant_context::TenantScopedTransaction,
    report_id: &str,
) -> Result<(), StatusCode> {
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
           )"#
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(report_id)
    .bind(&scoped.tenant.user_id)
    .fetch_one(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report reviewer assignment"))?;
    if assigned { Ok(()) } else { Err(StatusCode::FORBIDDEN) }
}

pub async fn approve(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, report_id)): Path<(String, String)>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&report_id) { return Err(StatusCode::BAD_REQUEST); }
    let mut scoped = context(&state, &principal, &tenant_id).await?;
    let role = scoped.tenant.checked_role().map_err(|_| StatusCode::FORBIDDEN)?;
    if !role.can_review() { return Err(StatusCode::FORBIDDEN); }
    if role == TenantRole::Reviewer { ensure_reviewer_assignment(&mut scoped, &report_id).await?; }
    let changed = sqlx::query_scalar::<_, String>(
        "UPDATE assessment_reports SET status='approved',approved_by=$3::uuid,approved_at=now() WHERE tenant_id=$1::uuid AND id=$2::uuid AND status='in_review' AND generated_by<>$3::uuid RETURNING id::text"
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&report_id)
    .bind(&scoped.tenant.user_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report approve"))?;
    if changed.is_none() { return Err(StatusCode::CONFLICT); }
    scoped.tx.commit().await.map_err(|e| map_error(e, "report approve commit"))?;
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
    let role = scoped.tenant.checked_role().map_err(|_| StatusCode::FORBIDDEN)?;
    if !role.can_review() { return Err(StatusCode::FORBIDDEN); }
    if role == TenantRole::Reviewer { ensure_reviewer_assignment(&mut scoped, &report_id).await?; }
    let changed = sqlx::query_scalar::<_, String>(
        "UPDATE assessment_reports SET status='rejected',rejected_by=$3::uuid,rejected_at=now(),rejection_reason=$4 WHERE tenant_id=$1::uuid AND id=$2::uuid AND status='in_review' AND generated_by<>$3::uuid RETURNING id::text"
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&report_id)
    .bind(&scoped.tenant.user_id)
    .bind(request.reason.trim())
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "report reject"))?;
    if changed.is_none() { return Err(StatusCode::CONFLICT); }
    scoped.tx.commit().await.map_err(|e| map_error(e, "report reject commit"))?;
    Ok(Json(serde_json::json!({"status":"rejected"})))
}

pub async fn publish_disabled(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, _report_id)): Path<(String, String)>,
) -> Result<StatusCode, StatusCode> {
    if !is_uuid(&tenant_id) { return Err(StatusCode::BAD_REQUEST); }
    let mut scoped = context(&state, &principal, &tenant_id).await?;
    if scoped.tenant.checked_role().map_err(|_| StatusCode::FORBIDDEN)? != TenantRole::TenantAdministrator {
        return Err(StatusCode::FORBIDDEN);
    }
    scoped.tx.commit().await.map_err(|e| map_error(e, "report publish guard"))?;
    Err(StatusCode::SERVICE_UNAVAILABLE)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejection_reason_is_required_and_bounded() {
        assert!(valid_rejection(&RejectReportRequest { reason: "Evidence is incomplete.".into() }));
        assert!(!valid_rejection(&RejectReportRequest { reason: "no".into() }));
        assert!(!valid_rejection(&RejectReportRequest { reason: "x".repeat(2001) }));
    }
}
