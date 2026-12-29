use axum::{Json, extract::{Path, State, rejection::JsonRejection}, http::StatusCode};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use crate::{
    auth::{AuthenticatedPrincipal, Principal},
    state::AppState,
    tenant_context::{TenantContextError, TenantRole, TenantScopedTransaction, begin_for_tenant, is_uuid},
};

#[derive(Debug, Serialize, FromRow)]
pub struct Finding {
    pub id: String,
    pub tenant_id: String,
    pub engagement_id: String,
    pub control_assessment_id: Option<String>,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub status: String,
    pub likelihood: Option<i16>,
    pub impact: Option<i16>,
    pub owner_user_id: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct FindingList { pub items: Vec<Finding> }
#[derive(Debug, Serialize)]
pub struct FindingResponse { pub item: Finding }

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateFindingRequest {
    pub title: String,
    pub description: String,
    pub severity: String,
    pub likelihood: Option<i16>,
    pub impact: Option<i16>,
    pub control_assessment_id: Option<String>,
    pub owner_user_id: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateFindingRequest {
    pub title: Option<String>,
    pub description: Option<String>,
    pub severity: Option<String>,
    pub status: Option<String>,
    pub likelihood: Option<i16>,
    pub impact: Option<i16>,
    pub owner_user_id: Option<String>,
}

fn valid_severity(value: &str) -> bool {
    matches!(value, "informational" | "low" | "moderate" | "high" | "critical")
}
fn valid_status(value: &str) -> bool {
    matches!(value, "open" | "accepted" | "in_remediation" | "resolved" | "closed")
}
fn valid_create(value: &CreateFindingRequest) -> bool {
    (3..=200).contains(&value.title.trim().chars().count())
        && (10..=10_000).contains(&value.description.trim().chars().count())
        && valid_severity(&value.severity)
        && value.likelihood.is_none_or(|v| (1..=5).contains(&v))
        && value.impact.is_none_or(|v| (1..=5).contains(&v))
        && value.control_assessment_id.as_deref().is_none_or(is_uuid)
        && value.owner_user_id.as_deref().is_none_or(is_uuid)
}
fn valid_update(value: &UpdateFindingRequest) -> bool {
    (value.title.is_some() || value.description.is_some() || value.severity.is_some()
        || value.status.is_some() || value.likelihood.is_some() || value.impact.is_some()
        || value.owner_user_id.is_some())
        && value.title.as_deref().is_none_or(|v| (3..=200).contains(&v.trim().chars().count()))
        && value.description.as_deref().is_none_or(|v| (10..=10_000).contains(&v.trim().chars().count()))
        && value.severity.as_deref().is_none_or(valid_severity)
        && value.status.as_deref().is_none_or(valid_status)
        && value.likelihood.is_none_or(|v| (1..=5).contains(&v))
        && value.impact.is_none_or(|v| (1..=5).contains(&v))
        && value.owner_user_id.as_deref().is_none_or(is_uuid)
}
fn map_error(error: sqlx::Error, operation: &'static str) -> StatusCode {
    if let Some(db) = error.as_database_error() {
        match db.code().as_deref() {
            Some("23503") | Some("23514") | Some("22P02") | Some("22007") => return StatusCode::BAD_REQUEST,
            Some("42501") => return StatusCode::FORBIDDEN,
            _ => {}
        }
    }
    tracing::error!(%error, operation, "finding database operation failed");
    StatusCode::INTERNAL_SERVER_ERROR
}
async fn context(
    state: &AppState, principal: &Principal, tenant_id: &str, engagement_id: &str,
) -> Result<TenantScopedTransaction, StatusCode> {
    let mut scoped = match begin_for_tenant(&state.db, principal, tenant_id).await {
        Ok(value) => value,
        Err(TenantContextError::Forbidden) => return Err(StatusCode::NOT_FOUND),
        Err(TenantContextError::Database(error)) => {
            tracing::error!(%error, "finding tenant authorization failed");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let visible = sqlx::query_scalar::<_, String>(
        "SELECT id::text FROM engagements WHERE tenant_id=$1::uuid AND id=$2::uuid",
    ).bind(&scoped.tenant.tenant_id).bind(engagement_id)
        .fetch_optional(&mut *scoped.tx).await
        .map_err(|e| map_error(e, "finding engagement visibility"))?;
    if visible.is_none() { return Err(StatusCode::NOT_FOUND); }
    if scoped.tenant.checked_role().map_err(|_| StatusCode::FORBIDDEN)? == TenantRole::ClientViewer {
        return Err(StatusCode::FORBIDDEN);
    }
    Ok(scoped)
}
async fn validate_owner(
    scoped: &mut TenantScopedTransaction, engagement_id: &str, owner_id: &str,
) -> Result<bool, StatusCode> {
    let exists = sqlx::query_scalar::<_, bool>(
        r#"SELECT EXISTS (
             SELECT 1 FROM memberships m
             JOIN engagement_assignments ea
               ON ea.tenant_id=m.tenant_id AND ea.membership_id=m.id
            WHERE m.tenant_id=$1::uuid AND m.user_id=$2::uuid
              AND m.status='active' AND ea.engagement_id=$3::uuid AND ea.status='active'
           )"#,
    ).bind(&scoped.tenant.tenant_id).bind(owner_id).bind(engagement_id)
        .fetch_one(&mut *scoped.tx).await
        .map_err(|e| map_error(e, "finding owner assignment validation"))?;
    Ok(exists)
}
pub async fn list(
    State(state): State<AppState>, AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
) -> Result<Json<FindingList>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) { return Err(StatusCode::BAD_REQUEST); }
    let mut scoped = context(&state, &principal, &tenant_id, &engagement_id).await?;
    let items = sqlx::query_as::<_, Finding>(
        r#"SELECT id::text AS id, tenant_id::text AS tenant_id, engagement_id::text AS engagement_id,
                  control_assessment_id::text AS control_assessment_id, title, description, severity,
                  status, likelihood, impact, owner_user_id::text AS owner_user_id,
                  to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
             FROM findings WHERE tenant_id=$1::uuid AND engagement_id=$2::uuid
            ORDER BY created_at DESC, id DESC LIMIT 200"#,
    ).bind(&scoped.tenant.tenant_id).bind(&engagement_id)
        .fetch_all(&mut *scoped.tx).await.map_err(|e| map_error(e, "finding list"))?;
    scoped.tx.commit().await.map_err(|e| map_error(e, "finding list commit"))?;
    Ok(Json(FindingList { items }))
}

pub async fn create(
    State(state): State<AppState>, AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    payload: Result<Json<CreateFindingRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<FindingResponse>), StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) || !valid_create(&request) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped = context(&state, &principal, &tenant_id, &engagement_id).await?;
    if !scoped.tenant.checked_role().map_err(|_| StatusCode::FORBIDDEN)?.can_assess() {
        return Err(StatusCode::FORBIDDEN);
    }
    let active = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM engagements WHERE tenant_id=$1::uuid AND id=$2::uuid AND status IN ('draft','active','in_review'))",
    ).bind(&scoped.tenant.tenant_id).bind(&engagement_id)
        .fetch_one(&mut *scoped.tx).await.map_err(|e| map_error(e, "finding engagement status"))?;
    if !active { return Err(StatusCode::NOT_FOUND); }

    if let Some(control_id) = request.control_assessment_id.as_deref() {
        let found = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM control_assessments WHERE tenant_id=$1::uuid AND engagement_id=$2::uuid AND id=$3::uuid)",
        ).bind(&scoped.tenant.tenant_id).bind(&engagement_id).bind(control_id)
            .fetch_one(&mut *scoped.tx).await.map_err(|e| map_error(e, "finding control assessment validation"))?;
        if !found { return Err(StatusCode::BAD_REQUEST); }
    }
    let owner = if let Some(owner) = request.owner_user_id.as_deref() {
        if !validate_owner(&mut scoped, &engagement_id, owner).await? { return Err(StatusCode::BAD_REQUEST); }
        Some(owner.to_owned())
    } else {
        let actor_id = scoped.tenant.user_id.clone();
        if validate_owner(&mut scoped, &engagement_id, &actor_id).await? { Some(actor_id) } else { None }
    };

    let item = sqlx::query_as::<_, Finding>(
        r#"INSERT INTO findings (tenant_id, engagement_id, control_assessment_id, title, description,
                                 severity, likelihood, impact, owner_user_id)
           VALUES ($1::uuid,$2::uuid,$3::uuid,$4,$5,$6,$7,$8,$9::uuid)
           RETURNING id::text AS id, tenant_id::text AS tenant_id, engagement_id::text AS engagement_id,
             control_assessment_id::text AS control_assessment_id, title, description, severity, status,
             likelihood, impact, owner_user_id::text AS owner_user_id,
             to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at"#,
    ).bind(&scoped.tenant.tenant_id).bind(&engagement_id)
        .bind(request.control_assessment_id.as_deref()).bind(request.title.trim())
        .bind(request.description.trim()).bind(&request.severity).bind(request.likelihood)
        .bind(request.impact).bind(owner.as_deref())
        .fetch_one(&mut *scoped.tx).await.map_err(|e| map_error(e, "finding create"))?;

    // Keep the finding mutation and its audit record in the same transaction.
    sqlx::query(
        r#"INSERT INTO audit_events
             (tenant_id, actor_user_id, action, resource_type, resource_id, request_id, outcome)
           VALUES (
             $1::uuid, $2::uuid, 'finding.created', 'finding', $3::uuid,
             nullif(current_setting('app.request_id', true), ''), 'success'
           )"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&scoped.tenant.user_id)
    .bind(&item.id)
    .execute(&mut *scoped.tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "finding audit event insertion failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    scoped.tx.commit().await.map_err(|e| map_error(e, "finding create commit"))?;
    Ok((StatusCode::CREATED, Json(FindingResponse { item })))
}

pub async fn update(
    State(state): State<AppState>, AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id, finding_id)): Path<(String, String, String)>,
    payload: Result<Json<UpdateFindingRequest>, JsonRejection>,
) -> Result<Json<FindingResponse>, StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) || !is_uuid(&finding_id) || !valid_update(&request) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped = context(&state, &principal, &tenant_id, &engagement_id).await?;
    if !scoped.tenant.checked_role().map_err(|_| StatusCode::FORBIDDEN)?.can_assess() {
        return Err(StatusCode::FORBIDDEN);
    }
    if let Some(owner) = request.owner_user_id.as_deref()
        && !validate_owner(&mut scoped, &engagement_id, owner).await?
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let item = sqlx::query_as::<_, Finding>(
        r#"UPDATE findings SET title=COALESCE($4,title), description=COALESCE($5,description),
              severity=COALESCE($6,severity), status=COALESCE($7,status),
              likelihood=COALESCE($8,likelihood), impact=COALESCE($9,impact),
              owner_user_id=COALESCE($10::uuid,owner_user_id)
            WHERE tenant_id=$1::uuid AND engagement_id=$2::uuid AND id=$3::uuid
            RETURNING id::text AS id, tenant_id::text AS tenant_id, engagement_id::text AS engagement_id,
              control_assessment_id::text AS control_assessment_id, title, description, severity, status,
              likelihood, impact, owner_user_id::text AS owner_user_id,
              to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at"#,
    ).bind(&scoped.tenant.tenant_id).bind(&engagement_id).bind(&finding_id)
        .bind(request.title.as_deref().map(str::trim)).bind(request.description.as_deref().map(str::trim))
        .bind(request.severity.as_deref()).bind(request.status.as_deref())
        .bind(request.likelihood).bind(request.impact).bind(request.owner_user_id.as_deref())
        .fetch_optional(&mut *scoped.tx).await.map_err(|e| map_error(e, "finding update"))?
        .ok_or(StatusCode::NOT_FOUND)?;

    // This Rust-only update endpoint must also leave an append-only audit trail.
    sqlx::query(
        r#"INSERT INTO audit_events
             (tenant_id, actor_user_id, action, resource_type, resource_id, request_id, outcome)
           VALUES (
             $1::uuid, $2::uuid, 'finding.updated', 'finding', $3::uuid,
             nullif(current_setting('app.request_id', true), ''), 'success'
           )"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&scoped.tenant.user_id)
    .bind(&item.id)
    .execute(&mut *scoped.tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "finding update audit event insertion failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    scoped.tx.commit().await.map_err(|e| map_error(e, "finding update commit"))?;
    Ok(Json(FindingResponse { item }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_finding() -> CreateFindingRequest {
        CreateFindingRequest {
            title: "Weak access control".into(),
            description: "A documented access-control gap exists.".into(),
            severity: "high".into(),
            likelihood: Some(3),
            impact: Some(4),
            control_assessment_id: None,
            owner_user_id: None,
        }
    }

    #[test]
    fn finding_payload_validation_accepts_supported_values_and_rejects_invalid_values() {
        let good = valid_finding();
        assert!(valid_create(&good));

        let mut bad_severity = valid_finding();
        bad_severity.severity = "urgent".into();
        assert!(!valid_create(&bad_severity));

        let mut bad_likelihood = valid_finding();
        bad_likelihood.likelihood = Some(6);
        assert!(!valid_create(&bad_likelihood));

        let mut bad_impact = valid_finding();
        bad_impact.impact = Some(0);
        assert!(!valid_create(&bad_impact));
    }

    #[test]
    fn finding_validation_counts_trimmed_unicode_characters() {
        let mut finding = valid_finding();
        finding.title = "  امنیت  ".into();
        finding.description = "  توضیح مستند برای یک مشکل امنیتی  ".into();
        assert!(valid_create(&finding));

        finding.title = "  اب  ".into();
        assert!(!valid_create(&finding));
    }

    #[test]
    fn finding_patch_requires_a_valid_change() {
        assert!(!valid_update(&UpdateFindingRequest {
            title: None, description: None, severity: None, status: None,
            likelihood: None, impact: None, owner_user_id: None,
        }));
        assert!(valid_update(&UpdateFindingRequest {
            title: None, description: None, severity: None, status: Some("resolved".into()),
            likelihood: None, impact: None, owner_user_id: None,
        }));
        assert!(!valid_update(&UpdateFindingRequest {
            title: None, description: None, severity: None, status: Some("unknown".into()),
            likelihood: None, impact: None, owner_user_id: None,
        }));
    }

    #[test]
    fn finding_request_rejects_unrecognized_fields() {
        let payload = r#"{
            "title":"Weak access control",
            "description":"A documented access-control gap exists.",
            "severity":"high",
            "unexpected_admin_override":true
        }"#;
        assert!(serde_json::from_str::<CreateFindingRequest>(payload).is_err());
    }
}
