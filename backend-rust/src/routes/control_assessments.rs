use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use global_line_assessment_portal::evidence_contract;

use crate::{
    auth::{AuthenticatedPrincipal, Principal},
    state::AppState,
    tenant_context::{TenantContextError, TenantRole, begin_for_tenant, is_uuid},
};

#[derive(Debug, Serialize, FromRow)]
pub struct ControlDefinition {
    pub id: String,
    pub framework: String,
    pub framework_version: String,
    pub control_code: String,
    pub title: String,
    pub description: String,
}

#[derive(Debug, Serialize, FromRow)]
pub struct ControlAssessment {
    pub id: String,
    pub tenant_id: String,
    pub engagement_id: String,
    pub scope_item_id: Option<String>,
    pub control_definition_id: String,
    pub framework: String,
    pub framework_version: String,
    pub control_code: String,
    pub title: String,
    pub maturity_level: Option<i16>,
    pub status: String,
    pub assessor_user_id: Option<String>,
    pub assigned_reviewer_user_id: Option<String>,
    pub reviewer_user_id: Option<String>,
    pub assessed_at: Option<String>,
    pub review_status: String,
    pub notes: Option<String>,
    pub review_notes: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct ControlDefinitionList {
    pub items: Vec<ControlDefinition>,
}

#[derive(Debug, Serialize)]
pub struct ControlAssessmentList {
    pub items: Vec<ControlAssessment>,
}

#[derive(Debug, Serialize, FromRow)]
pub struct ControlReviewer {
    pub user_id: String,
    pub display_name: String,
    pub email: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct ControlReviewerList {
    pub items: Vec<ControlReviewer>,
}

#[derive(Debug, Serialize)]
pub struct ControlAssessmentResponse {
    pub item: ControlAssessment,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateControlAssessmentRequest {
    pub control_definition_id: String,
    pub scope_item_id: Option<String>,
    pub assigned_reviewer_user_id: String,
    pub maturity_level: Option<i16>,
    pub status: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateControlAssessmentRequest {
    pub maturity_level: Option<i16>,
    pub status: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReviewControlAssessmentRequest {
    pub decision: String,
    pub review_notes: Option<String>,
}

fn can_list_control_reviewers(role: TenantRole) -> bool {
    role.can_assess()
}

fn valid_status(value: &str) -> bool {
    evidence_contract::ControlAssessmentStatus::parse(value).is_some()
}

fn valid_text(value: &str, max_chars: usize) -> bool {
    value.chars().count() <= max_chars
}

fn validate_create(request: &CreateControlAssessmentRequest) -> bool {
    is_uuid(&request.control_definition_id)
        && is_uuid(&request.assigned_reviewer_user_id)
        && request.scope_item_id.as_deref().is_none_or(is_uuid)
        && request
            .maturity_level
            .is_none_or(|level| (0..=5).contains(&level))
        && request.status.as_deref().is_none_or(valid_status)
        && request
            .notes
            .as_deref()
            .is_none_or(|notes| valid_text(notes, 5000))
}

fn validate_update(request: &UpdateControlAssessmentRequest) -> bool {
    (request.maturity_level.is_some() || request.status.is_some() || request.notes.is_some())
        && request
            .maturity_level
            .is_none_or(|level| (0..=5).contains(&level))
        && request.status.as_deref().is_none_or(valid_status)
        && request
            .notes
            .as_deref()
            .is_none_or(|notes| valid_text(notes, 5000))
}

fn validate_review(request: &ReviewControlAssessmentRequest) -> bool {
    matches!(
        evidence_contract::ReviewStatus::parse(&request.decision),
        Some(
            evidence_contract::ReviewStatus::Accepted
                | evidence_contract::ReviewStatus::Rejected
        )
    ) && request
        .review_notes
        .as_deref()
        .is_none_or(|notes| valid_text(notes, 5000))
}

fn map_database_error(error: sqlx::Error, operation: &'static str) -> StatusCode {
    if let Some(database_error) = error.as_database_error() {
        match database_error.code().as_deref() {
            Some("23514") => return StatusCode::BAD_REQUEST,
            Some("42501") => return StatusCode::FORBIDDEN,
            Some("23503") => return StatusCode::BAD_REQUEST,
            _ => {}
        }
    }
    tracing::error!(%error, operation, "control assessment database operation failed");
    StatusCode::INTERNAL_SERVER_ERROR
}

async fn begin_context(
    state: &AppState,
    principal: &Principal,
    tenant_id: &str,
    engagement_id: &str,
) -> Result<crate::tenant_context::TenantScopedTransaction, StatusCode> {
    let mut scoped = match begin_for_tenant(&state.db, principal, tenant_id).await {
        Ok(scoped) => scoped,
        Err(TenantContextError::Forbidden) => return Err(StatusCode::NOT_FOUND),
        Err(TenantContextError::Database(error)) => {
            tracing::error!(%error, "control assessment tenant authorization failed");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let visible = sqlx::query_scalar::<_, String>(
        "SELECT id::text FROM engagements WHERE tenant_id = $1::uuid AND id = $2::uuid",
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(engagement_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "control assessment engagement visibility"))?;
    if visible.is_none() {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(scoped)
}

fn assessment_select() -> &'static str {
    r#"SELECT ca.id::text AS id,
              ca.tenant_id::text AS tenant_id,
              ca.engagement_id::text AS engagement_id,
              ca.scope_item_id::text AS scope_item_id,
              ca.control_definition_id::text AS control_definition_id,
              cd.framework,
              cd.framework_version,
              cd.control_code,
              cd.title,
              ca.maturity_level,
              ca.status,
              ca.assessor_user_id::text AS assessor_user_id,
              ca.assigned_reviewer_user_id::text AS assigned_reviewer_user_id,
              ca.reviewer_user_id::text AS reviewer_user_id,
              to_char(ca.assessed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS assessed_at,
              ca.review_status,
              ca.notes,
              ca.review_notes,
              to_char(ca.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
         FROM control_assessments ca
         JOIN control_definitions cd ON cd.id = ca.control_definition_id"#
}

/// List active control definitions for the authenticated tenant.
pub async fn list_definitions(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path(tenant_id): Path<String>,
) -> Result<Json<ControlDefinitionList>, StatusCode> {
    if !is_uuid(&tenant_id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped = match begin_for_tenant(&state.db, &principal, &tenant_id).await {
        Ok(scoped) => scoped,
        Err(TenantContextError::Forbidden) => return Err(StatusCode::NOT_FOUND),
        Err(TenantContextError::Database(error)) => {
            tracing::error!(%error, "control definition tenant authorization failed");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let items = sqlx::query_as::<_, ControlDefinition>(
        r#"SELECT id::text AS id, framework, framework_version, control_code, title, description
             FROM control_definitions WHERE active = true
            ORDER BY framework, framework_version, control_code LIMIT 1000"#,
    )
    .fetch_all(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "control definition list"))?;
    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "control definition transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(ControlDefinitionList { items }))
}

/// List eligible, active reviewer assignments for this engagement.
/// Only users who can assess controls may read this minimal directory.
pub async fn list_reviewers(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
) -> Result<Json<ControlReviewerList>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped = begin_context(&state, &principal, &tenant_id, &engagement_id).await?;
    if !can_list_control_reviewers(
        scoped
            .tenant
            .checked_role()
            .map_err(|_| StatusCode::FORBIDDEN)?,
    ) {
        return Err(StatusCode::FORBIDDEN);
    }

    let items = sqlx::query_as::<_, ControlReviewer>(
        r#"SELECT DISTINCT
                  m.user_id::text AS user_id,
                  COALESCE(NULLIF(u.display_name, ''), u.email, 'عضو') AS display_name,
                  u.email
             FROM memberships m
             JOIN app_users u ON u.id = m.user_id
             JOIN engagement_assignments ea
               ON ea.tenant_id = m.tenant_id AND ea.membership_id = m.id
            WHERE m.tenant_id = $1::uuid
              AND m.role = 'reviewer'
              AND m.status = 'active'
              AND ea.engagement_id = $2::uuid
              AND ea.assignment_role = 'reviewer'
              AND ea.status = 'active'
              AND m.user_id <> $3::uuid
            ORDER BY display_name, user_id
            LIMIT 200"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .bind(&scoped.tenant.user_id)
    .fetch_all(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "control reviewer directory"))?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "control reviewer directory transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(ControlReviewerList { items }))
}

/// List control assessments visible through engagement assignment RLS.
pub async fn list(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
) -> Result<Json<ControlAssessmentList>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped = begin_context(&state, &principal, &tenant_id, &engagement_id).await?;
    if scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?
        == TenantRole::ClientViewer
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let items = sqlx::query_as::<_, ControlAssessment>(
        r#"SELECT ca.id::text AS id,
                  ca.tenant_id::text AS tenant_id,
                  ca.engagement_id::text AS engagement_id,
                  ca.scope_item_id::text AS scope_item_id,
                  ca.control_definition_id::text AS control_definition_id,
                  cd.framework,
                  cd.framework_version,
                  cd.control_code,
                  cd.title,
                  ca.maturity_level,
                  ca.status,
                  ca.assessor_user_id::text AS assessor_user_id,
                  ca.assigned_reviewer_user_id::text AS assigned_reviewer_user_id,
                  ca.reviewer_user_id::text AS reviewer_user_id,
                  to_char(ca.assessed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS assessed_at,
                  ca.review_status,
                  ca.notes,
                  ca.review_notes,
                  to_char(ca.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
             FROM control_assessments ca
             JOIN control_definitions cd ON cd.id = ca.control_definition_id
            WHERE ca.tenant_id = $1::uuid
              AND ca.engagement_id = $2::uuid
            ORDER BY cd.framework, cd.control_code
            LIMIT 500"#
    )
        .bind(&scoped.tenant.tenant_id)
        .bind(&engagement_id)
        .fetch_all(&mut *scoped.tx)
        .await
        .map_err(|error| map_database_error(error, "control assessment list"))?;
    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "control assessment list transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(ControlAssessmentList { items }))
}

/// Create an assessment and bind a distinct, active reviewer assignment.
pub async fn create(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    payload: Result<Json<CreateControlAssessmentRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<ControlAssessmentResponse>), StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) || !validate_create(&request) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let status = request
        .status
        .as_deref()
        .and_then(evidence_contract::ControlAssessmentStatus::parse);
    let mut scoped = begin_context(&state, &principal, &tenant_id, &engagement_id).await?;
    if !scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?
        .can_assess()
    {
        return Err(StatusCode::FORBIDDEN);
    }

    let reviewer = sqlx::query_scalar::<_, String>(
        r#"SELECT m.user_id::text
             FROM memberships m
             JOIN engagement_assignments ea
               ON ea.tenant_id = m.tenant_id AND ea.membership_id = m.id
            WHERE m.tenant_id = $1::uuid
              AND m.user_id = $2::uuid
              AND m.role = 'reviewer'
              AND m.status = 'active'
              AND ea.engagement_id = $3::uuid
              AND ea.assignment_role = 'reviewer'
              AND ea.status = 'active'
            FOR SHARE OF m, ea"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&request.assigned_reviewer_user_id)
    .bind(&engagement_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "reviewer assignment validation"))?;
    if reviewer.is_none() || reviewer.as_deref() == Some(scoped.tenant.user_id.as_str()) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let definition = sqlx::query_scalar::<_, String>(
        "SELECT id::text FROM control_definitions WHERE id = $1::uuid AND active = true",
    )
    .bind(&request.control_definition_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "control definition validation"))?;
    if definition.is_none() {
        return Err(StatusCode::BAD_REQUEST);
    }

    if let Some(scope_item_id) = request.scope_item_id.as_deref() {
        let scope = sqlx::query_scalar::<_, String>(
            "SELECT id::text FROM scope_items WHERE tenant_id = $1::uuid AND engagement_id = $2::uuid AND id = $3::uuid AND scope_status = 'in_scope'",
        )
        .bind(&scoped.tenant.tenant_id)
        .bind(&engagement_id)
        .bind(scope_item_id)
        .fetch_optional(&mut *scoped.tx)
        .await
        .map_err(|error| map_database_error(error, "scope item validation"))?;
        if scope.is_none() {
            return Err(StatusCode::BAD_REQUEST);
        }
    }

    let insert = format!("{} WHERE false", assessment_select());
    let _ = insert; // Keep the response projection centralized in assessment_select().
    let item = sqlx::query_as::<_, ControlAssessment>(
        r#"INSERT INTO control_assessments
             (tenant_id, engagement_id, scope_item_id, control_definition_id,
              maturity_level, status, assessor_user_id, assigned_reviewer_user_id, notes)
           VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, $5, COALESCE($6, 'in_progress'), $7::uuid, $8::uuid, $9)
           RETURNING id::text AS id,
                     tenant_id::text AS tenant_id,
                     engagement_id::text AS engagement_id,
                     scope_item_id::text AS scope_item_id,
                     control_definition_id::text AS control_definition_id,
                     (SELECT framework FROM control_definitions WHERE id = control_definition_id) AS framework,
                     (SELECT framework_version FROM control_definitions WHERE id = control_definition_id) AS framework_version,
                     (SELECT control_code FROM control_definitions WHERE id = control_definition_id) AS control_code,
                     (SELECT title FROM control_definitions WHERE id = control_definition_id) AS title,
                     maturity_level, status,
                     assessor_user_id::text AS assessor_user_id,
                     assigned_reviewer_user_id::text AS assigned_reviewer_user_id,
                     reviewer_user_id::text AS reviewer_user_id,
                     to_char(assessed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS assessed_at,
                     review_status, notes, review_notes,
                     to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .bind(request.scope_item_id.as_deref())
    .bind(&request.control_definition_id)
    .bind(request.maturity_level)
    .bind(status.map(evidence_contract::ControlAssessmentStatus::as_str))
    .bind(&scoped.tenant.user_id)
    .bind(&request.assigned_reviewer_user_id)
    .bind(request.notes.as_deref())
    .fetch_one(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "control assessment create"))?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "control assessment create transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok((
        StatusCode::CREATED,
        Json(ControlAssessmentResponse { item }),
    ))
}

/// Update assessor-owned fields while review is pending.
pub async fn update(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id, assessment_id)): Path<(String, String, String)>,
    payload: Result<Json<UpdateControlAssessmentRequest>, JsonRejection>,
) -> Result<Json<ControlAssessmentResponse>, StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&tenant_id)
        || !is_uuid(&engagement_id)
        || !is_uuid(&assessment_id)
        || !validate_update(&request)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let status = request
        .status
        .as_deref()
        .and_then(evidence_contract::ControlAssessmentStatus::parse);
    let mut scoped = begin_context(&state, &principal, &tenant_id, &engagement_id).await?;
    let item = sqlx::query_as::<_, ControlAssessment>(
        r#"UPDATE control_assessments
              SET maturity_level = COALESCE($4, maturity_level),
                  status = COALESCE($5, status),
                  notes = COALESCE($6, notes)
            WHERE tenant_id = $1::uuid AND engagement_id = $2::uuid
              AND id = $3::uuid AND assessor_user_id = $7::uuid
              AND review_status = 'pending'
            RETURNING id::text AS id,
                      tenant_id::text AS tenant_id,
                      engagement_id::text AS engagement_id,
                      scope_item_id::text AS scope_item_id,
                      control_definition_id::text AS control_definition_id,
                      (SELECT framework FROM control_definitions WHERE id = control_definition_id) AS framework,
                      (SELECT framework_version FROM control_definitions WHERE id = control_definition_id) AS framework_version,
                      (SELECT control_code FROM control_definitions WHERE id = control_definition_id) AS control_code,
                      (SELECT title FROM control_definitions WHERE id = control_definition_id) AS title,
                      maturity_level, status,
                      assessor_user_id::text AS assessor_user_id,
                      assigned_reviewer_user_id::text AS assigned_reviewer_user_id,
                      reviewer_user_id::text AS reviewer_user_id,
                      to_char(assessed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS assessed_at,
                      review_status, notes, review_notes,
                      to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .bind(&assessment_id)
    .bind(request.maturity_level)
    .bind(status.map(evidence_contract::ControlAssessmentStatus::as_str))
    .bind(request.notes.as_deref())
    .bind(&scoped.tenant.user_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "control assessment update"))?
    .ok_or(StatusCode::NOT_FOUND)?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "control assessment update transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(ControlAssessmentResponse { item }))
}

/// Submit a one-time review decision; the reviewer must differ from the assessor.
pub async fn review(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id, assessment_id)): Path<(String, String, String)>,
    payload: Result<Json<ReviewControlAssessmentRequest>, JsonRejection>,
) -> Result<Json<ControlAssessmentResponse>, StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&tenant_id)
        || !is_uuid(&engagement_id)
        || !is_uuid(&assessment_id)
        || !validate_review(&request)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let decision =
        evidence_contract::ReviewStatus::parse(&request.decision).ok_or(StatusCode::BAD_REQUEST)?;
    let mut scoped = begin_context(&state, &principal, &tenant_id, &engagement_id).await?;
    if !scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?
        .can_review()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let item = sqlx::query_as::<_, ControlAssessment>(
        r#"UPDATE control_assessments
              SET review_status = $4,
                  reviewer_user_id = $5::uuid,
                  review_notes = $6
            WHERE tenant_id = $1::uuid AND engagement_id = $2::uuid
              AND id = $3::uuid AND assigned_reviewer_user_id = $5::uuid
              AND assessor_user_id <> $5::uuid AND review_status = 'pending'
            RETURNING id::text AS id,
                      tenant_id::text AS tenant_id,
                      engagement_id::text AS engagement_id,
                      scope_item_id::text AS scope_item_id,
                      control_definition_id::text AS control_definition_id,
                      (SELECT framework FROM control_definitions WHERE id = control_definition_id) AS framework,
                      (SELECT framework_version FROM control_definitions WHERE id = control_definition_id) AS framework_version,
                      (SELECT control_code FROM control_definitions WHERE id = control_definition_id) AS control_code,
                      (SELECT title FROM control_definitions WHERE id = control_definition_id) AS title,
                      maturity_level, status,
                      assessor_user_id::text AS assessor_user_id,
                      assigned_reviewer_user_id::text AS assigned_reviewer_user_id,
                      reviewer_user_id::text AS reviewer_user_id,
                      to_char(assessed_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS assessed_at,
                      review_status, notes, review_notes,
                      to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .bind(&assessment_id)
    .bind(decision.as_str())
    .bind(&scoped.tenant.user_id)
    .bind(request.review_notes.as_deref())
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "control assessment review"))?
    .ok_or(StatusCode::CONFLICT)?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "control assessment review transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(ControlAssessmentResponse { item }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reviewer_directory_is_restricted_to_assessment_roles() {
        assert!(can_list_control_reviewers(TenantRole::TenantAdministrator));
        assert!(can_list_control_reviewers(TenantRole::EngagementManager));
        assert!(can_list_control_reviewers(TenantRole::Assessor));
        assert!(!can_list_control_reviewers(TenantRole::Reviewer));
        assert!(!can_list_control_reviewers(TenantRole::ClientViewer));
    }

    #[test]
    fn validates_assessment_status_and_maturity_range() {
        assert!(valid_status("meets_expectation"));
        assert!(!valid_status("approved"));
        assert!(validate_create(&CreateControlAssessmentRequest {
            control_definition_id: "11111111-1111-4111-8111-111111111111".into(),
            scope_item_id: None,
            assigned_reviewer_user_id: "22222222-2222-4222-8222-222222222222".into(),
            maturity_level: Some(5),
            status: Some("in_progress".into()),
            notes: Some("Assessment note".into()),
        }));
        assert!(!validate_create(&CreateControlAssessmentRequest {
            control_definition_id: "11111111-1111-4111-8111-111111111111".into(),
            scope_item_id: None,
            assigned_reviewer_user_id: "22222222-2222-4222-8222-222222222222".into(),
            maturity_level: Some(6),
            status: Some("in_progress".into()),
            notes: None,
        }));
    }

    #[test]
    fn review_decision_is_restricted_to_final_states() {
        assert!(validate_review(&ReviewControlAssessmentRequest {
            decision: "accepted".into(),
            review_notes: None,
        }));
        assert!(validate_review(&ReviewControlAssessmentRequest {
            decision: "rejected".into(),
            review_notes: Some("Needs stronger evidence".into()),
        }));
        assert!(!validate_review(&ReviewControlAssessmentRequest {
            decision: "pending".into(),
            review_notes: None,
        }));
    }

    #[test]
    fn empty_assessment_update_is_rejected() {
        assert!(!validate_update(&UpdateControlAssessmentRequest {
            maturity_level: None,
            status: None,
            notes: None,
        }));
    }
}
