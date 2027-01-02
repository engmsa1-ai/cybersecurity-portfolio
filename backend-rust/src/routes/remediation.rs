use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use crate::{
    auth::{AuthenticatedPrincipal, Principal},
    state::AppState,
    tenant_context::{
        TenantContextError, TenantRole, TenantScopedTransaction, begin_for_tenant, is_uuid,
    },
};

#[derive(Debug, Serialize, FromRow)]
pub struct RemediationAction {
    pub id: String,
    pub tenant_id: String,
    pub finding_id: String,
    pub description: String,
    pub owner_user_id: Option<String>,
    pub due_date: Option<String>,
    pub status: String,
    pub completed_at: Option<String>,
    pub created_at: String,
}
#[derive(Debug, Serialize)]
pub struct RemediationList {
    pub items: Vec<RemediationAction>,
}
#[derive(Debug, Serialize)]
pub struct RemediationResponse {
    pub item: RemediationAction,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRemediationRequest {
    pub description: String,
    #[serde(
        rename = "dueDate",
        alias = "due_date",
        default,
        deserialize_with = "crate::request_deserialization::deserialize_non_null_optional"
    )]
    pub due_date: Option<String>,
    #[serde(
        rename = "ownerUserId",
        alias = "owner_user_id",
        default,
        deserialize_with = "crate::request_deserialization::deserialize_non_null_optional"
    )]
    pub owner_user_id: Option<String>,
}
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateRemediationRequest {
    #[serde(
        default,
        deserialize_with = "crate::request_deserialization::deserialize_non_null_optional"
    )]
    pub description: Option<String>,
    #[serde(
        rename = "dueDate",
        alias = "due_date",
        default,
        deserialize_with = "crate::request_deserialization::deserialize_non_null_optional"
    )]
    pub due_date: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::request_deserialization::deserialize_non_null_optional"
    )]
    pub status: Option<String>,
    #[serde(
        rename = "ownerUserId",
        alias = "owner_user_id",
        default,
        deserialize_with = "crate::request_deserialization::deserialize_non_null_optional"
    )]
    pub owner_user_id: Option<String>,
}

fn valid_status(value: &str) -> bool {
    matches!(
        value,
        "planned" | "in_progress" | "blocked" | "completed" | "cancelled"
    )
}
fn valid_date(value: &str) -> bool {
    // Match the portal's date-only contract exactly. The general ISO-8601
    // parser also accepts timestamps, which PostgreSQL would silently coerce
    // to dates; reject those rather than accepting ambiguous input.
    let bytes = value.as_bytes();
    if bytes.len() != 10 || bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    time::Date::parse(
        value,
        &time::format_description::well_known::Iso8601::DEFAULT,
    )
    .is_ok()
}
fn valid_create(value: &CreateRemediationRequest) -> bool {
    (5..=5000).contains(&value.description.trim().encode_utf16().count())
        && value.due_date.as_deref().is_none_or(valid_date)
        && value.owner_user_id.as_deref().is_none_or(is_uuid)
}
fn valid_update(value: &UpdateRemediationRequest) -> bool {
    (value.description.is_some()
        || value.due_date.is_some()
        || value.status.is_some()
        || value.owner_user_id.is_some())
        && value
            .description
            .as_deref()
            .is_none_or(|v| (5..=5000).contains(&v.trim().encode_utf16().count()))
        && value.due_date.as_deref().is_none_or(valid_date)
        && value.status.as_deref().is_none_or(valid_status)
        && value.owner_user_id.as_deref().is_none_or(is_uuid)
}
fn map_error(error: sqlx::Error, operation: &'static str) -> StatusCode {
    if let Some(db) = error.as_database_error() {
        match db.code().as_deref() {
            Some("23503") | Some("23514") | Some("22P02") | Some("22007") => {
                return StatusCode::BAD_REQUEST;
            }
            Some("42501") => return StatusCode::FORBIDDEN,
            _ => {}
        }
    }
    tracing::error!(%error, operation, "remediation database operation failed");
    StatusCode::INTERNAL_SERVER_ERROR
}
async fn context(
    state: &AppState,
    principal: &Principal,
    tenant_id: &str,
    finding_id: &str,
) -> Result<TenantScopedTransaction, StatusCode> {
    let mut scoped = match begin_for_tenant(&state.db, principal, tenant_id).await {
        Ok(value) => value,
        Err(TenantContextError::Forbidden) => return Err(StatusCode::NOT_FOUND),
        Err(TenantContextError::Database(error)) => {
            tracing::error!(%error, "remediation tenant authorization failed");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    if scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?
        == TenantRole::ClientViewer
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let visible = sqlx::query_scalar::<_, String>(
        "SELECT id::text FROM findings WHERE tenant_id=$1::uuid AND id=$2::uuid",
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(finding_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|e| map_error(e, "remediation finding visibility"))?;
    if visible.is_none() {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(scoped)
}
async fn validate_owner(
    scoped: &mut TenantScopedTransaction,
    finding_id: &str,
    owner_id: &str,
) -> Result<bool, StatusCode> {
    let exists = sqlx::query_scalar::<_, bool>(
        r#"SELECT EXISTS (
             SELECT 1 FROM findings f
             JOIN memberships m ON m.tenant_id=f.tenant_id AND m.user_id=$3::uuid AND m.status='active'
             JOIN app_users u ON u.id=m.user_id AND u.status='active'
             JOIN engagement_assignments ea ON ea.tenant_id=m.tenant_id AND ea.membership_id=m.id
               AND ea.engagement_id=f.engagement_id AND ea.status='active'
            WHERE f.tenant_id=$1::uuid AND f.id=$2::uuid
           )"#,
    ).bind(&scoped.tenant.tenant_id).bind(finding_id).bind(owner_id)
        .fetch_one(&mut *scoped.tx).await.map_err(|e| map_error(e, "remediation owner assignment validation"))?;
    Ok(exists)
}
pub async fn list(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, finding_id)): Path<(String, String)>,
) -> Result<Json<RemediationList>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&finding_id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped = context(&state, &principal, &tenant_id, &finding_id).await?;
    let items = sqlx::query_as::<_, RemediationAction>(
        r#"SELECT id::text AS id, tenant_id::text AS tenant_id, finding_id::text AS finding_id,
                  description, owner_user_id::text AS owner_user_id, due_date::text AS due_date,
                  status, to_char(completed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS completed_at,
                  to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
             FROM remediation_actions WHERE tenant_id=$1::uuid AND finding_id=$2::uuid
            ORDER BY created_at DESC, id DESC LIMIT 200"#,
    ).bind(&scoped.tenant.tenant_id).bind(&finding_id)
        .fetch_all(&mut *scoped.tx).await.map_err(|e| map_error(e, "remediation list"))?;
    scoped
        .tx
        .commit()
        .await
        .map_err(|e| map_error(e, "remediation list commit"))?;
    Ok(Json(RemediationList { items }))
}
pub async fn create(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, finding_id)): Path<(String, String)>,
    payload: Result<Json<CreateRemediationRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<RemediationResponse>), StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&tenant_id) || !is_uuid(&finding_id) || !valid_create(&request) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped = context(&state, &principal, &tenant_id, &finding_id).await?;
    if !scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?
        .can_assess()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    let owner = if let Some(owner) = request.owner_user_id.as_deref() {
        if !validate_owner(&mut scoped, &finding_id, owner).await? {
            return Err(StatusCode::BAD_REQUEST);
        }
        Some(owner.to_owned())
    } else {
        let actor_id = scoped.tenant.user_id.clone();
        if validate_owner(&mut scoped, &finding_id, &actor_id).await? {
            Some(actor_id)
        } else {
            None
        }
    };
    let item=sqlx::query_as::<_,RemediationAction>(
        r#"INSERT INTO remediation_actions (tenant_id,finding_id,description,owner_user_id,due_date)
           VALUES ($1::uuid,$2::uuid,$3,$4::uuid,$5::date)
           RETURNING id::text AS id,tenant_id::text AS tenant_id,finding_id::text AS finding_id,
             description,owner_user_id::text AS owner_user_id,due_date::text AS due_date,status,
             to_char(completed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS completed_at,
             to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at"#,
    ).bind(&scoped.tenant.tenant_id).bind(&finding_id).bind(request.description.trim())
      .bind(owner.as_deref()).bind(request.due_date.as_deref())
      .fetch_one(&mut *scoped.tx).await.map_err(|e|map_error(e,"remediation create"))?;

    scoped
        .tx
        .commit()
        .await
        .map_err(|e| map_error(e, "remediation create commit"))?;
    Ok((StatusCode::CREATED, Json(RemediationResponse { item })))
}
pub async fn update(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, finding_id, action_id)): Path<(String, String, String)>,
    payload: Result<Json<UpdateRemediationRequest>, JsonRejection>,
) -> Result<Json<RemediationResponse>, StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&tenant_id)
        || !is_uuid(&finding_id)
        || !is_uuid(&action_id)
        || !valid_update(&request)
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped = context(&state, &principal, &tenant_id, &finding_id).await?;
    if !scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?
        .can_assess()
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if let Some(owner) = request.owner_user_id.as_deref()
        && !validate_owner(&mut scoped, &finding_id, owner).await?
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let item=sqlx::query_as::<_,RemediationAction>(
        r#"UPDATE remediation_actions SET description=COALESCE($4,description),
             due_date=COALESCE($5::date,due_date),status=COALESCE($6,status),
             owner_user_id=COALESCE($7::uuid,owner_user_id),
             completed_at=CASE WHEN COALESCE($6,status)='completed' THEN COALESCE(completed_at,now())
                               WHEN $6 IS NOT NULL THEN NULL ELSE completed_at END
           WHERE tenant_id=$1::uuid AND finding_id=$2::uuid AND id=$3::uuid
           RETURNING id::text AS id,tenant_id::text AS tenant_id,finding_id::text AS finding_id,
             description,owner_user_id::text AS owner_user_id,due_date::text AS due_date,status,
             to_char(completed_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS completed_at,
             to_char(created_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at"#,
    ).bind(&scoped.tenant.tenant_id).bind(&finding_id).bind(&action_id)
      .bind(request.description.as_deref().map(str::trim)).bind(request.due_date.as_deref())
      .bind(request.status.as_deref()).bind(request.owner_user_id.as_deref())
      .fetch_optional(&mut *scoped.tx).await.map_err(|e|map_error(e,"remediation update"))?
      .ok_or(StatusCode::NOT_FOUND)?;

    scoped
        .tx
        .commit()
        .await
        .map_err(|e| map_error(e, "remediation update commit"))?;
    Ok(Json(RemediationResponse { item }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remediation_validation_rejects_bad_dates_and_statuses() {
        assert!(valid_date("2027-12-31"));
        assert!(valid_date("2024-02-29"));
        assert!(!valid_date("2027-02-30"));
        assert!(!valid_date("2027-12-31T10:30:00Z"));
        assert!(!valid_date("31-12-2027"));
        assert!(!valid_status("done"));
        assert!(valid_status("completed"));
    }

    #[test]
    fn remediation_requests_preserve_portal_camel_case_and_accept_snake_case_aliases() {
        let portal: CreateRemediationRequest = serde_json::from_value(serde_json::json!({
            "description": "Rotate exposed credentials",
            "dueDate": "2027-12-31",
            "ownerUserId": "11111111-1111-4111-8111-111111111111"
        }))
        .expect("portal camelCase request must deserialize");
        assert_eq!(portal.due_date.as_deref(), Some("2027-12-31"));
        assert_eq!(
            portal.owner_user_id.as_deref(),
            Some("11111111-1111-4111-8111-111111111111")
        );

        let legacy_alias: CreateRemediationRequest = serde_json::from_value(serde_json::json!({
            "description": "Rotate exposed credentials",
            "due_date": "2027-12-31",
            "owner_user_id": "11111111-1111-4111-8111-111111111111"
        }))
        .expect("snake_case compatibility aliases must deserialize");
        assert_eq!(legacy_alias.due_date, portal.due_date);
        assert_eq!(legacy_alias.owner_user_id, portal.owner_user_id);

        let patch: UpdateRemediationRequest = serde_json::from_value(serde_json::json!({
            "dueDate": "2028-01-15",
            "status": "in_progress"
        }))
        .expect("portal PATCH request must deserialize");
        assert_eq!(patch.due_date.as_deref(), Some("2028-01-15"));
        assert_eq!(patch.status.as_deref(), Some("in_progress"));
    }

    #[test]
    fn remediation_update_requires_at_least_one_valid_field() {
        assert!(!valid_update(&UpdateRemediationRequest {
            description: None,
            due_date: None,
            status: None,
            owner_user_id: None
        }));
        assert!(valid_update(&UpdateRemediationRequest {
            description: None,
            due_date: Some("2027-12-31".into()),
            status: None,
            owner_user_id: None
        }));
    }

    #[test]
    fn optional_remediation_fields_reject_explicit_null_but_allow_omission() {
        let create = serde_json::json!({"description": "Rotate exposed credentials"});
        assert!(serde_json::from_value::<CreateRemediationRequest>(create.clone()).is_ok());
        for field in ["dueDate", "ownerUserId"] {
            let mut payload = create.clone();
            payload[field] = serde_json::Value::Null;
            assert!(
                serde_json::from_value::<CreateRemediationRequest>(payload).is_err(),
                "explicit null must be rejected for {field}"
            );
        }

        let patch = serde_json::json!({"status": "in_progress"});
        assert!(serde_json::from_value::<UpdateRemediationRequest>(patch.clone()).is_ok());
        for field in ["description", "dueDate", "status", "ownerUserId"] {
            let mut payload = patch.clone();
            payload[field] = serde_json::Value::Null;
            assert!(
                serde_json::from_value::<UpdateRemediationRequest>(payload).is_err(),
                "explicit null must be rejected for PATCH field {field}"
            );
        }
    }

    #[test]
    fn remediation_description_lengths_match_zod_utf16_code_unit_semantics() {
        let mut request = CreateRemediationRequest {
            description: "😀😀😀".into(),
            due_date: None,
            owner_user_id: None,
        };
        assert!(
            valid_create(&request),
            "six UTF-16 units satisfy the minimum"
        );
        request.description = "😀😀".into();
        assert!(
            !valid_create(&request),
            "four UTF-16 units are below the minimum"
        );

        request.description = "😀".repeat(2500);
        assert!(valid_create(&request), "5000 UTF-16 units are accepted");
        request.description = "😀".repeat(2501);
        assert!(
            !valid_create(&request),
            "5002 UTF-16 units exceed the maximum"
        );
    }
}
