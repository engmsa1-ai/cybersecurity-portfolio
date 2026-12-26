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
pub struct ScopeItem {
    pub id: String,
    pub tenant_id: String,
    pub engagement_id: String,
    pub asset_alias: String,
    pub asset_type: String,
    pub scope_status: String,
    pub notes: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct ScopeItemList {
    pub items: Vec<ScopeItem>,
}

#[derive(Debug, Serialize)]
pub struct ScopeItemResponse {
    pub item: ScopeItem,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateScopeItemRequest {
    pub asset_alias: String,
    pub asset_type: String,
    pub scope_status: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateScopeItemRequest {
    pub asset_alias: Option<String>,
    pub asset_type: Option<String>,
    pub scope_status: Option<String>,
    pub notes: Option<String>,
}

fn valid_text(value: &str, max_chars: usize) -> bool {
    let value = value.trim();
    !value.is_empty() && value.chars().count() <= max_chars
}

fn valid_scope_status(value: &str) -> bool {
    matches!(value, "in_scope" | "out_of_scope" | "excluded")
}

fn validate_create(request: &CreateScopeItemRequest) -> bool {
    valid_text(&request.asset_alias, 160)
        && valid_text(&request.asset_type, 80)
        && request
            .scope_status
            .as_deref()
            .is_none_or(valid_scope_status)
        && request
            .notes
            .as_deref()
            .is_none_or(|notes| notes.chars().count() <= 5000)
}

fn validate_update(request: &UpdateScopeItemRequest) -> bool {
    (request.asset_alias.is_some()
        || request.asset_type.is_some()
        || request.scope_status.is_some()
        || request.notes.is_some())
        && request
            .asset_alias
            .as_deref()
            .is_none_or(|value| valid_text(value, 160))
        && request
            .asset_type
            .as_deref()
            .is_none_or(|value| valid_text(value, 80))
        && request
            .scope_status
            .as_deref()
            .is_none_or(valid_scope_status)
        && request
            .notes
            .as_deref()
            .is_none_or(|notes| notes.chars().count() <= 5000)
}

fn map_database_error(error: sqlx::Error, operation: &'static str) -> StatusCode {
    if let Some(database_error) = error.as_database_error() {
        match database_error.code().as_deref() {
            Some("23514") => return StatusCode::BAD_REQUEST,
            Some("42501") => return StatusCode::FORBIDDEN,
            _ => {}
        }
    }
    tracing::error!(%error, operation, "scope item database operation failed");
    StatusCode::INTERNAL_SERVER_ERROR
}

async fn begin_scope_context(
    state: &AppState,
    principal: &crate::auth::Principal,
    tenant_id: &str,
    engagement_id: &str,
) -> Result<crate::tenant_context::TenantScopedTransaction, StatusCode> {
    let mut scoped = match begin_for_tenant(&state.db, principal, tenant_id).await {
        Ok(scoped) => scoped,
        Err(TenantContextError::Forbidden) => return Err(StatusCode::NOT_FOUND),
        Err(TenantContextError::Database(error)) => {
            tracing::error!(%error, "scope item tenant authorization failed");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };

    // Fail closed for unknown tenant roles. PostgreSQL RLS independently checks
    // the caller's explicit assignment to this engagement.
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
    .map_err(|error| map_database_error(error, "scope engagement visibility"))?;

    if visible.is_none() {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(scoped)
}

/// List scope items for an engagement visible to the authenticated member.
pub async fn list(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
) -> Result<Json<ScopeItemList>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped =
        begin_scope_context(&state, &principal, &tenant_id, &engagement_id).await?;

    let items = sqlx::query_as::<_, ScopeItem>(
        r#"SELECT id::text AS id,
                  tenant_id::text AS tenant_id,
                  engagement_id::text AS engagement_id,
                  asset_alias,
                  asset_type,
                  scope_status,
                  notes,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
             FROM scope_items
            WHERE tenant_id = $1::uuid AND engagement_id = $2::uuid
            ORDER BY created_at DESC, id DESC
            LIMIT 500"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .fetch_all(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "scope item list"))?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "scope item list transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(ScopeItemList { items }))
}

/// Add a scope item. Only a tenant administrator or assigned engagement manager
/// can write; the database policy is the final authorization boundary.
pub async fn create(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    payload: Result<Json<CreateScopeItemRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<ScopeItemResponse>), StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&tenant_id)
        || !is_uuid(&engagement_id)
        || !validate_create(&request)
    {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut scoped =
        begin_scope_context(&state, &principal, &tenant_id, &engagement_id).await?;
    if scoped.tenant.require_engagement_management().is_err()
        || !matches!(
            scoped.tenant.checked_role(),
            Ok(TenantRole::TenantAdministrator | TenantRole::EngagementManager)
        )
    {
        return Err(StatusCode::FORBIDDEN);
    }

    let item = sqlx::query_as::<_, ScopeItem>(
        r#"INSERT INTO scope_items
             (tenant_id, engagement_id, asset_alias, asset_type, scope_status, notes)
           VALUES ($1::uuid, $2::uuid, $3, $4, COALESCE($5, 'in_scope'), $6)
           RETURNING id::text AS id,
                     tenant_id::text AS tenant_id,
                     engagement_id::text AS engagement_id,
                     asset_alias,
                     asset_type,
                     scope_status,
                     notes,
                     to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .bind(request.asset_alias.trim())
    .bind(request.asset_type.trim())
    .bind(request.scope_status.as_deref())
    .bind(request.notes.as_deref())
    .fetch_one(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "scope item create"))?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "scope item create transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok((StatusCode::CREATED, Json(ScopeItemResponse { item })))
}

/// Update a scope item without allowing its tenant or parent engagement to change.
pub async fn update(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id, scope_item_id)): Path<(String, String, String)>,
    payload: Result<Json<UpdateScopeItemRequest>, JsonRejection>,
) -> Result<Json<ScopeItemResponse>, StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&tenant_id)
        || !is_uuid(&engagement_id)
        || !is_uuid(&scope_item_id)
        || !validate_update(&request)
    {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut scoped =
        begin_scope_context(&state, &principal, &tenant_id, &engagement_id).await?;
    if scoped.tenant.require_engagement_management().is_err()
        || !matches!(
            scoped.tenant.checked_role(),
            Ok(TenantRole::TenantAdministrator | TenantRole::EngagementManager)
        )
    {
        return Err(StatusCode::FORBIDDEN);
    }

    let item = sqlx::query_as::<_, ScopeItem>(
        r#"UPDATE scope_items
              SET asset_alias = COALESCE($4, asset_alias),
                  asset_type = COALESCE($5, asset_type),
                  scope_status = COALESCE($6, scope_status),
                  notes = COALESCE($7, notes)
            WHERE tenant_id = $1::uuid
              AND engagement_id = $2::uuid
              AND id = $3::uuid
            RETURNING id::text AS id,
                      tenant_id::text AS tenant_id,
                      engagement_id::text AS engagement_id,
                      asset_alias,
                      asset_type,
                      scope_status,
                      notes,
                      to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .bind(&scope_item_id)
    .bind(request.asset_alias.as_deref().map(str::trim))
    .bind(request.asset_type.as_deref().map(str::trim))
    .bind(request.scope_status.as_deref())
    .bind(request.notes.as_deref())
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "scope item update"))?
    .ok_or(StatusCode::NOT_FOUND)?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "scope item update transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(ScopeItemResponse { item }))
}

/// Soft-exclude a scope item; records and assessment references are retained.
pub async fn exclude(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id, scope_item_id)): Path<(String, String, String)>,
) -> Result<Json<ScopeItemResponse>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) || !is_uuid(&scope_item_id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut scoped =
        begin_scope_context(&state, &principal, &tenant_id, &engagement_id).await?;
    if scoped.tenant.require_engagement_management().is_err()
        || !matches!(
            scoped.tenant.checked_role(),
            Ok(TenantRole::TenantAdministrator | TenantRole::EngagementManager)
        )
    {
        return Err(StatusCode::FORBIDDEN);
    }

    let item = sqlx::query_as::<_, ScopeItem>(
        r#"UPDATE scope_items
              SET scope_status = 'excluded'
            WHERE tenant_id = $1::uuid
              AND engagement_id = $2::uuid
              AND id = $3::uuid
              AND scope_status <> 'excluded'
            RETURNING id::text AS id,
                      tenant_id::text AS tenant_id,
                      engagement_id::text AS engagement_id,
                      asset_alias,
                      asset_type,
                      scope_status,
                      notes,
                      to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .bind(&scope_item_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "scope item exclusion"))?
    .ok_or(StatusCode::NOT_FOUND)?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "scope item exclusion transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;
    Ok(Json(ScopeItemResponse { item }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_scope_item_create_fields_and_status() {
        let valid = CreateScopeItemRequest {
            asset_alias: "  Public web portal  ".into(),
            asset_type: "web_application".into(),
            scope_status: Some("in_scope".into()),
            notes: Some("Authorized assessment asset".into()),
        };
        assert!(validate_create(&valid));

        let invalid_status = CreateScopeItemRequest {
            asset_alias: "Portal".into(),
            asset_type: "web_application".into(),
            scope_status: Some("active".into()),
            notes: None,
        };
        assert!(!validate_create(&invalid_status));
    }

    #[test]
    fn rejects_empty_or_oversized_scope_item_updates() {
        assert!(!validate_update(&UpdateScopeItemRequest {
            asset_alias: None,
            asset_type: None,
            scope_status: None,
            notes: None,
        }));
        assert!(!validate_update(&UpdateScopeItemRequest {
            asset_alias: Some(" ".into()),
            asset_type: None,
            scope_status: None,
            notes: None,
        }));
    }

    #[test]
    fn accepts_only_known_scope_statuses() {
        assert!(valid_scope_status("in_scope"));
        assert!(valid_scope_status("out_of_scope"));
        assert!(valid_scope_status("excluded"));
        assert!(!valid_scope_status("deleted"));
    }
}
