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
    tenant_context::{
        TenantContextError, TenantRole, begin_for_tenant_with_membership_lock, is_uuid,
    },
};

const MEMBERSHIP_ROLES: [&str; 5] = [
    "tenant_administrator",
    "engagement_manager",
    "assessor",
    "reviewer",
    "client_viewer",
];

const MEMBERSHIP_STATUSES: [&str; 3] = ["active", "suspended", "revoked"];

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateMembershipRequest {
    pub user_id: String,
    pub role: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateMembershipRequest {
    pub role: Option<String>,
    pub status: Option<String>,
}

#[derive(Debug, Serialize, FromRow)]
#[serde(rename_all = "snake_case")]
pub struct MembershipRecord {
    pub id: String,
    pub user_id: String,
    pub role: String,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MembershipItem {
    pub item: MembershipRecord,
}

fn valid_role(role: &str) -> bool {
    MEMBERSHIP_ROLES.contains(&role)
}

fn valid_status(status: &str) -> bool {
    MEMBERSHIP_STATUSES.contains(&status)
}

fn valid_update_request(request: &UpdateMembershipRequest) -> bool {
    request.role.as_deref().is_none_or(valid_role)
        && request.status.as_deref().is_none_or(valid_status)
        && (request.role.is_some() || request.status.is_some())
}

/// Mirrors the legacy membership policy. The database lifecycle function remains
/// the authoritative atomic guard; this pure helper keeps the Rust contract testable.
#[cfg(test)]
fn would_remove_last_active_administrator(
    current_role: &str,
    current_status: &str,
    next_role: &str,
    next_status: &str,
    other_active_administrator_count: i64,
) -> bool {
    current_role == "tenant_administrator"
        && current_status == "active"
        && !(next_role == "tenant_administrator" && next_status == "active")
        && other_active_administrator_count < 1
}

fn map_database_error(error: sqlx::Error, operation: &'static str) -> StatusCode {
    if let Some(database_error) = error.as_database_error() {
        match database_error.code().as_deref() {
            Some("23505") => return StatusCode::CONFLICT,
            Some("23503") | Some("23514") => return StatusCode::UNPROCESSABLE_ENTITY,
            Some("42501") => return StatusCode::FORBIDDEN,
            Some("P0002") => return StatusCode::NOT_FOUND,
            _ => {}
        }
    }
    tracing::error!(%error, operation, "membership database operation failed");
    StatusCode::INTERNAL_SERVER_ERROR
}

async fn begin_admin_tenant(
    state: &AppState,
    principal: &crate::auth::Principal,
    tenant_id: &str,
) -> Result<crate::tenant_context::TenantScopedTransaction, StatusCode> {
    if !is_uuid(tenant_id) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let scoped = match begin_for_tenant_with_membership_lock(&state.db, principal, tenant_id).await
    {
        Ok(scoped) => scoped,
        Err(TenantContextError::Forbidden) => return Err(StatusCode::NOT_FOUND),
        Err(TenantContextError::Database(error)) => {
            tracing::error!(%error, "membership tenant authorization failed");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };

    if !matches!(
        scoped.tenant.checked_role(),
        Ok(TenantRole::TenantAdministrator)
    ) {
        return Err(StatusCode::FORBIDDEN);
    }

    Ok(scoped)
}

/// Create an active membership for another active account.
/// PostgreSQL independently rechecks administrator authority and appends the audit event.
pub async fn create(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path(tenant_id): Path<String>,
    payload: Result<Json<CreateMembershipRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<MembershipItem>), StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&request.user_id) || !valid_role(&request.role) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut scoped = begin_admin_tenant(&state, &principal, &tenant_id).await?;
    // Serialize creates with role/status updates before the database function
    // statement starts, so READ COMMITTED observes any preceding admin change.
    sqlx::query(
        "SELECT pg_catalog.pg_advisory_xact_lock(
             pg_catalog.hashtextextended('tenant-membership:' || $1::uuid::text, 0)
         )",
    )
    .bind(&tenant_id)
    .execute(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "membership create lock"))?;

    let membership_id = sqlx::query_scalar::<_, String>(
        "SELECT membership_private.app_create_tenant_membership($1::uuid, $2::uuid, $3)::text",
    )
    .bind(&tenant_id)
    .bind(&request.user_id)
    .bind(&request.role)
    .fetch_one(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "membership create"))?;

    let item = sqlx::query_as::<_, MembershipRecord>(
        "SELECT id::text AS id,
                user_id::text AS user_id,
                role,
                status,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at
           FROM memberships
          WHERE tenant_id = $1::uuid AND id = $2::uuid",
    )
    .bind(&tenant_id)
    .bind(&membership_id)
    .fetch_one(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "membership create readback"))?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "membership create transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok((StatusCode::CREATED, Json(MembershipItem { item })))
}

/// Change another membership's role/status, or suspend/revoke the caller's own
/// membership only when another active tenant administrator will remain.
pub async fn update(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, membership_id)): Path<(String, String)>,
    payload: Result<Json<UpdateMembershipRequest>, JsonRejection>,
) -> Result<Json<MembershipItem>, StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&membership_id) || !valid_update_request(&request) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut scoped = begin_admin_tenant(&state, &principal, &tenant_id).await?;
    // Take the same transaction-scoped lock as the database lifecycle function
    // before reading fields that a partial PATCH must preserve. This prevents
    // concurrent role/status updates from overwriting one another.
    sqlx::query(
        "SELECT pg_catalog.pg_advisory_xact_lock(         pg_catalog.hashtextextended('tenant-membership:' || $1::uuid::text, 0))",
    )
    .bind(&tenant_id)
    .execute(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "membership update lock"))?;

    let current = sqlx::query_as::<_, (String, String)>(
        "SELECT role, status FROM memberships WHERE tenant_id = $1::uuid AND id = $2::uuid",
    )
    .bind(&tenant_id)
    .bind(&membership_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "membership update lookup"))?
    .ok_or(StatusCode::NOT_FOUND)?;

    // PATCH preserves omitted fields exactly as the TypeScript API did.
    let next_role = request.role.as_deref().unwrap_or(&current.0);
    let next_status = request.status.as_deref().unwrap_or(&current.1);

    let updated_id = sqlx::query_scalar::<_, String>(
        "SELECT membership_private.app_update_tenant_membership($1::uuid, $2::uuid, $3, $4)::text",
    )
    .bind(&tenant_id)
    .bind(&membership_id)
    .bind(next_role)
    .bind(next_status)
    .fetch_one(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "membership update"))?;

    let item = sqlx::query_as::<_, MembershipRecord>(
        "SELECT id::text AS id,
                user_id::text AS user_id,
                role,
                status,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') AS created_at
           FROM memberships
          WHERE tenant_id = $1::uuid AND id = $2::uuid",
    )
    .bind(&tenant_id)
    .bind(&updated_id)
    .fetch_one(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "membership update readback"))?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "membership update transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(MembershipItem { item }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn membership_role_allowlist_is_exact_and_case_sensitive() {
        for role in MEMBERSHIP_ROLES {
            assert!(valid_role(role));
        }
        assert!(!valid_role("platform_superuser"));
        assert!(!valid_role("Tenant_Administrator"));
        assert!(!valid_role(""));
    }

    #[test]
    fn membership_item_matches_legacy_snake_case_response() {
        let value = serde_json::to_value(MembershipItem {
            item: MembershipRecord {
                id: "11111111-2222-4333-8444-555555555555".to_owned(),
                user_id: "22222222-3333-4444-8555-666666666666".to_owned(),
                role: "assessor".to_owned(),
                status: "active".to_owned(),
                created_at: "2026-12-28T00:00:00.000000Z".to_owned(),
            },
        })
        .expect("membership item serializes");
        let item = &value["item"];
        assert!(item.get("user_id").is_some());
        assert!(item.get("created_at").is_some());
        assert!(item.get("userId").is_none());
        assert!(item.get("tenant_id").is_none());
    }

    #[test]
    fn membership_patch_accepts_role_or_status_independently() {
        let role_only: UpdateMembershipRequest =
            serde_json::from_str(r#"{"role":"assessor"}"#).expect("role-only patch");
        assert_eq!(role_only.role.as_deref(), Some("assessor"));
        assert!(role_only.status.is_none());
        assert!(valid_update_request(&role_only));

        let status_only: UpdateMembershipRequest =
            serde_json::from_str(r#"{"status":"suspended"}"#).expect("status-only patch");
        assert!(status_only.role.is_none());
        assert_eq!(status_only.status.as_deref(), Some("suspended"));
        assert!(valid_update_request(&status_only));

        let empty: UpdateMembershipRequest =
            serde_json::from_str("{}").expect("empty object deserializes");
        assert!(!valid_update_request(&empty));

        let invalid_role: UpdateMembershipRequest =
            serde_json::from_str(r#"{"role":"platform_superuser"}"#).expect("role parses");
        assert!(!valid_update_request(&invalid_role));

        let unknown_field = serde_json::from_str::<UpdateMembershipRequest>(
            r#"{"role":"assessor","isAdmin":true}"#,
        );
        assert!(unknown_field.is_err());
    }

    #[test]
    fn membership_status_allowlist_excludes_invited_and_unknown_states() {
        for status in MEMBERSHIP_STATUSES {
            assert!(valid_status(status));
        }
        assert!(!valid_status("invited"));
        assert!(!valid_status("deleted"));
        assert!(!valid_status(""));
    }

    #[test]
    fn membership_policy_protects_the_last_active_tenant_administrator() {
        assert!(would_remove_last_active_administrator(
            "tenant_administrator",
            "active",
            "assessor",
            "active",
            0
        ));
        for next_status in ["suspended", "revoked"] {
            assert!(
                would_remove_last_active_administrator(
                    "tenant_administrator",
                    "active",
                    "tenant_administrator",
                    next_status,
                    0
                ),
                "{next_status}"
            );
        }
        assert!(!would_remove_last_active_administrator(
            "tenant_administrator",
            "active",
            "assessor",
            "active",
            1
        ));
        assert!(!would_remove_last_active_administrator(
            "assessor", "active", "reviewer", "active", 0
        ));
        assert!(!would_remove_last_active_administrator(
            "tenant_administrator",
            "suspended",
            "assessor",
            "active",
            0
        ));
        assert!(!would_remove_last_active_administrator(
            "tenant_administrator",
            "active",
            "tenant_administrator",
            "active",
            0
        ));
    }
}
