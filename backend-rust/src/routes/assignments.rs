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

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CreateAssignmentRequest {
    pub membership_id: String,
    pub assignment_role: String,
}

#[derive(Debug, Serialize, FromRow)]
pub struct AssignmentSummary {
    pub id: String,
    pub tenant_id: String,
    pub engagement_id: String,
    pub membership_id: String,
    pub assignment_role: String,
    pub status: String,
    pub assigned_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Serialize, FromRow)]
pub struct AssignmentDetail {
    pub id: String,
    pub membership_id: String,
    pub user_id: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub assignment_role: String,
    pub status: String,
    pub assigned_at: String,
    pub revoked_at: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct AssignmentList {
    pub items: Vec<AssignmentDetail>,
}

#[derive(Debug, Serialize)]
pub struct AssignmentItem {
    pub item: AssignmentSummary,
}

#[derive(Debug, Serialize, FromRow)]
pub struct AssignmentRevocation {
    pub id: String,
    pub engagement_id: String,
    pub membership_id: String,
    pub assignment_role: String,
    pub status: String,
    pub revoked_at: String,
}

#[derive(Debug, Serialize)]
pub struct AssignmentRevokedItem {
    pub item: AssignmentRevocation,
}

fn can_grant_role(actor: TenantRole, target_role: &str) -> bool {
    match actor {
        TenantRole::TenantAdministrator => matches!(
            target_role,
            "engagement_manager" | "assessor" | "reviewer" | "client_viewer"
        ),
        TenantRole::EngagementManager => {
            matches!(target_role, "assessor" | "client_viewer")
        }
        TenantRole::Assessor | TenantRole::Reviewer | TenantRole::ClientViewer => false,
    }
}

async fn ensure_visible_engagement(
    scoped: &mut crate::tenant_context::TenantScopedTransaction,
    engagement_id: &str,
) -> Result<bool, StatusCode> {
    sqlx::query_scalar::<_, String>(
        "SELECT id::text FROM engagements WHERE tenant_id = $1::uuid AND id = $2::uuid",
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(engagement_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map(|value| value.is_some())
    .map_err(|error| {
        tracing::error!(%error, "engagement visibility check failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })
}

fn map_database_error(error: sqlx::Error, operation: &'static str) -> StatusCode {
    if let Some(database_error) = error.as_database_error() {
        match database_error.code().as_deref() {
            Some("23505") => return StatusCode::CONFLICT,
            Some("23514") => return StatusCode::UNPROCESSABLE_ENTITY,
            Some("42501") => return StatusCode::FORBIDDEN,
            _ => {}
        }
    }
    tracing::error!(%error, operation, "assignment database operation failed");
    StatusCode::INTERNAL_SERVER_ERROR
}

/// List assignments only when the caller can manage the specific engagement.
/// PostgreSQL RLS independently enforces engagement-level manager access.
pub async fn list(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
) -> Result<Json<AssignmentList>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut scoped = match begin_for_tenant(&state.db, &principal, &tenant_id).await {
        Ok(scoped) => scoped,
        Err(TenantContextError::Forbidden) => return Err(StatusCode::NOT_FOUND),
        Err(TenantContextError::Database(error)) => {
            tracing::error!(%error, "assignment tenant authorization failed");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };

    if scoped.tenant.require_engagement_management().is_err() {
        return Err(StatusCode::FORBIDDEN);
    }
    if !ensure_visible_engagement(&mut scoped, &engagement_id).await? {
        return Err(StatusCode::NOT_FOUND);
    }

    let items = sqlx::query_as::<_, AssignmentDetail>(
        r#"SELECT ea.id::text AS id,
                  ea.membership_id::text AS membership_id,
                  m.user_id::text AS user_id,
                  u.email,
                  u.display_name,
                  ea.assignment_role,
                  ea.status,
                  to_char(ea.assigned_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS assigned_at,
                  CASE WHEN ea.revoked_at IS NULL THEN NULL
                       ELSE to_char(ea.revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
                  END AS revoked_at
             FROM engagement_assignments ea
             JOIN memberships m ON m.id = ea.membership_id AND m.tenant_id = ea.tenant_id
             JOIN app_users u ON u.id = m.user_id
            WHERE ea.tenant_id = $1::uuid
              AND ea.engagement_id = $2::uuid
            ORDER BY ea.assigned_at DESC, ea.id DESC"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .fetch_all(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "assignment list"))?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "assignment list transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(AssignmentList { items }))
}

/// Grant an active tenant membership access to one engagement.
/// The database trigger validates the role matrix and appends the audit event.
pub async fn create(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    payload: Result<Json<CreateAssignmentRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<AssignmentItem>), StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&tenant_id)
        || !is_uuid(&engagement_id)
        || !is_uuid(&request.membership_id)
        || !matches!(
            request.assignment_role.as_str(),
            "engagement_manager" | "assessor" | "reviewer" | "client_viewer"
        )
    {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut scoped = match begin_for_tenant(&state.db, &principal, &tenant_id).await {
        Ok(scoped) => scoped,
        Err(TenantContextError::Forbidden) => return Err(StatusCode::NOT_FOUND),
        Err(TenantContextError::Database(error)) => {
            tracing::error!(%error, "assignment tenant authorization failed");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };

    let actor_role = scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?;
    if !actor_role.can_manage_engagements() || !can_grant_role(actor_role, &request.assignment_role)
    {
        return Err(StatusCode::FORBIDDEN);
    }
    if !ensure_visible_engagement(&mut scoped, &engagement_id).await? {
        return Err(StatusCode::NOT_FOUND);
    }

    let target_role = sqlx::query_scalar::<_, String>(
        "SELECT role FROM memberships
          WHERE tenant_id = $1::uuid AND id = $2::uuid AND status = 'active'
          FOR KEY SHARE",
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&request.membership_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "target membership lookup"))?;

    if target_role.as_deref() != Some(request.assignment_role.as_str()) {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }

    let item = sqlx::query_as::<_, AssignmentSummary>(
        r#"INSERT INTO engagement_assignments
             (tenant_id, engagement_id, membership_id, assignment_role, assigned_by_membership_id)
           VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5::uuid)
           RETURNING id::text AS id,
                     tenant_id::text AS tenant_id,
                     engagement_id::text AS engagement_id,
                     membership_id::text AS membership_id,
                     assignment_role,
                     status,
                     to_char(assigned_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS assigned_at,
                     CASE WHEN revoked_at IS NULL THEN NULL
                          ELSE to_char(revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
                     END AS revoked_at"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .bind(&request.membership_id)
    .bind(&request.assignment_role)
    .bind(&scoped.tenant.membership_id)
    .fetch_one(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "assignment create"))?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "assignment create transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok((StatusCode::CREATED, Json(AssignmentItem { item })))
}

/// Revoke an assignment without deleting its history. The database trigger
/// records the revocation in the append-only audit stream.
pub async fn revoke(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id, assignment_id)): Path<(String, String, String)>,
) -> Result<Json<AssignmentRevokedItem>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) || !is_uuid(&assignment_id) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut scoped = match begin_for_tenant(&state.db, &principal, &tenant_id).await {
        Ok(scoped) => scoped,
        Err(TenantContextError::Forbidden) => return Err(StatusCode::NOT_FOUND),
        Err(TenantContextError::Database(error)) => {
            tracing::error!(%error, "assignment tenant authorization failed");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };

    if scoped.tenant.require_engagement_management().is_err() {
        return Err(StatusCode::FORBIDDEN);
    }
    if !ensure_visible_engagement(&mut scoped, &engagement_id).await? {
        return Err(StatusCode::NOT_FOUND);
    }

    let item = sqlx::query_as::<_, AssignmentRevocation>(
        r#"UPDATE engagement_assignments
              SET status = 'revoked', revoked_at = now()
            WHERE tenant_id = $1::uuid
              AND engagement_id = $2::uuid
              AND id = $3::uuid
              AND status = 'active'
            RETURNING id::text AS id,
                      engagement_id::text AS engagement_id,
                      membership_id::text AS membership_id,
                      assignment_role,
                      status,
                      to_char(revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS revoked_at"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .bind(&assignment_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "assignment revoke"))?
    .ok_or(StatusCode::NOT_FOUND)?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "assignment revoke transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(AssignmentRevokedItem { item }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn revocation_response_matches_legacy_api_shape() {
        let item = AssignmentRevocation {
            id: "11111111-2222-4333-8444-555555555555".to_owned(),
            engagement_id: "22222222-3333-4444-8555-666666666666".to_owned(),
            membership_id: "33333333-4444-4555-8666-777777777777".to_owned(),
            assignment_role: "assessor".to_owned(),
            status: "revoked".to_owned(),
            revoked_at: "2026-12-28T00:00:00.000000Z".to_owned(),
        };
        let value = serde_json::to_value(AssignmentRevokedItem { item })
            .expect("revocation response serializes");
        let item = &value["item"];
        assert!(item.get("tenant_id").is_none());
        assert!(item.get("assigned_at").is_none());
        assert_eq!(item["status"], "revoked");
        assert!(item.get("revoked_at").is_some());
    }

    #[test]
    fn tenant_administrator_can_grant_every_supported_assignment_role() {
        for role in [
            "engagement_manager",
            "assessor",
            "reviewer",
            "client_viewer",
        ] {
            assert!(
                can_grant_role(TenantRole::TenantAdministrator, role),
                "{role}"
            );
        }
    }

    #[test]
    fn engagement_manager_can_only_grant_assessor_and_client_viewer() {
        assert!(can_grant_role(TenantRole::EngagementManager, "assessor"));
        assert!(can_grant_role(
            TenantRole::EngagementManager,
            "client_viewer"
        ));
        assert!(!can_grant_role(
            TenantRole::EngagementManager,
            "engagement_manager"
        ));
        assert!(!can_grant_role(TenantRole::EngagementManager, "reviewer"));
    }

    #[test]
    fn non_manager_roles_cannot_grant_assignments() {
        for actor in [
            TenantRole::Assessor,
            TenantRole::Reviewer,
            TenantRole::ClientViewer,
        ] {
            for target in [
                "engagement_manager",
                "assessor",
                "reviewer",
                "client_viewer",
            ] {
                assert!(!can_grant_role(actor, target), "{actor:?} -> {target}");
            }
        }
    }
}
