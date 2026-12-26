use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
};
use serde::Serialize;
use sqlx::FromRow;

use crate::{
    auth::AuthenticatedPrincipal,
    state::AppState,
    tenant_context::{TenantContextError, TenantRole, begin_for_tenant, is_uuid},
};

#[derive(Debug, Serialize, FromRow)]
pub struct EngagementSummary {
    pub id: String,
    pub name: String,
    pub status: String,
    pub start_date: Option<String>,
    pub end_date: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct EngagementList {
    pub items: Vec<EngagementSummary>,
}

/// List engagements after checking tenant membership and the caller's role.
/// PostgreSQL RLS restricts non-administrator users to explicitly assigned engagements.
pub async fn list(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path(tenant_id): Path<String>,
) -> Result<Json<EngagementList>, StatusCode> {
    if !is_uuid(&tenant_id) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut scoped = match begin_for_tenant(&state.db, &principal, &tenant_id).await {
        Ok(scoped) => scoped,
        Err(TenantContextError::Forbidden) => return Err(StatusCode::NOT_FOUND),
        Err(TenantContextError::Database(error)) => {
            tracing::error!(%error, "tenant engagement authorization failed");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };

    match scoped.tenant.checked_role() {
        Ok(TenantRole::ClientViewer) => return Err(StatusCode::FORBIDDEN),
        Ok(_) => {}
        Err(_) => return Err(StatusCode::FORBIDDEN),
    }

    let engagements = sqlx::query_as::<_, EngagementSummary>(
        r#"SELECT id::text AS id,
                name,
                status,
                start_date::text AS start_date,
                end_date::text AS end_date,
                to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
           FROM engagements
          WHERE tenant_id = $1::uuid
          ORDER BY created_at DESC
          LIMIT 100"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .fetch_all(&mut *scoped.tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "tenant engagement query failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "tenant engagement transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(EngagementList { items: engagements }))
}
