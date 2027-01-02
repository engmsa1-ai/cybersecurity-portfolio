use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sqlx::FromRow;

use crate::{
    auth::AuthenticatedPrincipal,
    state::AppState,
    tenant_context::{TenantContextError, begin_for_tenant, is_uuid},
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AuditQuery {
    pub limit: Option<i64>,
    pub before: Option<String>,
    pub before_id: Option<String>,
}

#[derive(Debug, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct AuditEvent {
    pub id: String,
    pub actor_user_id: Option<String>,
    pub action: String,
    pub resource_type: String,
    pub resource_id: Option<String>,
    pub occurred_at: String,
    pub request_id: Option<String>,
    pub outcome: String,
    pub metadata: Value,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditPageInfo {
    pub limit: i64,
    pub next_before: Option<String>,
    pub next_before_id: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditList {
    pub items: Vec<AuditEvent>,
    pub page: AuditPageInfo,
}

fn valid_cursor(before: Option<&str>, before_id: Option<&str>) -> bool {
    match (before, before_id) {
        (None, None) => true,
        (Some(timestamp), Some(id)) => {
            id.parse::<i64>().is_ok_and(|value| value > 0)
                && time::OffsetDateTime::parse(
                    timestamp,
                    &time::format_description::well_known::Rfc3339,
                )
                .is_ok()
        }
        _ => false,
    }
}

fn trim_page<T>(items: &mut Vec<T>, limit: i64) -> bool {
    let has_more = items.len() > limit as usize;
    if has_more {
        items.truncate(limit as usize);
    }
    has_more
}

pub async fn list(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path(tenant_id): Path<String>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<AuditList>, StatusCode> {
    let limit = query.limit.unwrap_or(50);
    if !is_uuid(&tenant_id)
        || !(1..=100).contains(&limit)
        || !valid_cursor(query.before.as_deref(), query.before_id.as_deref())
    {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut scoped = match begin_for_tenant(&state.db, &principal, &tenant_id).await {
        Ok(value) => value,
        Err(TenantContextError::Forbidden) => return Err(StatusCode::NOT_FOUND),
        Err(TenantContextError::Database(error)) => {
            tracing::error!(%error, "audit tenant authorization failed");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    let role = scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?;
    // Keep the endpoint authorization aligned with the shared role capability
    // matrix so audit access cannot drift from other review permissions.
    if !role.can_review() {
        return Err(StatusCode::FORBIDDEN);
    }

    let mut items = sqlx::query_as::<_, AuditEvent>(
        r#"SELECT id::text AS id, actor_user_id::text AS actor_user_id, action,
                  resource_type, resource_id::text AS resource_id,
                  to_char(occurred_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS occurred_at,
                  request_id, outcome, metadata
             FROM audit_events
            WHERE tenant_id=$1::uuid
              AND ($2::timestamptz IS NULL OR (occurred_at,id)<($2::timestamptz,$3::bigint))
            ORDER BY occurred_at DESC,id DESC
            LIMIT $4"#
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(query.before.as_deref())
    .bind(query.before_id.as_deref())
    .bind(limit + 1)
    .fetch_all(&mut *scoped.tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "audit event query failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "audit event transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let has_more = trim_page(&mut items, limit);
    let last = if has_more { items.last() } else { None };
    Ok(Json(AuditList {
        page: AuditPageInfo {
            limit,
            next_before: last.map(|event| event.occurred_at.clone()),
            next_before_id: last.map(|event| event.id.clone()),
        },
        items,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tenant_context::TenantRole;

    #[test]
    fn audit_reader_role_matrix_allows_only_tenant_administrators_and_reviewers() {
        assert!(TenantRole::TenantAdministrator.can_review());
        assert!(TenantRole::Reviewer.can_review());

        assert!(!TenantRole::EngagementManager.can_review());
        assert!(!TenantRole::Assessor.can_review());
        assert!(!TenantRole::ClientViewer.can_review());
    }

    #[test]
    fn unknown_database_roles_fail_closed_for_audit_access() {
        assert_eq!(TenantRole::from_database("unknown_role"), None);
        assert_eq!(
            TenantRole::from_database("tenant_administrator"),
            Some(TenantRole::TenantAdministrator)
        );
        assert_eq!(
            TenantRole::from_database("reviewer"),
            Some(TenantRole::Reviewer)
        );
    }

    #[test]
    fn audit_query_rejects_unknown_fields_and_preserves_camel_case_contract() {
        let valid: AuditQuery =
            serde_json::from_str(r#"{"limit":25,"before":"2026-12-26T10:00:00Z","beforeId":"42"}"#)
                .expect("documented camelCase query fields are accepted");
        assert_eq!(valid.limit, Some(25));
        assert_eq!(valid.before.as_deref(), Some("2026-12-26T10:00:00Z"));
        assert_eq!(valid.before_id.as_deref(), Some("42"));

        let unknown = serde_json::from_str::<AuditQuery>(r#"{"limit":25,"tenantId":"other"}"#);
        assert!(
            unknown.is_err(),
            "client-supplied unknown query fields are rejected"
        );
        let wrong_case = serde_json::from_str::<AuditQuery>(r#"{"before_id":"42"}"#);
        assert!(
            wrong_case.is_err(),
            "only the documented beforeId spelling is accepted"
        );
    }

    #[test]
    fn audit_pagination_emits_a_cursor_only_when_another_page_exists() {
        let mut exact_limit = vec![1, 2, 3];
        assert!(!trim_page(&mut exact_limit, 3));
        assert_eq!(exact_limit, vec![1, 2, 3]);

        let mut next_page = vec![1, 2, 3, 4];
        assert!(trim_page(&mut next_page, 3));
        assert_eq!(next_page, vec![1, 2, 3]);

        let mut empty = Vec::<u8>::new();
        assert!(!trim_page(&mut empty, 3));
        assert!(empty.is_empty());
    }

    #[test]
    fn audit_cursor_requires_a_valid_timestamp_and_numeric_id_pair() {
        assert!(valid_cursor(None, None));
        assert!(valid_cursor(Some("2026-12-26T10:00:00Z"), Some("42")));
        assert!(!valid_cursor(Some("2026-12-26T10:00:00Z"), None));
        assert!(!valid_cursor(Some("not-a-date"), Some("42")));
        assert!(!valid_cursor(Some("2026-12-26T10:00:00Z"), Some("4x")));
        assert!(!valid_cursor(Some("2026-12-26T10:00:00Z"), Some("0")));
        assert!(!valid_cursor(Some("2026-12-26T10:00:00Z"), Some("-1")));
        assert!(!valid_cursor(
            Some("2026-12-26T10:00:00Z"),
            Some("9223372036854775808")
        ));
        assert!(!valid_cursor(
            Some("2026-12-26T10:00:00Z"),
            Some("999999999999999999999999999999")
        ));
        assert!(valid_cursor(Some("2026-12-26T10:00:00Z"), Some("1")));
        assert!(valid_cursor(
            Some("2026-12-26T10:00:00Z"),
            Some("9223372036854775807")
        ));
    }
}
