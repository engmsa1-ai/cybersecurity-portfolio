use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use crate::{
    auth::AuthenticatedPrincipal,
    state::AppState,
    tenant_context::{TenantContextError, TenantRole, begin_for_tenant, is_uuid},
};

const ROLES: [&str; 5] = [
    "tenant_administrator",
    "engagement_manager",
    "assessor",
    "reviewer",
    "client_viewer",
];
const STATUSES: [&str; 3] = ["active", "suspended", "revoked"];
const DEFAULT_LIMIT: i64 = 50;
const MAX_LIMIT: i64 = 100;

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MembershipListQuery {
    pub limit: Option<i64>,
    pub role: Option<String>,
    pub status: Option<String>,
    /// Opaque keyset cursor: canonical UTC timestamp, comma, membership UUID.
    pub cursor: Option<String>,
}

#[derive(Debug, Serialize, FromRow)]
#[serde(rename_all = "camelCase")]
pub struct MembershipListItem {
    pub id: String,
    pub user_id: String,
    pub email: Option<String>,
    pub display_name: Option<String>,
    pub role: String,
    pub status: String,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MembershipListResponse {
    pub items: Vec<MembershipListItem>,
    pub next_cursor: Option<String>,
}

fn valid_cursor_timestamp(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 27
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'.'
        || bytes[26] != b'Z'
        || !bytes.iter().enumerate().all(|(index, byte)| {
            [4, 7, 10, 13, 16, 19, 26].contains(&index) || byte.is_ascii_digit()
        })
    {
        return false;
    }

    let number = |start: usize, end: usize| {
        value.get(start..end).and_then(|part| part.parse::<u32>().ok())
    };
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        number(0, 4), number(5, 7), number(8, 10),
        number(11, 13), number(14, 16), number(17, 19),
    ) else {
        return false;
    };
    let leap_year = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap_year => 29,
        2 => 28,
        _ => return false,
    };

    year > 0
        && (1..=days_in_month).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 59
}

fn parse_cursor(cursor: Option<&str>) -> Result<Option<(String, String)>, StatusCode> {
    let Some(cursor) = cursor else {
        return Ok(None);
    };
    let Some((timestamp, id)) = cursor.split_once(',') else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if !valid_cursor_timestamp(timestamp) || !is_uuid(id) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(Some((timestamp.to_owned(), id.to_owned())))
}

/// List tenant memberships for administrators only. Keyset pagination is stable
/// across concurrent inserts and never exposes OIDC identifiers or credentials.
pub async fn list(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path(tenant_id): Path<String>,
    Query(query): Query<MembershipListQuery>,
) -> Result<Json<MembershipListResponse>, StatusCode> {
    if !is_uuid(&tenant_id) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let limit = query.limit.unwrap_or(DEFAULT_LIMIT);
    if !(1..=MAX_LIMIT).contains(&limit)
        || query.role.as_deref().is_some_and(|role| !ROLES.contains(&role))
        || query.status.as_deref().is_some_and(|status| !STATUSES.contains(&status))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let cursor = parse_cursor(query.cursor.as_deref())?;
    let (cursor_timestamp, cursor_id) = match cursor {
        Some((timestamp, id)) => (Some(timestamp), Some(id)),
        None => (None, None),
    };

    let mut scoped = match begin_for_tenant(&state.db, &principal, &tenant_id).await {
        Ok(scoped) => scoped,
        Err(TenantContextError::Forbidden) => return Err(StatusCode::NOT_FOUND),
        Err(TenantContextError::Database(error)) => {
            tracing::error!(%error, "membership directory tenant authorization failed");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };

    if !matches!(scoped.tenant.checked_role(), Ok(TenantRole::TenantAdministrator)) {
        return Err(StatusCode::FORBIDDEN);
    }

    let mut items = sqlx::query_as::<_, MembershipListItem>(
        r#"SELECT m.id::text AS id,
                  m.user_id::text AS user_id,
                  u.email,
                  u.display_name,
                  m.role,
                  m.status,
                  to_char(m.created_at AT TIME ZONE 'UTC',
                          'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
             FROM memberships m
             JOIN app_users u ON u.id = m.user_id
            WHERE m.tenant_id = $1::uuid
              AND ($2::text IS NULL OR m.role = $2)
              AND ($3::text IS NULL OR m.status = $3)
              AND ($4::timestamptz IS NULL
                   OR (m.created_at, m.id) < ($4::timestamptz, $5::uuid))
            ORDER BY m.created_at DESC, m.id DESC
            LIMIT $6"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(query.role.as_deref())
    .bind(query.status.as_deref())
    .bind(cursor_timestamp.as_deref())
    .bind(cursor_id.as_deref())
    .bind(limit + 1)
    .fetch_all(&mut *scoped.tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "tenant membership directory query failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let has_more = items.len() as i64 > limit;
    if has_more {
        items.truncate(limit as usize);
    }
    let next_cursor = if has_more {
        items.last().map(|last| format!("{},{}", last.created_at, last.id))
    } else {
        None
    };

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "membership directory transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(MembershipListResponse { items, next_cursor }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_requires_canonical_timestamp_and_uuid() {
        let valid = "2026-12-26T10:20:30.123456Z,11111111-2222-4333-8444-555555555555";
        assert!(parse_cursor(Some(valid)).is_ok());
        assert!(parse_cursor(None).unwrap().is_none());
        assert_eq!(
            parse_cursor(Some("2026-12-26,11111111-2222-4333-8444-555555555555")),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            parse_cursor(Some("2026-12-26T10:20:30.123456Z,not-a-uuid")),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            parse_cursor(Some("2026-12-26T10:20:30.123456Z,11111111-2222-4333-8444-555555555555,extra")),
            Err(StatusCode::BAD_REQUEST)
        );
    }

    #[test]
    fn cursor_timestamp_rejects_noncanonical_values() {
        assert!(valid_cursor_timestamp("2026-12-26T10:20:30.123456Z"));
        assert!(!valid_cursor_timestamp("2026-12-26T10:20:30Z"));
        assert!(!valid_cursor_timestamp("2026-13-26T10:20:30.123456Z"));
        assert!(!valid_cursor_timestamp("2026-02-29T10:20:30.123456Z"));
        assert!(!valid_cursor_timestamp("2026-12-26T25:20:30.123456Z"));
        assert!(!valid_cursor_timestamp("2026-12-26T10:20:30.12345XZ"));
    }
}
