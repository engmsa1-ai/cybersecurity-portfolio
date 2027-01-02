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

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateEngagementRequest {
    pub name: String,
    #[serde(rename = "startDate")]
    pub start_date: Option<String>,
    #[serde(rename = "endDate")]
    pub end_date: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EngagementCreated {
    pub item: EngagementSummary,
}

/// Accept only real calendar dates in canonical YYYY-MM-DD form.
fn is_valid_iso_date(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 10
        || bytes[4] != b'-'
        || bytes[7] != b'-'
        || !bytes
            .iter()
            .enumerate()
            .all(|(index, byte)| index == 4 || index == 7 || byte.is_ascii_digit())
    {
        return false;
    }

    let year = value[0..4].parse::<u32>().ok();
    let month = value[5..7].parse::<u32>().ok();
    let day = value[8..10].parse::<u32>().ok();
    let (Some(year), Some(month), Some(day)) = (year, month, day) else {
        return false;
    };
    if year == 0 || !(1..=12).contains(&month) || day == 0 {
        return false;
    }

    let leap_year = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap_year => 29,
        2 => 28,
        _ => return false,
    };
    day <= days_in_month
}

fn validate_create_request(request: &CreateEngagementRequest) -> bool {
    let name = request.name.trim();
    if !(2..=160).contains(&name.chars().count()) {
        return false;
    }

    if request
        .start_date
        .as_deref()
        .is_some_and(|date| !is_valid_iso_date(date))
        || request
            .end_date
            .as_deref()
            .is_some_and(|date| !is_valid_iso_date(date))
    {
        return false;
    }

    match (request.start_date.as_deref(), request.end_date.as_deref()) {
        (Some(start), Some(end)) => end >= start,
        _ => true,
    }
}

/// List engagements after checking tenant membership and the caller's role.
/// PostgreSQL RLS restricts non-administrator users to assigned engagements.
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

/// Create an engagement and its append-only audit event atomically.
pub async fn create(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path(tenant_id): Path<String>,
    payload: Result<Json<CreateEngagementRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<EngagementCreated>), StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&tenant_id) || !validate_create_request(&request) {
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

    if scoped.tenant.require_engagement_management().is_err() {
        return Err(StatusCode::FORBIDDEN);
    }

    let name = request.name.trim();
    let created = sqlx::query_as::<_, EngagementSummary>(
        r#"INSERT INTO engagements (tenant_id, name, start_date, end_date, created_by)
           VALUES ($1::uuid, $2, NULLIF($3, '')::date, NULLIF($4, '')::date, $5::uuid)
           RETURNING id::text AS id,
                     name,
                     status,
                     start_date::text AS start_date,
                     end_date::text AS end_date,
                     to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(name)
    .bind(request.start_date.as_deref())
    .bind(request.end_date.as_deref())
    .bind(&scoped.tenant.user_id)
    .fetch_one(&mut *scoped.tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "engagement creation failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    sqlx::query(
        r#"INSERT INTO audit_events
             (tenant_id, actor_user_id, action, resource_type, resource_id, request_id, outcome)
           VALUES (
             $1::uuid, $2::uuid, 'engagement.created', 'engagement', $3::uuid,
             nullif(current_setting('app.request_id', true), ''), 'success'
           )"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&scoped.tenant.user_id)
    .bind(&created.id)
    .execute(&mut *scoped.tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "engagement audit event insertion failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "engagement creation transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok((
        StatusCode::CREATED,
        Json(EngagementCreated { item: created }),
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransitionEngagementRequest {
    #[serde(rename = "expectedStatus")]
    pub expected_status: String,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct EngagementUpdated {
    pub item: EngagementSummary,
}

fn allowed_transition(from: &str, to: &str) -> bool {
    matches!(
        (from, to),
        ("draft", "active")
            | ("draft", "cancelled")
            | ("active", "in_review")
            | ("active", "cancelled")
            | ("in_review", "active")
            | ("in_review", "completed")
            | ("in_review", "cancelled")
    )
}

/// Change engagement lifecycle state using optimistic concurrency and an atomic audit event.
pub async fn transition(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    payload: Result<Json<TransitionEngagementRequest>, JsonRejection>,
) -> Result<Json<EngagementUpdated>, StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&tenant_id)
        || !is_uuid(&engagement_id)
        || !matches!(
            request.expected_status.as_str(),
            "draft" | "active" | "in_review" | "completed" | "cancelled"
        )
        || !matches!(
            request.status.as_str(),
            "draft" | "active" | "in_review" | "completed" | "cancelled"
        )
        || !allowed_transition(&request.expected_status, &request.status)
    {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut scoped = match begin_for_tenant(&state.db, &principal, &tenant_id).await {
        Ok(value) => value,
        Err(TenantContextError::Forbidden) => return Err(StatusCode::NOT_FOUND),
        Err(TenantContextError::Database(error)) => {
            tracing::error!(%error, "engagement transition authorization failed");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };
    if scoped.tenant.require_engagement_management().is_err() {
        return Err(StatusCode::FORBIDDEN);
    }

    let updated = sqlx::query_as::<_, EngagementSummary>(
        r#"UPDATE engagements
              SET status = $4
            WHERE tenant_id = $1::uuid
              AND id = $2::uuid
              AND status = $3
            RETURNING id::text AS id, name, status,
                      start_date::text AS start_date,
                      end_date::text AS end_date,
                      to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .bind(&request.expected_status)
    .bind(&request.status)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "engagement lifecycle update failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let Some(updated) = updated else {
        let visible = sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT 1 FROM engagements WHERE tenant_id=$1::uuid AND id=$2::uuid)",
        )
        .bind(&scoped.tenant.tenant_id)
        .bind(&engagement_id)
        .fetch_one(&mut *scoped.tx)
        .await
        .map_err(|error| {
            tracing::error!(%error, "engagement lifecycle visibility check failed");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
        return Err(if visible {
            StatusCode::CONFLICT
        } else {
            StatusCode::NOT_FOUND
        });
    };

    sqlx::query(
        r#"INSERT INTO audit_events
             (tenant_id, actor_user_id, action, resource_type, resource_id, request_id, outcome, metadata)
           VALUES ($1::uuid, $2::uuid, 'engagement.status_changed', 'engagement', $3::uuid,
                   nullif(current_setting('app.request_id', true), ''), 'success',
                   jsonb_build_object('from', $4::text, 'to', $5::text))"#,
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&scoped.tenant.user_id)
    .bind(&updated.id)
    .bind(&request.expected_status)
    .bind(&request.status)
    .execute(&mut *scoped.tx)
    .await
    .map_err(|error| {
        tracing::error!(%error, "engagement lifecycle audit insertion failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "engagement lifecycle transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(EngagementUpdated { item: updated }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engagement_lifecycle_allows_only_forward_review_and_terminal_transitions() {
        for (from, to) in [
            ("draft", "active"),
            ("draft", "cancelled"),
            ("active", "in_review"),
            ("active", "cancelled"),
            ("in_review", "active"),
            ("in_review", "completed"),
            ("in_review", "cancelled"),
        ] {
            assert!(allowed_transition(from, to), "expected {from} -> {to}");
        }
        for (from, to) in [
            ("draft", "completed"),
            ("completed", "active"),
            ("completed", "cancelled"),
            ("cancelled", "active"),
            ("cancelled", "completed"),
            ("active", "completed"),
            ("active", "draft"),
            ("in_review", "draft"),
            ("draft", "draft"),
        ] {
            assert!(!allowed_transition(from, to), "unexpected {from} -> {to}");
        }
    }

    #[test]
    fn lifecycle_request_rejects_unknown_fields_and_accepts_camel_case_contract() {
        let valid = serde_json::from_str::<TransitionEngagementRequest>(
            r#"{"expectedStatus":"draft","status":"active"}"#,
        );
        assert!(valid.is_ok());
        let unknown = serde_json::from_str::<TransitionEngagementRequest>(
            r#"{"expectedStatus":"draft","status":"active","tenantId":"attacker"}"#,
        );
        assert!(unknown.is_err());
    }

    #[test]
    fn accepts_valid_iso_calendar_dates() {
        assert!(is_valid_iso_date("2024-02-29"));
        assert!(is_valid_iso_date("2026-12-26"));
        assert!(!is_valid_iso_date("2025-02-29"));
        assert!(!is_valid_iso_date("2026-04-31"));
        assert!(!is_valid_iso_date("0000-01-01"));
        assert!(!is_valid_iso_date("2026-2-06"));
        assert!(!is_valid_iso_date("2026-13-01"));
    }

    #[test]
    fn validates_name_and_date_order() {
        let valid = CreateEngagementRequest {
            name: "  Annual security review  ".to_owned(),
            start_date: Some("2026-01-01".to_owned()),
            end_date: Some("2026-12-31".to_owned()),
        };
        assert!(validate_create_request(&valid));

        let invalid_order = CreateEngagementRequest {
            name: "Annual security review".to_owned(),
            start_date: Some("2026-12-31".to_owned()),
            end_date: Some("2026-01-01".to_owned()),
        };
        assert!(!validate_create_request(&invalid_order));

        let invalid_name = CreateEngagementRequest {
            name: " x ".to_owned(),
            start_date: None,
            end_date: None,
        };
        assert!(!validate_create_request(&invalid_name));
    }
    #[test]
    fn rejects_non_leap_century_and_accepts_leap_century_dates() {
        assert!(!is_valid_iso_date("1900-02-29"));
        assert!(is_valid_iso_date("2000-02-29"));
        assert!(!is_valid_iso_date("2100-02-29"));
        assert!(is_valid_iso_date("2400-02-29"));
    }

    #[test]
    fn rejects_non_canonical_or_out_of_range_date_components() {
        for date in [
            "2026-00-10",
            "2026-01-00",
            "2026-01-32",
            "2026-06-31",
            "2026-09-31",
            "2026-12-1 ",
            " 2026-12-01",
            "2026/12/01",
            "2026-12-01T00:00:00Z",
        ] {
            assert!(!is_valid_iso_date(date), "accepted invalid date: {date}");
        }
    }

    #[test]
    fn validates_trimmed_unicode_names_by_character_count() {
        let valid = CreateEngagementRequest {
            name: "  امنیت شبکه  ".to_owned(),
            start_date: None,
            end_date: None,
        };
        assert!(validate_create_request(&valid));

        let too_short = CreateEngagementRequest {
            name: "  x  ".to_owned(),
            start_date: None,
            end_date: None,
        };
        assert!(!validate_create_request(&too_short));
    }

    #[test]
    fn accepts_equal_start_and_end_dates_and_rejects_reverse_order() {
        let same_day = CreateEngagementRequest {
            name: "Same day assessment".to_owned(),
            start_date: Some("2026-12-31".to_owned()),
            end_date: Some("2026-12-31".to_owned()),
        };
        assert!(validate_create_request(&same_day));

        let reversed = CreateEngagementRequest {
            name: "Reversed assessment".to_owned(),
            start_date: Some("2026-12-31".to_owned()),
            end_date: Some("2026-12-30".to_owned()),
        };
        assert!(!validate_create_request(&reversed));
    }

    #[test]
    fn enforces_name_length_boundaries_after_trimming() {
        let max_length = CreateEngagementRequest {
            name: format!(" {} ", "ن".repeat(160)),
            start_date: None,
            end_date: None,
        };
        assert!(validate_create_request(&max_length));

        let over_limit = CreateEngagementRequest {
            name: "ن".repeat(161),
            start_date: None,
            end_date: None,
        };
        assert!(!validate_create_request(&over_limit));
    }

    #[test]
    fn request_json_rejects_unknown_fields_and_accepts_documented_date_names() {
        let valid = serde_json::from_str::<CreateEngagementRequest>(
            r#"{"name":"Network review","startDate":"2026-01-01","endDate":"2026-01-31"}"#,
        );
        assert!(valid.is_ok());

        let unknown = serde_json::from_str::<CreateEngagementRequest>(
            r#"{"name":"Network review","startDate":"2026-01-01","tenantId":"attacker-controlled"}"#,
        );
        assert!(unknown.is_err());
    }
}
