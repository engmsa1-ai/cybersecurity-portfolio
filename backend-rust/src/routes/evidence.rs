use axum::{
    Json,
    extract::{Path, State, rejection::JsonRejection},
    http::StatusCode,
};
use global_line_assessment_portal::evidence_contract;
use serde::{Deserialize, Serialize};
use sqlx::FromRow;

use crate::{
    auth::AuthenticatedPrincipal,
    state::AppState,
    tenant_context::{TenantContextError, TenantRole, begin_for_tenant, is_uuid},
};

#[derive(Debug, Serialize, FromRow)]
pub struct EvidenceMetadata {
    pub id: String,
    pub evidence_type: String,
    pub original_filename: Option<String>,
    pub media_type: Option<String>,
    pub byte_size: Option<i64>,
    pub sensitivity: String,
    pub verification_status: String,
    pub upload_status: String,
    pub scan_status: String,
    pub control_assessment_id: Option<String>,
    pub collected_at: Option<String>,
    pub uploaded_at: Option<String>,
    pub retention_until: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize)]
pub struct EvidenceList {
    pub items: Vec<EvidenceMetadata>,
}

#[derive(Debug, Serialize)]
pub struct EvidenceResponse {
    pub item: EvidenceMetadata,
    pub upload: UploadAvailability,
    pub note: &'static str,
}

#[derive(Debug, Serialize)]
pub struct UploadAvailability {
    pub available: bool,
    pub state: &'static str,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateEvidenceRequest {
    #[serde(rename = "evidenceType", alias = "evidence_type")]
    pub evidence_type: String,
    pub filename: String,
    #[serde(rename = "mediaType", alias = "media_type")]
    pub media_type: String,
    #[serde(rename = "byteSize", alias = "byte_size")]
    pub byte_size: i64,
    #[serde(
        rename = "controlAssessmentId",
        alias = "control_assessment_id",
        default,
        deserialize_with = "crate::request_deserialization::deserialize_non_null_optional"
    )]
    pub control_assessment_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "crate::request_deserialization::deserialize_non_null_optional"
    )]
    pub sensitivity: Option<String>,
    #[serde(
        rename = "retentionUntil",
        alias = "retention_until",
        default,
        deserialize_with = "crate::request_deserialization::deserialize_non_null_optional"
    )]
    pub retention_until: Option<String>,
}

fn valid_evidence_type(value: &str) -> bool {
    matches!(
        value,
        "configuration"
            | "screenshot"
            | "log_export"
            | "policy_document"
            | "interview_note"
            | "other"
    )
}

fn valid_create(request: &CreateEvidenceRequest) -> bool {
    let filename = request.filename.trim();
    let media_type = request.media_type.trim();
    valid_evidence_type(&request.evidence_type)
        && evidence_contract::valid_filename(filename)
        && evidence_contract::valid_media_type(media_type)
        && evidence_contract::valid_byte_size(request.byte_size)
        && request.control_assessment_id.as_deref().is_none_or(is_uuid)
        && request
            .sensitivity
            .as_deref()
            .is_none_or(evidence_contract::valid_sensitivity)
        && request
            .retention_until
            .as_deref()
            .is_none_or(valid_datetime)
}

fn valid_datetime(value: &str) -> bool {
    time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339).is_ok()
}

fn map_database_error(error: sqlx::Error, operation: &'static str) -> StatusCode {
    if let Some(database_error) = error.as_database_error() {
        match database_error.code().as_deref() {
            Some("23514") | Some("23503") => return StatusCode::BAD_REQUEST,
            Some("42501") => return StatusCode::FORBIDDEN,
            _ => {}
        }
    }
    tracing::error!(%error, operation, "evidence metadata database operation failed");
    StatusCode::INTERNAL_SERVER_ERROR
}

async fn begin_evidence_context(
    state: &AppState,
    principal: &crate::auth::Principal,
    tenant_id: &str,
    engagement_id: &str,
) -> Result<crate::tenant_context::TenantScopedTransaction, StatusCode> {
    let mut scoped = match begin_for_tenant(&state.db, principal, tenant_id).await {
        Ok(scoped) => scoped,
        Err(TenantContextError::Forbidden) => return Err(StatusCode::NOT_FOUND),
        Err(TenantContextError::Database(error)) => {
            tracing::error!(%error, "evidence tenant authorization failed");
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
    };

    let role = scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?;
    if role == TenantRole::ClientViewer {
        return Err(StatusCode::FORBIDDEN);
    }

    // This lookup applies engagement RLS as well as tenant membership checks.
    // It prevents a same-tenant member from selecting evidence for an unassigned engagement.
    let visible = sqlx::query_scalar::<_, String>(
        "SELECT id::text FROM engagements WHERE tenant_id = $1::uuid AND id = $2::uuid",
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(engagement_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "evidence engagement visibility"))?;

    if visible.is_none() {
        return Err(StatusCode::NOT_FOUND);
    }
    Ok(scoped)
}

/// List evidence metadata only. Storage keys and file bytes are never exposed.
pub async fn list(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
) -> Result<Json<EvidenceList>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut scoped = begin_evidence_context(&state, &principal, &tenant_id, &engagement_id).await?;

    let items = sqlx::query_as::<_, EvidenceMetadata>(
        r#"SELECT id::text AS id, evidence_type, original_filename, media_type, byte_size,
                  sensitivity, verification_status, upload_status, scan_status,
                  control_assessment_id::text AS control_assessment_id,
                  to_char(collected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS collected_at,
                  to_char(uploaded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS uploaded_at,
                  to_char(retention_until AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS retention_until,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
             FROM evidence_references
            WHERE tenant_id = $1::uuid AND engagement_id = $2::uuid
            ORDER BY created_at DESC, id DESC LIMIT 200"#
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .fetch_all(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "evidence metadata list"))?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "evidence metadata list transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(EvidenceList { items }))
}

/// Retrieve one evidence metadata record without exposing its private storage key or file bytes.
pub async fn get_detail(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id, evidence_id)): Path<(String, String, String)>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) || !is_uuid(&evidence_id) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut scoped = begin_evidence_context(&state, &principal, &tenant_id, &engagement_id).await?;

    let item = sqlx::query_as::<_, EvidenceMetadata>(
        r#"SELECT id::text AS id, evidence_type, original_filename, media_type, byte_size,
                  sensitivity, verification_status, upload_status, scan_status,
                  control_assessment_id::text AS control_assessment_id,
                  to_char(collected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS collected_at,
                  to_char(uploaded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS uploaded_at,
                  to_char(retention_until AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS retention_until,
                  to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at
             FROM evidence_references
            WHERE tenant_id = $1::uuid AND engagement_id = $2::uuid AND id = $3::uuid"#
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .bind(&evidence_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "evidence metadata detail"))?;

    let Some(item) = item else {
        return Err(StatusCode::NOT_FOUND);
    };

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "evidence metadata detail transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(serde_json::json!({"item": item})))
}

/// Register metadata in quarantine-pending state. No upload URL or storage access is issued.
pub async fn create(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
    Path((tenant_id, engagement_id)): Path<(String, String)>,
    payload: Result<Json<CreateEvidenceRequest>, JsonRejection>,
) -> Result<(StatusCode, Json<EvidenceResponse>), StatusCode> {
    let Json(request) = payload.map_err(|_| StatusCode::BAD_REQUEST)?;
    if !is_uuid(&tenant_id) || !is_uuid(&engagement_id) || !valid_create(&request) {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut scoped = begin_evidence_context(&state, &principal, &tenant_id, &engagement_id).await?;
    if !scoped
        .tenant
        .checked_role()
        .map_err(|_| StatusCode::FORBIDDEN)?
        .can_assess()
    {
        return Err(StatusCode::FORBIDDEN);
    }

    let eligible = sqlx::query_scalar::<_, String>(
        "SELECT id::text FROM engagements WHERE tenant_id = $1::uuid AND id = $2::uuid AND status IN ('draft','active','in_review')",
    )
    .bind(&scoped.tenant.tenant_id)
    .bind(&engagement_id)
    .fetch_optional(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "evidence engagement status"))?;
    if eligible.is_none() {
        return Err(StatusCode::NOT_FOUND);
    }

    if let Some(control_assessment_id) = request.control_assessment_id.as_deref() {
        let control = sqlx::query_scalar::<_, String>(
            "SELECT id::text FROM control_assessments WHERE tenant_id = $1::uuid AND engagement_id = $2::uuid AND id = $3::uuid",
        )
        .bind(&scoped.tenant.tenant_id)
        .bind(&engagement_id)
        .bind(control_assessment_id)
        .fetch_optional(&mut *scoped.tx)
        .await
        .map_err(|error| map_database_error(error, "evidence control assessment validation"))?;
        if control.is_none() {
            return Err(StatusCode::BAD_REQUEST);
        }
    }

    let object_id = sqlx::query_scalar::<_, String>("SELECT gen_random_uuid()::text")
        .fetch_one(&mut *scoped.tx)
        .await
        .map_err(|error| map_database_error(error, "evidence object identifier"))?;
    let storage_key = format!("quarantine/{}/{object_id}", scoped.tenant.tenant_id);

    let insert_sql = r#"INSERT INTO evidence_references
             (tenant_id, engagement_id, control_assessment_id, evidence_type, storage_object_key,
              original_filename, media_type, byte_size, sensitivity, retention_until,
              upload_status, scan_status)
           VALUES ($1::uuid, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9,
                   $10::timestamptz, 'pending', 'pending')
           RETURNING id::text AS id,
                     evidence_type, original_filename, media_type, byte_size, sensitivity,
                     verification_status, upload_status, scan_status,
                     control_assessment_id::text AS control_assessment_id,
                     to_char(collected_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS collected_at,
                     to_char(uploaded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS uploaded_at,
                     to_char(retention_until AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS retention_until,
                     to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at"#;

    let item = sqlx::query_as::<_, EvidenceMetadata>(insert_sql)
        .bind(&scoped.tenant.tenant_id)
        .bind(&engagement_id)
        .bind(request.control_assessment_id.as_deref())
        .bind(&request.evidence_type)
        .bind(&storage_key)
        .bind(request.filename.trim())
        .bind(request.media_type.trim().to_ascii_lowercase())
        .bind(request.byte_size)
        .bind(request.sensitivity.as_deref().unwrap_or("confidential"))
        .bind(request.retention_until.as_deref())
        .fetch_one(&mut *scoped.tx)
        .await
        .map_err(|error| map_database_error(error, "evidence metadata create"))?;

    sqlx::query(
        "SELECT public.app_record_audit_event('evidence.metadata_registered', 'evidence_reference', $1::uuid, jsonb_build_object('engagement_id', $2::uuid, 'evidence_type', $3::text))",
    )
    .bind(&item.id)
    .bind(&engagement_id)
    .bind(&request.evidence_type)
    .execute(&mut *scoped.tx)
    .await
    .map_err(|error| map_database_error(error, "evidence metadata audit"))?;

    scoped.tx.commit().await.map_err(|error| {
        tracing::error!(%error, "evidence metadata create transaction commit failed");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok((
        StatusCode::CREATED,
        Json(EvidenceResponse {
            item,
            upload: UploadAvailability {
                available: false,
                state: "storage_not_configured",
            },
            note: "Metadata only. No upload URL is issued and no file is stored until private object storage and malware scanning are configured.",
        }),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_request() -> CreateEvidenceRequest {
        CreateEvidenceRequest {
            evidence_type: "configuration".into(),
            filename: "network-config.txt".into(),
            media_type: "text/plain".into(),
            byte_size: 1024,
            control_assessment_id: Some("11111111-1111-4111-8111-111111111111".into()),
            sensitivity: Some("confidential".into()),
            retention_until: Some("2027-12-31T23:59:59Z".into()),
        }
    }

    #[test]
    fn portal_camel_case_and_snake_case_evidence_payloads_are_compatible() {
        let portal: CreateEvidenceRequest = serde_json::from_value(serde_json::json!({
            "evidenceType": "configuration",
            "filename": "network-config.txt",
            "mediaType": "text/plain",
            "byteSize": 1024,
            "controlAssessmentId": "11111111-1111-4111-8111-111111111111",
            "sensitivity": "confidential",
            "retentionUntil": "2027-12-31T23:59:59Z"
        }))
        .expect("portal camelCase evidence payload must deserialize");
        assert_eq!(portal.evidence_type, "configuration");
        assert_eq!(portal.media_type, "text/plain");
        assert_eq!(portal.byte_size, 1024);
        assert_eq!(
            portal.control_assessment_id.as_deref(),
            Some("11111111-1111-4111-8111-111111111111")
        );
        assert_eq!(
            portal.retention_until.as_deref(),
            Some("2027-12-31T23:59:59Z")
        );

        let legacy: CreateEvidenceRequest = serde_json::from_value(serde_json::json!({
            "evidence_type": "configuration",
            "filename": "network-config.txt",
            "media_type": "text/plain",
            "byte_size": 1024,
            "control_assessment_id": "11111111-1111-4111-8111-111111111111",
            "sensitivity": "confidential",
            "retention_until": "2027-12-31T23:59:59Z"
        }))
        .expect("snake_case compatibility payload must deserialize");
        assert_eq!(legacy.evidence_type, portal.evidence_type);
        assert_eq!(legacy.media_type, portal.media_type);
        assert_eq!(legacy.byte_size, portal.byte_size);
        assert_eq!(legacy.control_assessment_id, portal.control_assessment_id);
        assert_eq!(legacy.retention_until, portal.retention_until);
    }

    #[test]
    fn accepts_only_supported_evidence_metadata() {
        assert!(valid_create(&valid_request()));
        let mut invalid = valid_request();
        invalid.media_type = "application/x-executable".into();
        assert!(!valid_create(&invalid));
        let mut invalid = valid_request();
        invalid.byte_size = evidence_contract::MAX_EVIDENCE_BYTES + 1;
        assert!(!valid_create(&invalid));
        let mut invalid = valid_request();
        invalid.evidence_type = "unknown".into();
        assert!(!valid_create(&invalid));
    }

    #[test]
    fn rejects_empty_or_oversized_filenames() {
        let mut invalid = valid_request();
        invalid.filename = "   ".into();
        assert!(!valid_create(&invalid));
        let mut invalid = valid_request();
        invalid.filename = "../private.txt".into();
        assert!(!valid_create(&invalid));
        let mut invalid = valid_request();
        invalid.filename = "x".repeat(256);
        assert!(!valid_create(&invalid));
    }

    #[test]
    fn sensitivity_and_retention_values_are_validated() {
        let mut invalid = valid_request();
        invalid.sensitivity = Some("public".into());
        assert!(!valid_create(&invalid));
        let mut invalid = valid_request();
        invalid.retention_until = Some("not-a-date".into());
        assert!(!valid_create(&invalid));
    }

    #[test]
    fn rejects_control_characters_and_windows_path_separators_in_filenames() {
        for filename in [
            r"report\\private.txt",
            "line\\u{000A}-injected.txt",
            "tab\\u{0009}name.txt",
        ] {
            let mut invalid = valid_request();
            invalid.filename = filename.into();
            assert!(
                !valid_create(&invalid),
                "filename should be rejected: {filename:?}"
            );
        }
    }

    #[test]
    fn rejects_nonportable_filename_metadata_at_the_backend_boundary() {
        for filename in [
            "alternate:stream.txt",
            "quoted\"name.txt",
            "pipe|name.txt",
            "question?.txt",
            "wildcard*.txt",
            "angle<name>.txt",
            "trailing-dot.",
        ] {
            let mut invalid = valid_request();
            invalid.filename = filename.into();
            assert!(
                !valid_create(&invalid),
                "backend must reject nonportable filename: {filename:?}"
            );
        }
    }

    #[test]
    fn media_type_contract_rejects_parameters_and_unlisted_types() {
        for media_type in [
            "text/plain; charset=utf-8",
            "application/octet-stream",
            "application/x-msdownload",
        ] {
            let mut invalid = valid_request();
            invalid.media_type = media_type.into();
            assert!(
                !valid_create(&invalid),
                "backend must reject unsupported media type: {media_type:?}"
            );
        }
    }

    #[test]
    fn evidence_metadata_serialization_never_exposes_private_storage_fields() {
        let item = EvidenceMetadata {
            id: "11111111-1111-4111-8111-111111111111".into(),
            evidence_type: "configuration".into(),
            original_filename: Some("network-config.txt".into()),
            media_type: Some("text/plain".into()),
            byte_size: Some(1024),
            sensitivity: "confidential".into(),
            verification_status: "pending".into(),
            upload_status: "pending".into(),
            scan_status: "pending".into(),
            control_assessment_id: None,
            collected_at: None,
            uploaded_at: None,
            retention_until: None,
            created_at: "2026-12-28T00:00:00Z".into(),
        };
        let value = serde_json::to_value(item).expect("metadata serializes");
        for forbidden in [
            "storage_object_key",
            "storage_key",
            "download_url",
            "upload_url",
            "file_bytes",
        ] {
            assert!(
                value.get(forbidden).is_none(),
                "private field leaked: {forbidden}"
            );
        }
    }

    #[test]
    fn create_response_is_metadata_only_and_never_advertises_transfer_urls() {
        let item = EvidenceMetadata {
            id: "11111111-1111-4111-8111-111111111111".into(),
            evidence_type: "configuration".into(),
            original_filename: Some("network-config.txt".into()),
            media_type: Some("text/plain".into()),
            byte_size: Some(1024),
            sensitivity: "confidential".into(),
            verification_status: "pending".into(),
            upload_status: "pending".into(),
            scan_status: "pending".into(),
            control_assessment_id: None,
            collected_at: None,
            uploaded_at: None,
            retention_until: None,
            created_at: "2027-01-02T00:00:00Z".into(),
        };
        let response = EvidenceResponse {
            item,
            upload: UploadAvailability {
                available: false,
                state: "storage_not_configured",
            },
            note: "Metadata only. No upload URL is issued and no file is stored until private object storage and malware scanning are configured.",
        };
        let value = serde_json::to_value(response).expect("evidence response serializes");

        assert_eq!(value["upload"]["available"], false);
        assert_eq!(value["upload"]["state"], "storage_not_configured");
        for forbidden in [
            "upload_url",
            "uploadUrl",
            "download_url",
            "downloadUrl",
            "storage_object_key",
            "storageObjectKey",
            "file_bytes",
        ] {
            assert!(
                value.get(forbidden).is_none(),
                "transfer or storage field leaked: {forbidden}"
            );
            assert!(
                value["item"].get(forbidden).is_none(),
                "transfer or storage field leaked from item: {forbidden}"
            );
        }
        assert!(
            value["note"]
                .as_str()
                .is_some_and(|note| note.contains("No upload URL is issued"))
        );
    }

    #[test]
    fn upload_availability_stays_disabled_until_storage_is_configured() {
        let value = serde_json::to_value(UploadAvailability {
            available: false,
            state: "storage_not_configured",
        })
        .expect("upload availability serializes");
        assert_eq!(value["available"], false);
        assert_eq!(value["state"], "storage_not_configured");
    }

    #[test]
    fn evidence_size_boundaries_are_inclusive_and_reject_zero_or_over_limit() {
        let mut request = valid_request();
        request.byte_size = 1;
        assert!(
            valid_create(&request),
            "one byte is the minimum accepted size"
        );

        request.byte_size = evidence_contract::MAX_EVIDENCE_BYTES;
        assert!(
            valid_create(&request),
            "the configured maximum is inclusive"
        );

        request.byte_size = 0;
        assert!(!valid_create(&request), "empty evidence must be rejected");

        request.byte_size = -1;
        assert!(
            !valid_create(&request),
            "negative evidence size must be rejected"
        );

        request.byte_size = evidence_contract::MAX_EVIDENCE_BYTES + 1;
        assert!(
            !valid_create(&request),
            "evidence above the configured maximum must be rejected"
        );
    }

    #[test]
    fn evidence_filename_limit_counts_unicode_scalar_values_after_trimming() {
        let mut request = valid_request();
        request.filename = format!(" {} ", "ع".repeat(255));
        assert!(
            valid_create(&request),
            "255 Unicode scalar values are accepted after trimming"
        );

        request.filename = "ع".repeat(256);
        assert!(
            !valid_create(&request),
            "256 Unicode scalar values exceed the filename limit"
        );
    }

    #[test]
    fn evidence_media_type_allowlist_is_case_insensitive_but_exact() {
        let mut request = valid_request();
        request.media_type = "TEXT/PLAIN".into();
        assert!(valid_create(&request));

        request.media_type = " application/pdf ".into();
        assert!(valid_create(&request));

        request.media_type = "text/plain; charset=utf-8".into();
        assert!(
            !valid_create(&request),
            "parameters are not accepted as a different MIME value"
        );

        request.media_type = "application/x-msdownload".into();
        assert!(!valid_create(&request));
    }

    #[test]
    fn optional_control_assessment_id_must_be_a_canonical_uuid_shape() {
        let mut request = valid_request();
        request.control_assessment_id = None;
        assert!(
            valid_create(&request),
            "an omitted control assessment is allowed"
        );

        for invalid_id in [
            "",
            "not-a-uuid",
            "11111111222243338444555555555555",
            "11111111-2222-4333-8444-55555555555g",
            "11111111-2222-4333-8444-555555555555/extra",
        ] {
            request.control_assessment_id = Some(invalid_id.to_owned());
            assert!(
                !valid_create(&request),
                "invalid control assessment ID: {invalid_id}"
            );
        }

        request.control_assessment_id = Some("AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA".to_owned());
        assert!(
            valid_create(&request),
            "UUID hexadecimal digits are case-insensitive"
        );
    }

    #[test]
    fn evidence_request_rejects_unrecognized_fields() {
        let payload = serde_json::json!({
            "evidenceType": "configuration",
            "filename": "network-config.txt",
            "mediaType": "text/plain",
            "byteSize": 1024,
            "unexpectedStorageKey": "private/object/key"
        });
        assert!(
            serde_json::from_value::<CreateEvidenceRequest>(payload).is_err(),
            "unknown fields must not be silently accepted"
        );
    }

    #[test]
    fn evidence_type_and_sensitivity_allowlists_fail_closed() {
        let mut request = valid_request();
        for evidence_type in [
            "configuration",
            "screenshot",
            "log_export",
            "policy_document",
            "interview_note",
            "other",
        ] {
            request.evidence_type = evidence_type.to_owned();
            assert!(
                valid_create(&request),
                "declared evidence type: {evidence_type}"
            );
        }
        for evidence_type in ["", "CONFIGURATION", "executable", "unknown"] {
            request.evidence_type = evidence_type.to_owned();
            assert!(
                !valid_create(&request),
                "undeclared evidence type: {evidence_type}"
            );
        }

        request.evidence_type = "configuration".to_owned();
        for sensitivity in ["internal", "confidential", "restricted"] {
            request.sensitivity = Some(sensitivity.to_owned());
            assert!(
                valid_create(&request),
                "declared sensitivity: {sensitivity}"
            );
        }
        for sensitivity in ["", "public", "secret", "Restricted"] {
            request.sensitivity = Some(sensitivity.to_owned());
            assert!(
                !valid_create(&request),
                "undeclared sensitivity: {sensitivity}"
            );
        }
    }

    #[test]
    fn optional_evidence_fields_reject_explicit_null_but_allow_omission() {
        let base = serde_json::json!({
            "evidenceType": "configuration",
            "filename": "network-config.txt",
            "mediaType": "text/plain",
            "byteSize": 1024
        });
        assert!(serde_json::from_value::<CreateEvidenceRequest>(base.clone()).is_ok());
        for field in ["controlAssessmentId", "sensitivity", "retentionUntil"] {
            let mut payload = base.clone();
            payload[field] = serde_json::Value::Null;
            assert!(
                serde_json::from_value::<CreateEvidenceRequest>(payload).is_err(),
                "explicit null must be rejected for {field}"
            );
        }
    }
}
