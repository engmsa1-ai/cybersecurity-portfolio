//! Dedicated database boundary for the evidence scanner worker.
//!
//! This module only leases evidence and records a verdict produced by an
//! independently configured malware engine. It deliberately does not pretend
//! that a scanner engine or object-storage transport is implemented here.

use sqlx::{FromRow, PgPool, Postgres, Transaction};

use crate::tenant_context::is_uuid;

const MAX_BATCH_SIZE: i32 = 100;
const MIN_LEASE_SECONDS: i32 = 30;
const MAX_LEASE_SECONDS: i32 = 3600;
const MAX_EVIDENCE_BYTES: i64 = 100 * 1024 * 1024;
const MAX_OBJECT_KEY_BYTES: usize = 1024;
const MAX_FILENAME_BYTES: usize = 255;
const MAX_MEDIA_TYPE_BYTES: usize = 255;

#[derive(Debug, Clone, PartialEq, Eq, FromRow)]
pub struct EvidenceScanLease {
    pub id: String,
    pub tenant_id: String,
    pub scan_claim_token: String,
    pub scan_claimed_at: String,
    pub scan_lease_expires_at: String,
    /// Private object-store locator; never serialize this lease into an API response.
    pub storage_object_key: String,
    pub original_filename: Option<String>,
    pub media_type: Option<String>,
    pub byte_size: Option<i64>,
    pub scan_attempts: i32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanVerdict {
    Clean,
    Malicious,
    Error,
}

impl ScanVerdict {
    fn as_database_value(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Malicious => "malicious",
            Self::Error => "error",
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum EvidenceScanError {
    #[error("tenant identifier is invalid")]
    InvalidTenant,
    #[error("scanner batch size must be between 1 and 100")]
    InvalidBatchSize,
    #[error("scanner lease must be between 30 and 3600 seconds")]
    InvalidLeaseDuration,
    #[error("scanner database connection must authenticate as evidence_scanner")]
    WrongDatabaseRole,
    #[error("evidence object key is invalid")]
    InvalidObjectKey,
    #[error("evidence metadata is invalid or incomplete")]
    InvalidEvidenceMetadata,
    #[error("evidence exceeds the scanner size limit")]
    EvidenceTooLarge,
    #[error("evidence scan database operation failed")]
    Database(#[from] sqlx::Error),
}

/// A scanner repository must be backed by a dedicated database URL whose
/// authenticated PostgreSQL role is evidence_scanner, never the API runtime.
#[derive(Clone)]
pub struct EvidenceScanRepository {
    pool: PgPool,
}

/// Validate untrusted metadata before an object-store adapter is allowed to fetch bytes.
/// The key remains opaque: it is never interpreted as a local filesystem path.
pub fn validate_scan_object_metadata(
    lease: &EvidenceScanLease,
) -> Result<(), EvidenceScanError> {
    let key = lease.storage_object_key.as_str();
    if key.is_empty()
        || key.len() > MAX_OBJECT_KEY_BYTES
        || key.starts_with('/')
        || key.contains('\\')
        || key.chars().any(char::is_control)
        || key.split('/').any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(EvidenceScanError::InvalidObjectKey);
    }

    let Some(size) = lease.byte_size else {
        return Err(EvidenceScanError::InvalidEvidenceMetadata);
    };
    if size <= 0 {
        return Err(EvidenceScanError::InvalidEvidenceMetadata);
    }
    if size > MAX_EVIDENCE_BYTES {
        return Err(EvidenceScanError::EvidenceTooLarge);
    }

    if lease.original_filename.as_ref().is_some_and(|name| {
        name.is_empty() || name.len() > MAX_FILENAME_BYTES || name.chars().any(char::is_control)
    }) {
        return Err(EvidenceScanError::InvalidEvidenceMetadata);
    }
    if lease.media_type.as_ref().is_some_and(|kind| {
        kind.is_empty() || kind.len() > MAX_MEDIA_TYPE_BYTES || kind.chars().any(char::is_control)
    }) {
        return Err(EvidenceScanError::InvalidEvidenceMetadata);
    }
    Ok(())
}

impl EvidenceScanRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    async fn begin_tenant_transaction(
        &self,
        tenant_id: &str,
    ) -> Result<Transaction<'static, Postgres>, EvidenceScanError> {
        if !is_uuid(tenant_id) {
            return Err(EvidenceScanError::InvalidTenant);
        }

        let mut tx = self.pool.begin().await?;
        let role: String = sqlx::query_scalar("SELECT current_user")
            .fetch_one(&mut *tx)
            .await?;
        if role != "evidence_scanner" {
            return Err(EvidenceScanError::WrongDatabaseRole);
        }

        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(tenant_id)
            .execute(&mut *tx)
            .await?;

        Ok(tx)
    }

    /// Atomically lease a bounded batch for exactly one tenant.
    pub async fn claim_batch(
        &self,
        tenant_id: &str,
        batch_size: i32,
        lease_seconds: i32,
    ) -> Result<Vec<EvidenceScanLease>, EvidenceScanError> {
        if !(1..=MAX_BATCH_SIZE).contains(&batch_size) {
            return Err(EvidenceScanError::InvalidBatchSize);
        }
        if !(MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&lease_seconds) {
            return Err(EvidenceScanError::InvalidLeaseDuration);
        }

        let mut tx = self.begin_tenant_transaction(tenant_id).await?;
        let leases = sqlx::query_as::<_, EvidenceScanLease>(
            r#"SELECT id::text AS id,
                      tenant_id::text AS tenant_id,
                      scan_claim_token::text AS scan_claim_token,
                      to_char(scan_claimed_at AT TIME ZONE 'UTC',
                              'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS scan_claimed_at,
                      to_char(scan_lease_expires_at AT TIME ZONE 'UTC',
                              'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS scan_lease_expires_at,
                      storage_object_key,
                      original_filename,
                      media_type,
                      byte_size,
                      scan_attempts
                 FROM claim_evidence_scan_batch($1, $2)"#,
        )
        .bind(batch_size)
        .bind(lease_seconds)
        .fetch_all(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(leases)
    }

    /// Finalize only the exact lease owner. A late worker with an expired or
    /// superseded token updates zero rows and cannot overwrite a newer verdict.
    pub async fn finalize(
        &self,
        lease: &EvidenceScanLease,
        verdict: ScanVerdict,
    ) -> Result<bool, EvidenceScanError> {
        if !is_uuid(&lease.tenant_id) || !is_uuid(&lease.id) || !is_uuid(&lease.scan_claim_token) {
            return Err(EvidenceScanError::InvalidTenant);
        }

        validate_scan_object_metadata(lease)?;
        let mut tx = self.begin_tenant_transaction(&lease.tenant_id).await?;
        let upload_status = if verdict == ScanVerdict::Clean {
            "available"
        } else {
            "quarantined"
        };

        let updated = sqlx::query(
            r#"UPDATE evidence_references
                  SET scan_status = $1,
                      upload_status = $2,
                      scan_claim_token = NULL,
                      scan_claimed_at = NULL,
                      scan_lease_expires_at = NULL
                WHERE id = $3::uuid
                  AND tenant_id = $4::uuid
                  AND scan_status = 'scanning'
                  AND scan_claim_token = $5::uuid
                  AND scan_lease_expires_at > clock_timestamp()"#,
        )
        .bind(verdict.as_database_value())
        .bind(upload_status)
        .bind(&lease.id)
        .bind(&lease.tenant_id)
        .bind(&lease.scan_claim_token)
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(updated.rows_affected() == 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;


    fn sample_lease() -> EvidenceScanLease {
        EvidenceScanLease {
            id: "11111111-1111-4111-8111-111111111111".into(),
            tenant_id: "22222222-2222-4222-8222-222222222222".into(),
            scan_claim_token: "33333333-3333-4333-8333-333333333333".into(),
            scan_claimed_at: "2027-01-02T00:00:00Z".into(),
            scan_lease_expires_at: "2027-01-02T00:05:00Z".into(),
            storage_object_key: "tenant-a/evidence/opaque-id".into(),
            original_filename: Some("assessment.pdf".into()),
            media_type: Some("application/pdf".into()),
            byte_size: Some(1024),
            scan_attempts: 1,
        }
    }

    #[test]
    fn accepts_bounded_opaque_object_metadata() {
        assert!(validate_scan_object_metadata(&sample_lease()).is_ok());
    }

    #[test]
    fn rejects_object_key_path_traversal_and_absolute_paths() {
        for key in ["../secret", "tenant/../secret", "/absolute/key", "tenant\\secret", "tenant//key"] {
            let mut lease = sample_lease();
            lease.storage_object_key = key.into();
            assert!(matches!(validate_scan_object_metadata(&lease), Err(EvidenceScanError::InvalidObjectKey)));
        }
    }

    #[test]
    fn rejects_missing_zero_and_oversized_objects_before_download() {
        let mut lease = sample_lease();
        lease.byte_size = None;
        assert!(matches!(validate_scan_object_metadata(&lease), Err(EvidenceScanError::InvalidEvidenceMetadata)));
        lease.byte_size = Some(0);
        assert!(matches!(validate_scan_object_metadata(&lease), Err(EvidenceScanError::InvalidEvidenceMetadata)));
        lease.byte_size = Some(MAX_EVIDENCE_BYTES + 1);
        assert!(matches!(validate_scan_object_metadata(&lease), Err(EvidenceScanError::EvidenceTooLarge)));
    }

    #[test]
    fn rejects_control_characters_in_descriptive_metadata() {
        let mut lease = sample_lease();
        lease.original_filename = Some("report\nsecret.pdf".into());
        assert!(matches!(validate_scan_object_metadata(&lease), Err(EvidenceScanError::InvalidEvidenceMetadata)));
    }

    #[test]
    fn verdict_mapping_is_closed_and_exact() {
        assert_eq!(ScanVerdict::Clean.as_database_value(), "clean");
        assert_eq!(ScanVerdict::Malicious.as_database_value(), "malicious");
        assert_eq!(ScanVerdict::Error.as_database_value(), "error");
    }

    #[test]
    fn lease_identifiers_require_uuid_shape() {
        assert!(is_uuid("11111111-1111-4111-8111-111111111111"));
        assert!(!is_uuid("not-a-uuid"));
        assert!(!is_uuid("11111111-1111-4111-8111-11111111111g"));
    }

    #[test]
    fn batch_and_lease_bounds_are_explicit() {
        assert!((1..=MAX_BATCH_SIZE).contains(&1));
        assert!((1..=MAX_BATCH_SIZE).contains(&MAX_BATCH_SIZE));
        assert!(!(1..=MAX_BATCH_SIZE).contains(&0));
        assert!(!(1..=MAX_BATCH_SIZE).contains(&(MAX_BATCH_SIZE + 1)));
        assert!((MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&MIN_LEASE_SECONDS));
        assert!((MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&MAX_LEASE_SECONDS));
        assert!(!(MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&(MIN_LEASE_SECONDS - 1)));
        assert!(!(MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&(MAX_LEASE_SECONDS + 1)));
    }
}
