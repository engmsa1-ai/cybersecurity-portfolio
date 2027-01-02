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
    #[error("evidence scan database operation failed")]
    Database(#[from] sqlx::Error),
}

/// A scanner repository must be backed by a dedicated database URL whose
/// authenticated PostgreSQL role is evidence_scanner, never the API runtime.
#[derive(Clone)]
pub struct EvidenceScanRepository {
    pool: PgPool,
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
