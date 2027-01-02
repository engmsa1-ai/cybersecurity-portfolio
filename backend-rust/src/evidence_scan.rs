//! Dedicated database boundary for the evidence scanner worker.
//!
//! This module only leases evidence and records a verdict produced by an
//! independently configured malware engine. It deliberately does not pretend
//! that a scanner engine or object-storage transport is implemented here.

use sha2::{Digest, Sha256};
use sqlx::{FromRow, PgPool, Postgres, Transaction};
use std::time::Duration;

use tokio::{
    io::{AsyncRead, AsyncReadExt},
    time::timeout,
};

use crate::tenant_context::is_uuid;

const MAX_BATCH_SIZE: i32 = 100;
const MIN_LEASE_SECONDS: i32 = 30;
const MAX_LEASE_SECONDS: i32 = 3600;
const MAX_EVIDENCE_BYTES: i64 = 100 * 1024 * 1024;
const MAX_OBJECT_KEY_BYTES: usize = 1024;
const MAX_FILENAME_CHARS: usize = 255;
const MAX_FILENAME_BYTES: usize = MAX_FILENAME_CHARS * 4;
const MAX_MEDIA_TYPE_CHARS: usize = 120;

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
    pub sha256_hex: Option<String>,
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
    #[error("evidence content does not match its declared media type")]
    InvalidContentSignature,
    #[error("evidence exceeds the scanner size limit")]
    EvidenceTooLarge,
    #[error("evidence stream length does not match its declared size")]
    ObjectLengthMismatch,
    #[error("evidence stream SHA-256 does not match its recorded digest")]
    ObjectDigestMismatch,
    #[error("recorded evidence SHA-256 is invalid")]
    InvalidExpectedDigest,
    #[error("evidence object stream could not be read")]
    ObjectRead(#[source] std::io::Error),
    #[error("evidence object stream exceeded its read deadline")]
    ObjectReadTimeout,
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
pub fn validate_scan_object_metadata(lease: &EvidenceScanLease) -> Result<(), EvidenceScanError> {
    let key = lease.storage_object_key.as_str();
    if key.is_empty()
        || key.len() > MAX_OBJECT_KEY_BYTES
        || key.starts_with('/')
        || key.contains('\\')
        || key.chars().any(char::is_control)
        || key
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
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
        name.is_empty()
            || name.len() > MAX_FILENAME_BYTES
            || name.chars().count() > MAX_FILENAME_CHARS
            || matches!(name.as_str(), "." | "..")
            || name.contains('/')
            || name.contains('\\')
            || name.ends_with('.')
            || name.ends_with(' ')
            || name.chars().any(char::is_control)
    }) {
        return Err(EvidenceScanError::InvalidEvidenceMetadata);
    }
    if lease.media_type.as_ref().is_some_and(|kind| {
        let normalized = kind.trim().to_ascii_lowercase();
        kind.chars().count() > MAX_MEDIA_TYPE_CHARS
            || kind.chars().any(char::is_control)
            || !matches!(
                normalized.as_str(),
                "application/pdf"
                    | "text/plain"
                    | "text/csv"
                    | "application/json"
                    | "image/png"
                    | "image/jpeg"
                    | "image/webp"
                    | "application/zip"
            )
    }) {
        return Err(EvidenceScanError::InvalidEvidenceMetadata);
    }
    Ok(())
}

/// Check a bounded prefix of the actual object bytes against its declared media type.
/// This is a format-mismatch guard, not a malware verdict or a substitute for a scanner.
pub fn validate_content_signature(
    media_type: &str,
    prefix: &[u8],
) -> Result<(), EvidenceScanError> {
    let normalized = media_type.trim().to_ascii_lowercase();
    let matches = match normalized.as_str() {
        "application/pdf" => prefix.starts_with(b"%PDF-"),
        "image/png" => prefix.starts_with(b"\x89PNG\r\n\x1a\n"),
        "image/jpeg" => prefix.starts_with(&[0xff, 0xd8, 0xff]),
        "image/webp" => prefix.len() >= 12 && &prefix[..4] == b"RIFF" && &prefix[8..12] == b"WEBP",
        "application/zip" => {
            prefix.starts_with(b"PK\x03\x04")
                || prefix.starts_with(b"PK\x05\x06")
                || prefix.starts_with(b"PK\x07\x08")
        }
        "text/plain" | "text/csv" | "application/json" => {
            let utf8_valid = match std::str::from_utf8(prefix) {
                Ok(_) => true,
                Err(error) => error.error_len().is_none(),
            };
            let trimmed = prefix
                .strip_prefix(&[0xef, 0xbb, 0xbf])
                .unwrap_or(prefix)
                .iter()
                .copied()
                .skip_while(|byte| byte.is_ascii_whitespace())
                .collect::<Vec<_>>();
            let lower =
                String::from_utf8_lossy(&trimmed[..trimmed.len().min(32)]).to_ascii_lowercase();
            let looks_like_html = lower.starts_with("<html")
                || lower.starts_with("<!doctype html")
                || lower.starts_with("<script");
            let looks_like_executable = prefix.starts_with(b"MZ")
                || prefix.starts_with(b"\x7fELF")
                || prefix.starts_with(b"#!");
            let looks_like_json = !normalized.eq("application/json")
                || trimmed.is_empty()
                || matches!(
                    trimmed[0],
                    b'{' | b'[' | b'"' | b'-' | b'0'..=b'9' | b't' | b'f' | b'n'
                );
            utf8_valid && !looks_like_html && !looks_like_executable && looks_like_json
        }
        _ => false,
    };

    if matches {
        Ok(())
    } else {
        Err(EvidenceScanError::InvalidContentSignature)
    }
}

/// Verify the declared format from the first bytes, then restore that prefix to the
/// stream so the normal bounded length/hash verifier still processes every byte.
pub async fn verify_object_stream_with_signature<R>(
    reader: &mut R,
    expected_size: u64,
    expected_sha256: Option<&str>,
    media_type: &str,
) -> Result<VerifiedObjectStream, EvidenceScanError>
where
    R: AsyncRead + Unpin,
{
    if expected_size == 0 {
        return Err(EvidenceScanError::InvalidEvidenceMetadata);
    }
    if expected_size > MAX_EVIDENCE_BYTES as u64 {
        return Err(EvidenceScanError::EvidenceTooLarge);
    }

    let target = expected_size.min(16) as usize;
    let mut prefix = [0_u8; 16];
    let filled = timeout(Duration::from_secs(30), async {
        let mut filled = 0;
        while filled < target {
            let read = reader
                .read(&mut prefix[filled..target])
                .await
                .map_err(EvidenceScanError::ObjectRead)?;
            if read == 0 {
                break;
            }
            filled += read;
        }
        Ok::<usize, EvidenceScanError>(filled)
    })
    .await
    .map_err(|_| EvidenceScanError::ObjectReadTimeout)??;

    validate_content_signature(media_type, &prefix[..filled])?;
    let restored_prefix = std::io::Cursor::new(prefix[..filled].to_vec());
    let mut complete_stream = restored_prefix.chain(reader);
    verify_object_stream(&mut complete_stream, expected_size, expected_sha256).await
}

/// Result of bounded streaming verification. The digest is lowercase hexadecimal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedObjectStream {
    pub byte_size: u64,
    pub sha256_hex: String,
}

/// Consume an object stream with a fixed 64-KiB buffer, enforcing the actual
/// byte limit while hashing. The declared length and optional recorded digest
/// are checked only after EOF; callers must fetch from a private authorized
/// object store and must not expose this stream to browser/API clients.
pub async fn verify_object_stream<R>(
    reader: &mut R,
    expected_size: u64,
    expected_sha256: Option<&str>,
) -> Result<VerifiedObjectStream, EvidenceScanError>
where
    R: AsyncRead + Unpin,
{
    verify_object_stream_with_timeouts(
        reader,
        expected_size,
        expected_sha256,
        Duration::from_secs(30),
        Duration::from_secs(600),
    )
    .await
}

/// Internal timeout-injectable implementation keeps production deadlines fixed
/// while allowing deterministic, fast timeout regression tests.
async fn verify_object_stream_with_timeouts<R>(
    reader: &mut R,
    expected_size: u64,
    expected_sha256: Option<&str>,
    idle_timeout: Duration,
    total_timeout: Duration,
) -> Result<VerifiedObjectStream, EvidenceScanError>
where
    R: AsyncRead + Unpin,
{
    if expected_size == 0 {
        return Err(EvidenceScanError::InvalidEvidenceMetadata);
    }
    if expected_size > MAX_EVIDENCE_BYTES as u64 {
        return Err(EvidenceScanError::EvidenceTooLarge);
    }

    if let Some(expected) = expected_sha256
        && (expected.len() != 64 || !expected.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return Err(EvidenceScanError::InvalidExpectedDigest);
    }

    let verification = timeout(total_timeout, async {
        let mut buffer = [0_u8; 64 * 1024];
        let mut total = 0_u64;
        let mut hasher = Sha256::new();

        loop {
            let read = timeout(idle_timeout, reader.read(&mut buffer))
                .await
                .map_err(|_| EvidenceScanError::ObjectReadTimeout)?
                .map_err(EvidenceScanError::ObjectRead)?;
            if read == 0 {
                break;
            }

            total = total
                .checked_add(read as u64)
                .ok_or(EvidenceScanError::EvidenceTooLarge)?;
            if total > MAX_EVIDENCE_BYTES as u64 || total > expected_size {
                return Err(EvidenceScanError::EvidenceTooLarge);
            }
            hasher.update(&buffer[..read]);
        }

        Ok::<_, EvidenceScanError>((total, hasher.finalize()))
    })
    .await
    .map_err(|_| EvidenceScanError::ObjectReadTimeout)??;

    let (total, hash) = verification;
    if total != expected_size {
        return Err(EvidenceScanError::ObjectLengthMismatch);
    }

    let digest = format!("{hash:x}");
    if expected_sha256.is_some_and(|expected| !digest.eq_ignore_ascii_case(expected)) {
        return Err(EvidenceScanError::ObjectDigestMismatch);
    }

    Ok(VerifiedObjectStream {
        byte_size: total,
        sha256_hex: digest,
    })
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

        // The migration deliberately creates evidence_scanner as NOLOGIN.
        // The worker authenticates with a dedicated login role that is granted
        // membership in evidence_scanner, then assumes the least-privilege role
        // transaction-locally. app_runtime must never receive this membership.
        sqlx::query("SET LOCAL ROLE evidence_scanner")
            .execute(&mut *tx)
            .await?;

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
                      sha256_hex,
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

    /// Extend an active lease only while this worker still owns its exact fencing token.
    /// The database preserves the token and attempt count; expired leases cannot be renewed.
    pub async fn renew_lease(
        &self,
        lease: &EvidenceScanLease,
        lease_seconds: i32,
    ) -> Result<bool, EvidenceScanError> {
        if !(MIN_LEASE_SECONDS..=MAX_LEASE_SECONDS).contains(&lease_seconds) {
            return Err(EvidenceScanError::InvalidLeaseDuration);
        }
        if !is_uuid(&lease.tenant_id) || !is_uuid(&lease.id) || !is_uuid(&lease.scan_claim_token) {
            return Err(EvidenceScanError::InvalidTenant);
        }

        let mut tx = self.begin_tenant_transaction(&lease.tenant_id).await?;
        let renewed: bool =
            sqlx::query_scalar("SELECT renew_evidence_scan_lease($1::uuid, $2::uuid, $3)")
                .bind(&lease.id)
                .bind(&lease.scan_claim_token)
                .bind(lease_seconds)
                .fetch_one(&mut *tx)
                .await?;

        tx.commit().await?;
        Ok(renewed)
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
            sha256_hex: None,
            scan_attempts: 1,
        }
    }

    #[test]
    fn accepts_bounded_opaque_object_metadata() {
        assert!(validate_scan_object_metadata(&sample_lease()).is_ok());
    }

    #[test]
    fn rejects_object_key_path_traversal_and_absolute_paths() {
        for key in [
            "../secret",
            "tenant/../secret",
            "/absolute/key",
            "tenant\\secret",
            "tenant//key",
        ] {
            let mut lease = sample_lease();
            lease.storage_object_key = key.into();
            assert!(matches!(
                validate_scan_object_metadata(&lease),
                Err(EvidenceScanError::InvalidObjectKey)
            ));
        }
    }

    #[test]
    fn rejects_missing_zero_and_oversized_objects_before_download() {
        let mut lease = sample_lease();
        lease.byte_size = None;
        assert!(matches!(
            validate_scan_object_metadata(&lease),
            Err(EvidenceScanError::InvalidEvidenceMetadata)
        ));
        lease.byte_size = Some(0);
        assert!(matches!(
            validate_scan_object_metadata(&lease),
            Err(EvidenceScanError::InvalidEvidenceMetadata)
        ));
        lease.byte_size = Some(MAX_EVIDENCE_BYTES + 1);
        assert!(matches!(
            validate_scan_object_metadata(&lease),
            Err(EvidenceScanError::EvidenceTooLarge)
        ));
    }

    #[test]
    fn rejects_unsafe_filename_paths_and_control_characters() {
        for filename in [
            "../secret.pdf",
            r"..\secret.pdf",
            ".",
            "..",
            "trailing-dot.",
            "trailing-space ",
            "report\nsecret.pdf",
        ] {
            let mut lease = sample_lease();
            lease.original_filename = Some(filename.into());
            assert!(
                matches!(
                    validate_scan_object_metadata(&lease),
                    Err(EvidenceScanError::InvalidEvidenceMetadata)
                ),
                "unsafe filename accepted: {filename:?}"
            );
        }
    }

    #[test]
    fn rejects_unsupported_and_oversized_media_type_metadata() {
        for media_type in [
            "application/x-msdownload",
            "text/html",
            "application/octet-stream",
            &"a".repeat(MAX_MEDIA_TYPE_CHARS + 1),
        ] {
            let mut lease = sample_lease();
            lease.media_type = Some(media_type.into());
            assert!(
                matches!(
                    validate_scan_object_metadata(&lease),
                    Err(EvidenceScanError::InvalidEvidenceMetadata)
                ),
                "unsupported media type accepted: {media_type:?}"
            );
        }
    }

    #[test]
    fn validates_binary_content_signatures_against_declared_media_type() {
        for (media_type, prefix) in [
            ("application/pdf", b"%PDF-1.7".as_slice()),
            ("image/png", b"\x89PNG\r\n\x1a\n".as_slice()),
            ("image/jpeg", &[0xff, 0xd8, 0xff, 0xe0][..]),
            ("image/webp", b"RIFF0000WEBP".as_slice()),
            ("application/zip", b"PK\x03\x04".as_slice()),
        ] {
            assert!(validate_content_signature(media_type, prefix).is_ok());
        }
        assert!(matches!(
            validate_content_signature("application/pdf", b"MZ\x90\\0"),
            Err(EvidenceScanError::InvalidContentSignature)
        ));
        assert!(matches!(
            validate_content_signature("image/png", b"not a png"),
            Err(EvidenceScanError::InvalidContentSignature)
        ));
    }

    #[test]
    fn rejects_html_and_executable_content_declared_as_text() {
        for (media_type, prefix) in [
            ("text/plain", b"<!doctype html><html>".as_slice()),
            ("text/csv", b"MZ\x90\\0".as_slice()),
            ("application/json", b"<script>alert(1)</script>".as_slice()),
            ("application/json", b"plain text".as_slice()),
        ] {
            assert!(matches!(
                validate_content_signature(media_type, prefix),
                Err(EvidenceScanError::InvalidContentSignature)
            ));
        }
        assert!(validate_content_signature("text/plain", b"hello, world\n").is_ok());
        assert!(validate_content_signature("text/csv", b"name,score\nA,10\n").is_ok());
        assert!(validate_content_signature("application/json", br#"{"ok":true}"#).is_ok());
    }

    #[tokio::test]
    async fn signature_verification_restores_prefix_before_hashing_full_stream() {
        let bytes = b"%PDF-1.7 sample";
        let mut reader = std::io::Cursor::new(bytes);
        let result = verify_object_stream_with_signature(
            &mut reader,
            bytes.len() as u64,
            None,
            "application/pdf",
        )
        .await
        .unwrap();
        assert_eq!(result.byte_size, bytes.len() as u64);
        assert_eq!(result.sha256_hex, format!("{:x}", Sha256::digest(bytes)));
    }

    #[tokio::test]
    async fn signature_verification_rejects_declared_mime_mismatch_before_acceptance() {
        let mut reader = std::io::Cursor::new(b"MZ\x90\0".as_slice());
        assert!(matches!(
            verify_object_stream_with_signature(&mut reader, 4, None, "application/pdf",).await,
            Err(EvidenceScanError::InvalidContentSignature)
        ));
    }

    #[tokio::test]
    async fn streams_and_hashes_with_expected_sha256() {
        let bytes = b"abc";
        let mut reader = std::io::Cursor::new(bytes);
        let result = verify_object_stream(
            &mut reader,
            3,
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        )
        .await
        .unwrap();
        assert_eq!(result.byte_size, 3);
        assert_eq!(
            result.sha256_hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[tokio::test]
    async fn rejects_streams_that_exceed_the_idle_read_deadline() {
        let (mut reader, _writer) = tokio::io::duplex(8);
        let result = verify_object_stream_with_timeouts(
            &mut reader,
            1,
            None,
            Duration::from_millis(20),
            Duration::from_secs(1),
        )
        .await;
        assert!(matches!(result, Err(EvidenceScanError::ObjectReadTimeout)));
    }

    #[tokio::test]
    async fn rejects_streams_that_exceed_the_total_read_deadline() {
        let (mut reader, _writer) = tokio::io::duplex(8);
        let result = verify_object_stream_with_timeouts(
            &mut reader,
            1,
            None,
            Duration::from_secs(1),
            Duration::from_millis(20),
        )
        .await;
        assert!(matches!(result, Err(EvidenceScanError::ObjectReadTimeout)));
    }

    #[tokio::test]
    async fn rejects_stream_length_mismatch() {
        let mut reader = std::io::Cursor::new(b"short");
        assert!(matches!(
            verify_object_stream(&mut reader, 10, None).await,
            Err(EvidenceScanError::ObjectLengthMismatch)
        ));
    }

    #[tokio::test]
    async fn rejects_digest_mismatch_and_malformed_expected_digest() {
        let mut reader = std::io::Cursor::new(b"abc");
        assert!(matches!(
            verify_object_stream(&mut reader, 3, Some(&"0".repeat(64))).await,
            Err(EvidenceScanError::ObjectDigestMismatch)
        ));
        let mut reader = std::io::Cursor::new(b"abc");
        assert!(matches!(
            verify_object_stream(&mut reader, 3, Some("not-a-digest")).await,
            Err(EvidenceScanError::InvalidExpectedDigest)
        ));
    }

    #[tokio::test]
    async fn rejects_actual_stream_exceeding_declared_size() {
        let mut reader = std::io::Cursor::new(b"more-than-declared");
        assert!(matches!(
            verify_object_stream(&mut reader, 3, None).await,
            Err(EvidenceScanError::EvidenceTooLarge)
        ));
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
