//! Provider-neutral, private object-store boundary for evidence scanning.
//!
//! Concrete providers must authenticate with server-side credentials, scope
//! every read to the supplied tenant, treat object keys as opaque identifiers,
//! and never expose signed URLs or storage credentials to API clients.

use std::pin::Pin;

use tokio::io::AsyncRead;

use crate::evidence_scan::{
    EvidenceScanError, EvidenceScanLease, VerifiedObjectStream, validate_scan_object_metadata,
    verify_object_stream_with_signature,
};

pub type EvidenceObjectReader = Pin<Box<dyn AsyncRead + Send>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EvidenceObjectStoreError {
    #[error("evidence object is unavailable")]
    Unavailable,
    #[error("evidence object was not found")]
    NotFound,
    #[error("evidence object access was rejected")]
    AccessDenied,
}

/// Minimal read-only contract required by the scanner.
///
/// Implementations must:
/// - use private server-side credentials (never browser-provided credentials);
/// - enforce tenant isolation using `tenant_id` on every read;
/// - treat `object_key` as opaque (never as a filesystem path or URL);
/// - disable redirects to arbitrary hosts and never accept caller-supplied URLs;
/// - return a streaming reader, not buffer the entire object in memory;
/// - avoid logging keys, credentials, file contents, or signed URLs.
pub trait EvidenceObjectStore: Send + Sync {
    fn open_private_object(
        &self,
        tenant_id: &str,
        object_key: &str,
    ) -> impl std::future::Future<Output = Result<EvidenceObjectReader, EvidenceObjectStoreError>> + Send;
}

#[derive(Debug, thiserror::Error)]
pub enum EvidenceObjectVerificationError {
    #[error(transparent)]
    Metadata(#[from] EvidenceScanError),
    #[error(transparent)]
    Storage(#[from] EvidenceObjectStoreError),
}

/// Fetch and verify one repository-issued lease without exposing storage
/// details. A successful result proves size, SHA-256 (when recorded), and
/// declared-format prefix consistency; it does not prove the file is malware-free.
pub async fn open_and_verify_leased_object<S: EvidenceObjectStore>(
    store: &S,
    lease: &EvidenceScanLease,
) -> Result<VerifiedObjectStream, EvidenceObjectVerificationError> {
    validate_scan_object_metadata(lease)?;

    let media_type = lease
        .media_type
        .as_deref()
        .ok_or(EvidenceScanError::InvalidEvidenceMetadata)?;

    let mut reader = store
        .open_private_object(&lease.tenant_id, &lease.storage_object_key)
        .await?;

    let verified = verify_object_stream_with_signature(
        &mut reader,
        lease
            .byte_size
            .ok_or(EvidenceScanError::InvalidEvidenceMetadata)? as u64,
        lease.sha256_hex.as_deref(),
        media_type,
    )
    .await?;

    Ok(verified)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    struct MemoryObjectStore {
        tenant_id: String,
        object_key: String,
        bytes: Vec<u8>,
        called: AtomicBool,
    }

    impl EvidenceObjectStore for MemoryObjectStore {
        fn open_private_object(
            &self,
            tenant_id: &str,
            object_key: &str,
        ) -> impl std::future::Future<
            Output = Result<EvidenceObjectReader, EvidenceObjectStoreError>,
        > + Send {
            let matches_scope = tenant_id == self.tenant_id && object_key == self.object_key;
            let bytes = self.bytes.clone();
            self.called.store(true, Ordering::SeqCst);
            async move {
                if !matches_scope {
                    return Err(EvidenceObjectStoreError::AccessDenied);
                }
                Ok(Box::pin(std::io::Cursor::new(bytes)) as EvidenceObjectReader)
            }
        }
    }

    fn lease_for(bytes: &[u8]) -> EvidenceScanLease {
        use sha2::{Digest, Sha256};

        EvidenceScanLease {
            id: "11111111-1111-4111-8111-111111111111".into(),
            tenant_id: "22222222-2222-4222-8222-222222222222".into(),
            scan_claim_token: "33333333-3333-4333-8333-333333333333".into(),
            scan_claimed_at: "2027-01-02T00:00:00Z".into(),
            scan_lease_expires_at: "2027-01-02T00:05:00Z".into(),
            storage_object_key: "tenant/evidence/object-id".into(),
            original_filename: Some("assessment.pdf".into()),
            media_type: Some("application/pdf".into()),
            byte_size: Some(bytes.len() as i64),
            sha256_hex: Some(format!("{:x}", Sha256::digest(bytes))),
            scan_attempts: 1,
        }
    }

    #[tokio::test]
    async fn streams_private_object_and_verifies_digest_and_signature() {
        let bytes = b"%PDF-1.7 verified fixture".to_vec();
        let lease = lease_for(&bytes);
        let store = MemoryObjectStore {
            tenant_id: lease.tenant_id.clone(),
            object_key: lease.storage_object_key.clone(),
            bytes: bytes.clone(),
            called: AtomicBool::new(false),
        };

        let verified = open_and_verify_leased_object(&store, &lease).await.unwrap();

        assert_eq!(verified.byte_size, bytes.len() as u64);
        assert_eq!(verified.sha256_hex, lease.sha256_hex.unwrap());
        assert!(store.called.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn rejects_invalid_metadata_before_calling_storage() {
        let bytes = b"%PDF-1.7 fixture".to_vec();
        let mut lease = lease_for(&bytes);
        lease.storage_object_key = "../outside-tenant/object".into();
        let store = MemoryObjectStore {
            tenant_id: lease.tenant_id.clone(),
            object_key: lease.storage_object_key.clone(),
            bytes,
            called: AtomicBool::new(false),
        };

        assert!(open_and_verify_leased_object(&store, &lease).await.is_err());
        assert!(!store.called.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn rejects_cross_tenant_storage_scope() {
        let bytes = b"%PDF-1.7 fixture".to_vec();
        let lease = lease_for(&bytes);
        let store = MemoryObjectStore {
            tenant_id: "99999999-9999-4999-8999-999999999999".into(),
            object_key: lease.storage_object_key.clone(),
            bytes,
            called: AtomicBool::new(false),
        };

        assert!(matches!(
            open_and_verify_leased_object(&store, &lease).await,
            Err(EvidenceObjectVerificationError::Storage(
                EvidenceObjectStoreError::AccessDenied
            ))
        ));
    }
}
