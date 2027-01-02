//! Provider-neutral evidence scan orchestration.
//!
//! This module coordinates a repository-issued lease, private object storage,
//! bounded integrity verification, and an independently implemented malware
//! engine. It does not implement malware detection or provider credentials.

use crate::{
    evidence_object_store::{
        EvidenceObjectReader, EvidenceObjectStore, EvidenceObjectStoreError,
        EvidenceObjectVerificationError, open_and_verify_leased_object,
    },
    evidence_scan::{EvidenceScanLease, ScanVerdict, VerifiedObjectStream},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MalwareEngineError {
    #[error("malware scanning engine is unavailable")]
    Unavailable,
    #[error("malware scanning engine rejected the evidence stream")]
    Rejected,
    #[error("malware scanning engine exceeded its resource budget")]
    ResourceLimit,
}

/// Adapter contract for a separately sandboxed malware engine.
///
/// Implementations must stream rather than buffer the entire object, enforce
/// the supplied byte limit, apply CPU/memory/time limits, safely handle archive
/// expansion, and return Error rather than Clean when the engine cannot reach
/// a conclusive verdict. The engine must not trust the filename or MIME type.
pub trait EvidenceMalwareScanner: Send + Sync {
    fn scan(
        &self,
        reader: EvidenceObjectReader,
        max_bytes: u64,
        declared_media_type: &str,
    ) -> impl std::future::Future<Output = Result<ScanVerdict, MalwareEngineError>> + Send;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceScanOutcome {
    pub verified_object: VerifiedObjectStream,
    pub verdict: ScanVerdict,
}

/// Verify the private object first, then reopen it as a stream for the malware
/// engine. Reopening avoids buffering evidence in application memory. The
/// caller remains responsible for persisting the verdict with the exact lease
/// fencing token through EvidenceScanRepository::finalize.
pub async fn scan_leased_evidence<S, M>(
    store: &S,
    malware_engine: &M,
    lease: &EvidenceScanLease,
) -> Result<EvidenceScanOutcome, EvidenceObjectVerificationError>
where
    S: EvidenceObjectStore,
    M: EvidenceMalwareScanner,
{
    let verified = open_and_verify_leased_object(store, lease).await?;

    let media_type = lease
        .media_type
        .as_deref()
        .ok_or(crate::evidence_scan::EvidenceScanError::InvalidEvidenceMetadata)?;
    let reader = store
        .open_private_object(&lease.tenant_id, &lease.storage_object_key)
        .await
        .map_err(EvidenceObjectVerificationError::Storage)?;

    // An engine failure is explicitly not a clean verdict. The caller must
    // persist Error, which keeps the evidence quarantined.
    let verdict = malware_engine
        .scan(reader, verified.byte_size, media_type)
        .await
        .unwrap_or(ScanVerdict::Error);

    Ok(EvidenceScanOutcome {
        verified_object: verified,
        verdict,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence_object_store::EvidenceObjectStore;
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;

    struct FixtureStore {
        tenant_id: String,
        object_key: String,
        bytes: Vec<u8>,
        opens: AtomicUsize,
    }

    impl EvidenceObjectStore for FixtureStore {
        fn open_private_object(
            &self,
            tenant_id: &str,
            object_key: &str,
        ) -> impl std::future::Future<
            Output = Result<EvidenceObjectReader, EvidenceObjectStoreError>,
        > + Send {
            let allowed = tenant_id == self.tenant_id && object_key == self.object_key;
            let bytes = self.bytes.clone();
            self.opens.fetch_add(1, Ordering::SeqCst);
            async move {
                if !allowed {
                    return Err(EvidenceObjectStoreError::AccessDenied);
                }
                Ok(Box::pin(std::io::Cursor::new(bytes)) as EvidenceObjectReader)
            }
        }
    }

    struct FixtureEngine {
        verdict: ScanVerdict,
        fail: bool,
    }

    impl EvidenceMalwareScanner for FixtureEngine {
        fn scan(
            &self,
            mut reader: EvidenceObjectReader,
            max_bytes: u64,
            _declared_media_type: &str,
        ) -> impl std::future::Future<Output = Result<ScanVerdict, MalwareEngineError>> + Send
        {
            let verdict = self.verdict;
            let fail = self.fail;
            async move {
                let mut bytes = Vec::new();
                reader
                    .read_to_end(&mut bytes)
                    .await
                    .map_err(|_| MalwareEngineError::Unavailable)?;
                if bytes.len() as u64 > max_bytes {
                    return Err(MalwareEngineError::ResourceLimit);
                }
                if fail {
                    return Err(MalwareEngineError::Unavailable);
                }
                Ok(verdict)
            }
        }
    }

    fn fixture(bytes: Vec<u8>) -> (FixtureStore, EvidenceScanLease) {
        let lease = EvidenceScanLease {
            id: "11111111-1111-4111-8111-111111111111".into(),
            tenant_id: "22222222-2222-4222-8222-222222222222".into(),
            scan_claim_token: "33333333-3333-4333-8333-333333333333".into(),
            scan_claimed_at: "2027-01-02T00:00:00Z".into(),
            scan_lease_expires_at: "2027-01-02T00:05:00Z".into(),
            storage_object_key: "tenant/evidence/object-id".into(),
            original_filename: Some("assessment.pdf".into()),
            media_type: Some("application/pdf".into()),
            byte_size: Some(bytes.len() as i64),
            sha256_hex: Some(format!("{:x}", Sha256::digest(&bytes))),
            scan_attempts: 1,
        };
        let store = FixtureStore {
            tenant_id: lease.tenant_id.clone(),
            object_key: lease.storage_object_key.clone(),
            bytes,
            opens: AtomicUsize::new(0),
        };
        (store, lease)
    }

    #[tokio::test]
    async fn verifies_then_streams_to_engine_without_application_buffering() {
        let bytes = b"%PDF-1.7 worker fixture".to_vec();
        let (store, lease) = fixture(bytes.clone());
        let engine = FixtureEngine {
            verdict: ScanVerdict::Clean,
            fail: false,
        };

        let outcome = scan_leased_evidence(&store, &engine, &lease).await.unwrap();

        assert_eq!(outcome.verdict, ScanVerdict::Clean);
        assert_eq!(outcome.verified_object.byte_size, bytes.len() as u64);
        assert_eq!(store.opens.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn engine_failure_never_becomes_clean() {
        let (store, lease) = fixture(b"%PDF-1.7 worker fixture".to_vec());
        let engine = FixtureEngine {
            verdict: ScanVerdict::Clean,
            fail: true,
        };

        let outcome = scan_leased_evidence(&store, &engine, &lease).await.unwrap();

        assert_eq!(outcome.verdict, ScanVerdict::Error);
    }

    #[tokio::test]
    async fn malicious_engine_verdict_is_preserved() {
        let (store, lease) = fixture(b"%PDF-1.7 worker fixture".to_vec());
        let engine = FixtureEngine {
            verdict: ScanVerdict::Malicious,
            fail: false,
        };

        let outcome = scan_leased_evidence(&store, &engine, &lease).await.unwrap();

        assert_eq!(outcome.verdict, ScanVerdict::Malicious);
    }

    #[tokio::test]
    async fn invalid_signature_prevents_engine_invocation() {
        let bytes = b"MZ\x90\0".to_vec();
        let (store, lease) = fixture(bytes);
        let engine = FixtureEngine {
            verdict: ScanVerdict::Clean,
            fail: false,
        };

        assert!(scan_leased_evidence(&store, &engine, &lease).await.is_err());
        assert_eq!(store.opens.load(Ordering::SeqCst), 1);
    }
}
