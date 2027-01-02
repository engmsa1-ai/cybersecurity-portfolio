//! Provider-neutral evidence scan orchestration.
//!
//! This module coordinates a repository-issued lease, private object storage,
//! bounded integrity verification, and an independently implemented malware
//! engine. It does not implement malware detection or provider credentials.

use std::{future::Future, sync::Arc, time::Duration};

use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    task::JoinSet,
    time::{Instant, MissedTickBehavior, interval_at, timeout},
};

const MAX_MALWARE_SCAN_DURATION: Duration = Duration::from_secs(10 * 60);

use crate::{
    evidence_object_store::{
        EvidenceObjectReader, EvidenceObjectStore, EvidenceObjectVerificationError,
    },
    evidence_scan::{
        EvidenceScanError, EvidenceScanLease, EvidenceScanRepository, ScanVerdict,
        VerifiedObjectStream, verify_object_stream_with_signature,
    },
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceWorkerResult {
    /// Absent when storage verification or malware scanning did not complete.
    pub verified_object: Option<VerifiedObjectStream>,
    pub verdict: ScanVerdict,
    /// False means the lease expired or was superseded before finalization.
    pub finalized: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum EvidenceWorkerBatchError {
    #[error("worker batch concurrency must be between 1 and 100")]
    InvalidConcurrency,
    #[error("heartbeat interval must be positive and shorter than the lease duration")]
    InvalidHeartbeatConfiguration,
    #[error("evidence batch could not be claimed")]
    Claim(#[source] EvidenceScanError),
    #[error("worker task failed before returning a result")]
    Task(#[source] WorkerPoolError),
}

/// Runtime settings for the long-lived scanner polling loop.
#[derive(Debug, Clone, Copy)]
pub struct EvidenceWorkerLoopConfig {
    pub max_concurrency: usize,
    pub lease_seconds: i32,
    pub heartbeat_interval: Duration,
    pub poll_interval: Duration,
}

/// Aggregate counters contain no tenant identifiers, object keys, filenames, or content.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct EvidenceWorkerLoopStats {
    pub batches: u64,
    pub items: u64,
    pub finalized: u64,
    pub stale_finalizations: u64,
    pub item_errors: u64,
}

/// A clean shutdown is observed between tenant batches. In-flight scans finish
/// under their leases; the loop does not claim another batch after shutdown.
/// Tenant IDs are explicitly supplied by trusted service configuration so the
/// scanner role never gains a cross-tenant discovery query.
pub async fn run_evidence_worker_loop<S, M>(
    repository: Arc<EvidenceScanRepository>,
    store: Arc<S>,
    malware_engine: Arc<M>,
    tenant_ids: Vec<String>,
    config: EvidenceWorkerLoopConfig,
    mut shutdown: tokio::sync::watch::Receiver<bool>,
) -> Result<EvidenceWorkerLoopStats, EvidenceWorkerLoopError>
where
    S: EvidenceObjectStore + 'static,
    M: EvidenceMalwareScanner + 'static,
{
    validate_evidence_worker_loop_config(&tenant_ids, config)?;

    let mut stats = EvidenceWorkerLoopStats::default();
    loop {
        if *shutdown.borrow() {
            return Ok(stats);
        }

        for tenant_id in &tenant_ids {
            if *shutdown.borrow() {
                return Ok(stats);
            }

            let results = process_tenant_batch(
                Arc::clone(&repository),
                Arc::clone(&store),
                Arc::clone(&malware_engine),
                tenant_id,
                config.max_concurrency,
                config.lease_seconds,
                config.heartbeat_interval,
            )
            .await
            .map_err(EvidenceWorkerLoopError::Batch)?;

            stats.batches = stats.batches.saturating_add(1);
            for result in results {
                stats.items = stats.items.saturating_add(1);
                match result {
                    Ok(item) if item.finalized => {
                        stats.finalized = stats.finalized.saturating_add(1);
                    }
                    Ok(_) => {
                        stats.stale_finalizations = stats.stale_finalizations.saturating_add(1);
                    }
                    Err(_) => {
                        stats.item_errors = stats.item_errors.saturating_add(1);
                    }
                }
            }
        }

        tokio::select! {
            _ = tokio::time::sleep(config.poll_interval) => {}
            changed = shutdown.changed() => {
                if changed.is_err() || *shutdown.borrow() {
                    return Ok(stats);
                }
            }
        }
    }
}

/// Validate worker settings independently from database and storage startup.
pub fn validate_evidence_worker_loop_config(
    tenant_ids: &[String],
    config: EvidenceWorkerLoopConfig,
) -> Result<(), EvidenceWorkerLoopError> {
    let unique_tenant_count = tenant_ids
        .iter()
        .collect::<std::collections::HashSet<_>>()
        .len();
    if tenant_ids.is_empty()
        || unique_tenant_count != tenant_ids.len()
        || tenant_ids
            .iter()
            .any(|tenant_id| !crate::tenant_context::is_uuid(tenant_id))
        || !(1..=100).contains(&config.max_concurrency)
        || !(30..=3600).contains(&config.lease_seconds)
        || config.heartbeat_interval.is_zero()
        || config.poll_interval.is_zero()
        || config.heartbeat_interval >= Duration::from_secs(config.lease_seconds as u64)
    {
        return Err(EvidenceWorkerLoopError::InvalidConfiguration);
    }
    Ok(())
}

#[derive(Debug, thiserror::Error)]
pub enum EvidenceWorkerLoopError {
    #[error("worker loop configuration or tenant list is invalid")]
    InvalidConfiguration,
    #[error("worker batch execution failed")]
    Batch(#[source] EvidenceWorkerBatchError),
}

/// Claim and process one tenant-scoped batch. The number of leases requested
/// never exceeds the worker concurrency, so this process does not hold a large
/// queue of leased work while waiting for a local slot. Individual item errors
/// are returned in the result vector; a panic/join failure aborts remaining tasks.
pub async fn process_tenant_batch<S, M>(
    repository: Arc<EvidenceScanRepository>,
    store: Arc<S>,
    malware_engine: Arc<M>,
    tenant_id: &str,
    max_concurrency: usize,
    lease_seconds: i32,
    heartbeat_interval: Duration,
) -> Result<Vec<Result<EvidenceWorkerResult, EvidenceWorkerProcessError>>, EvidenceWorkerBatchError>
where
    S: EvidenceObjectStore + 'static,
    M: EvidenceMalwareScanner + 'static,
{
    if !(1..=100).contains(&max_concurrency) {
        return Err(EvidenceWorkerBatchError::InvalidConcurrency);
    }
    if heartbeat_interval.is_zero()
        || lease_seconds <= 0
        || heartbeat_interval >= Duration::from_secs(lease_seconds as u64)
    {
        return Err(EvidenceWorkerBatchError::InvalidHeartbeatConfiguration);
    }

    let batch_size =
        i32::try_from(max_concurrency).map_err(|_| EvidenceWorkerBatchError::InvalidConcurrency)?;
    let leases = repository
        .claim_batch(tenant_id, batch_size, lease_seconds)
        .await
        .map_err(EvidenceWorkerBatchError::Claim)?;

    run_bounded_batch(leases, max_concurrency, move |lease| {
        let repository = Arc::clone(&repository);
        let store = Arc::clone(&store);
        let malware_engine = Arc::clone(&malware_engine);
        async move {
            process_leased_evidence(
                repository.as_ref(),
                store.as_ref(),
                malware_engine.as_ref(),
                &lease,
                lease_seconds,
                heartbeat_interval,
            )
            .await
        }
    })
    .await
    .map_err(EvidenceWorkerBatchError::Task)
}

#[derive(Debug, thiserror::Error)]
pub enum EvidenceWorkerProcessError {
    #[error("lease heartbeat interval must be shorter than the lease duration")]
    InvalidHeartbeatConfiguration,
    #[error("evidence scan lease was lost before the worker could finish")]
    LeaseLost,
    #[error("evidence scan lease renewal failed")]
    LeaseRenewal(#[source] EvidenceScanError),
    #[error("evidence scan lease renewal timed out")]
    LeaseRenewalTimeout,
    #[error("evidence scan result could not be finalized")]
    Finalization(#[source] EvidenceScanError),
}

/// Complete one leased evidence item: verify and scan under a renewing lease,
/// then persist the verdict using the same fencing token. Verification and
/// engine failures are finalized as Error (never Clean), leaving evidence
/// quarantined. A lost lease is not finalized by this worker.
pub async fn process_leased_evidence<S, M>(
    repository: &EvidenceScanRepository,
    store: &S,
    malware_engine: &M,
    lease: &EvidenceScanLease,
    lease_seconds: i32,
    heartbeat_interval: Duration,
) -> Result<EvidenceWorkerResult, EvidenceWorkerProcessError>
where
    S: EvidenceObjectStore,
    M: EvidenceMalwareScanner,
{
    if heartbeat_interval.is_zero()
        || lease_seconds <= 0
        || heartbeat_interval >= Duration::from_secs(lease_seconds as u64)
    {
        return Err(EvidenceWorkerProcessError::InvalidHeartbeatConfiguration);
    }

    let scan_result = run_with_lease_heartbeat(
        || scan_leased_evidence(store, malware_engine, lease),
        || repository.renew_lease(lease, lease_seconds),
        heartbeat_interval,
    )
    .await;

    let (verified_object, verdict) = match scan_result {
        Ok(Ok(outcome)) => (Some(outcome.verified_object), outcome.verdict),
        Ok(Err(_verification_or_storage_error)) => (None, ScanVerdict::Error),
        Err(LeaseHeartbeatError::LeaseLost) => {
            return Err(EvidenceWorkerProcessError::LeaseLost);
        }
        Err(LeaseHeartbeatError::Renewal(error)) => {
            return Err(EvidenceWorkerProcessError::LeaseRenewal(error));
        }
        Err(LeaseHeartbeatError::RenewalTimeout) => {
            return Err(EvidenceWorkerProcessError::LeaseRenewalTimeout);
        }
        Err(LeaseHeartbeatError::InvalidInterval) => {
            return Err(EvidenceWorkerProcessError::InvalidHeartbeatConfiguration);
        }
    };

    let finalized = repository
        .finalize(lease, verdict)
        .await
        .map_err(EvidenceWorkerProcessError::Finalization)?;

    Ok(EvidenceWorkerResult {
        verified_object,
        verdict,
        finalized,
    })
}

#[derive(Debug, thiserror::Error)]
pub enum LeaseHeartbeatError<E> {
    #[error("evidence scan lease is no longer owned by this worker")]
    LeaseLost,
    #[error("evidence scan lease renewal failed")]
    Renewal(E),
    #[error("evidence scan lease renewal exceeded its deadline")]
    RenewalTimeout,
    #[error("lease heartbeat interval must be greater than zero")]
    InvalidInterval,
}

/// Keep a long-running scan alive only while its fencing token can be renewed.
/// If renewal fails or ownership is lost, the scan future is dropped immediately.
pub async fn run_with_lease_heartbeat<F, Fut, R, RFut, T, E>(
    operation: F,
    mut renew: R,
    heartbeat_interval: Duration,
) -> Result<T, LeaseHeartbeatError<E>>
where
    F: FnOnce() -> Fut,
    Fut: Future<Output = T>,
    R: FnMut() -> RFut,
    RFut: Future<Output = Result<bool, E>>,
{
    if heartbeat_interval.is_zero() {
        return Err(LeaseHeartbeatError::InvalidInterval);
    }

    let operation = operation();
    tokio::pin!(operation);
    let mut heartbeat = interval_at(Instant::now() + heartbeat_interval, heartbeat_interval);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);

    loop {
        tokio::select! {
            biased;
            result = &mut operation => return Ok(result),
            _ = heartbeat.tick() => {
                match tokio::time::timeout(heartbeat_interval, renew()).await {
                    Ok(Ok(true)) => {}
                    Ok(Ok(false)) => return Err(LeaseHeartbeatError::LeaseLost),
                    Ok(Err(error)) => return Err(LeaseHeartbeatError::Renewal(error)),
                    Err(_) => return Err(LeaseHeartbeatError::RenewalTimeout),
                }
            }
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WorkerPoolError {
    #[error("worker pool concurrency must be greater than zero")]
    InvalidConcurrency,
    #[error("a worker task failed before returning a result")]
    TaskFailed,
}

/// Run a batch with a strict upper bound on concurrently active tasks.
/// Results are returned in completion order. A failed task aborts remaining work.
pub async fn run_bounded_batch<L, T, F, Fut>(
    items: Vec<L>,
    max_concurrency: usize,
    operation: F,
) -> Result<Vec<T>, WorkerPoolError>
where
    L: Send + 'static,
    T: Send + 'static,
    F: Fn(L) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = T> + Send + 'static,
{
    if max_concurrency == 0 {
        return Err(WorkerPoolError::InvalidConcurrency);
    }

    let operation = Arc::new(operation);
    let mut pending = items.into_iter();
    let mut tasks = JoinSet::new();
    let mut results = Vec::new();

    loop {
        while tasks.len() < max_concurrency {
            let Some(item) = pending.next() else {
                break;
            };
            let operation = Arc::clone(&operation);
            tasks.spawn(async move { operation(item).await });
        }

        if tasks.is_empty() {
            break;
        }

        match tasks.join_next().await {
            Some(Ok(result)) => results.push(result),
            Some(Err(_)) => {
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
                return Err(WorkerPoolError::TaskFailed);
            }
            None => break,
        }
    }

    Ok(results)
}

/// Read the private object once and fan the same bounded stream into integrity
/// verification and malware scanning. A verdict is returned only after the
/// complete source stream, signature, size, and optional digest are verified.
/// The caller persists the result with the exact lease fencing token through
/// EvidenceScanRepository::finalize.
pub async fn scan_leased_evidence<S, M>(
    store: &S,
    malware_engine: &M,
    lease: &EvidenceScanLease,
) -> Result<EvidenceScanOutcome, EvidenceObjectVerificationError>
where
    S: EvidenceObjectStore,
    M: EvidenceMalwareScanner,
{
    crate::evidence_scan::validate_scan_object_metadata(lease)?;

    let expected_size = lease
        .byte_size
        .ok_or(EvidenceScanError::InvalidEvidenceMetadata)? as u64;
    let media_type = lease
        .media_type
        .as_deref()
        .ok_or(EvidenceScanError::InvalidEvidenceMetadata)?;

    // Open the storage object exactly once. Fan out the same byte stream to
    // the verifier and malware engine so a mutable key cannot swap content
    // between a successful integrity check and the actual malware scan.
    let mut source = store
        .open_private_object(&lease.tenant_id, &lease.storage_object_key)
        .await
        .map_err(EvidenceObjectVerificationError::Storage)?;

    const PIPE_CAPACITY: usize = 64 * 1024;
    let (mut verify_tx, mut verify_rx) = duplex(PIPE_CAPACITY);
    let (mut scan_tx, scan_rx) = duplex(PIPE_CAPACITY);

    let verifier = async {
        verify_object_stream_with_signature(
            &mut verify_rx,
            expected_size,
            lease.sha256_hex.as_deref(),
            media_type,
        )
        .await
    };

    let scan_reader = Box::pin(scan_rx) as EvidenceObjectReader;
    let scanner = timeout(
        MAX_MALWARE_SCAN_DURATION,
        malware_engine.scan(scan_reader, expected_size, media_type),
    );

    let fanout = async {
        let mut buffer = [0_u8; PIPE_CAPACITY];
        let mut total = 0_u64;
        loop {
            let read = timeout(Duration::from_secs(30), source.read(&mut buffer))
                .await
                .map_err(|_| EvidenceScanError::ObjectReadTimeout)?
                .map_err(EvidenceScanError::ObjectRead)?;
            if read == 0 {
                break;
            }
            total = total
                .checked_add(read as u64)
                .ok_or(EvidenceScanError::EvidenceTooLarge)?;
            if total > expected_size {
                return Err(EvidenceScanError::EvidenceTooLarge);
            }
            verify_tx
                .write_all(&buffer[..read])
                .await
                .map_err(EvidenceScanError::ObjectRead)?;
            scan_tx
                .write_all(&buffer[..read])
                .await
                .map_err(EvidenceScanError::ObjectRead)?;
        }
        Ok::<(), EvidenceScanError>(())
    };

    let (fanout_result, verification_result, scan_result) = tokio::join!(fanout, verifier, scanner);

    fanout_result?;
    let verified = verification_result?;
    // An engine failure or timeout is explicitly not a clean verdict. The
    // caller persists Error, keeping the evidence quarantined.
    let verdict = scan_result
        .unwrap_or(Err(MalwareEngineError::ResourceLimit))
        .unwrap_or(ScanVerdict::Error);

    Ok(EvidenceScanOutcome {
        verified_object: verified,
        verdict,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence_object_store::{EvidenceObjectStore, EvidenceObjectStoreError};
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

    struct EarlyVerdictEngine;

    impl EvidenceMalwareScanner for EarlyVerdictEngine {
        async fn scan(
            &self,
            _reader: EvidenceObjectReader,
            _max_bytes: u64,
            _declared_media_type: &str,
        ) -> Result<ScanVerdict, MalwareEngineError> {
            Ok(ScanVerdict::Clean)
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

    fn valid_loop_config() -> EvidenceWorkerLoopConfig {
        EvidenceWorkerLoopConfig {
            max_concurrency: 8,
            lease_seconds: 300,
            heartbeat_interval: Duration::from_secs(20),
            poll_interval: Duration::from_secs(5),
        }
    }

    #[test]
    fn worker_loop_accepts_valid_tenant_scoped_configuration() {
        let tenants = vec!["22222222-2222-4222-8222-222222222222".to_owned()];
        assert!(validate_evidence_worker_loop_config(&tenants, valid_loop_config()).is_ok());
    }

    #[test]
    fn worker_loop_rejects_empty_or_malformed_tenant_allowlist() {
        assert!(matches!(
            validate_evidence_worker_loop_config(&[], valid_loop_config()),
            Err(EvidenceWorkerLoopError::InvalidConfiguration)
        ));
        let tenants = vec!["not-a-tenant-uuid".to_owned()];
        assert!(matches!(
            validate_evidence_worker_loop_config(&tenants, valid_loop_config()),
            Err(EvidenceWorkerLoopError::InvalidConfiguration)
        ));
    }

    #[test]
    fn worker_loop_rejects_duplicate_tenant_allowlist_entries() {
        let tenant = "22222222-2222-4222-8222-222222222222".to_owned();
        let tenants = vec![tenant.clone(), tenant];
        assert!(matches!(
            validate_evidence_worker_loop_config(&tenants, valid_loop_config()),
            Err(EvidenceWorkerLoopError::InvalidConfiguration)
        ));
    }

    #[test]
    fn worker_loop_rejects_unsafe_concurrency_and_timing_bounds() {
        let tenants = vec!["22222222-2222-4222-8222-222222222222".to_owned()];
        let mut config = valid_loop_config();
        config.max_concurrency = 0;
        assert!(validate_evidence_worker_loop_config(&tenants, config).is_err());
        config = valid_loop_config();
        config.lease_seconds = 29;
        assert!(validate_evidence_worker_loop_config(&tenants, config).is_err());
        config = valid_loop_config();
        config.heartbeat_interval = Duration::from_secs(300);
        assert!(validate_evidence_worker_loop_config(&tenants, config).is_err());
        config = valid_loop_config();
        config.poll_interval = Duration::ZERO;
        assert!(validate_evidence_worker_loop_config(&tenants, config).is_err());
    }

    #[tokio::test]
    async fn worker_loop_honors_preexisting_shutdown_without_claiming_work() {
        let pool = sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://scanner:unused@127.0.0.1/unused")
            .expect("lazy pool configuration should be valid");
        let repository = Arc::new(EvidenceScanRepository::new(pool));
        let (store, lease) = fixture(b"%PDF-1.7 worker fixture".to_vec());
        let store = Arc::new(store);
        let engine = Arc::new(FixtureEngine {
            verdict: ScanVerdict::Clean,
            fail: false,
        });
        let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(true);

        let stats = run_evidence_worker_loop(
            repository,
            store.clone(),
            engine,
            vec![lease.tenant_id],
            valid_loop_config(),
            shutdown_rx,
        )
        .await
        .expect("preexisting shutdown should exit cleanly");

        assert_eq!(stats, EvidenceWorkerLoopStats::default());
        assert_eq!(store.opens.load(Ordering::SeqCst), 0);
        drop(shutdown_tx);
    }

    #[tokio::test]
    async fn heartbeat_renews_until_operation_finishes() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let renewals = Arc::new(AtomicUsize::new(0));
        let observed = Arc::clone(&renewals);

        let result = run_with_lease_heartbeat(
            || async {
                tokio::time::sleep(Duration::from_millis(35)).await;
                42_u8
            },
            move || {
                let observed = Arc::clone(&observed);
                async move {
                    observed.fetch_add(1, Ordering::SeqCst);
                    Ok::<bool, ()>(true)
                }
            },
            Duration::from_millis(5),
        )
        .await
        .unwrap();

        assert_eq!(result, 42);
        assert!(renewals.load(Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn heartbeat_cancels_operation_when_renewal_times_out() {
        let result = run_with_lease_heartbeat(
            || async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                42_u8
            },
            || async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                Ok::<bool, ()>(true)
            },
            Duration::from_millis(5),
        )
        .await;

        assert!(matches!(result, Err(LeaseHeartbeatError::RenewalTimeout)));
    }

    #[tokio::test]
    async fn heartbeat_cancels_operation_when_lease_is_lost() {
        let result = run_with_lease_heartbeat(
            || async {
                tokio::time::sleep(Duration::from_secs(5)).await;
                42_u8
            },
            || async { Ok::<bool, ()>(false) },
            Duration::from_millis(1),
        )
        .await;

        assert!(matches!(result, Err(LeaseHeartbeatError::LeaseLost)));
    }

    #[tokio::test]
    async fn bounded_pool_never_exceeds_configured_concurrency() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let active = Arc::new(AtomicUsize::new(0));
        let peak = Arc::new(AtomicUsize::new(0));
        let active_for_task = Arc::clone(&active);
        let peak_for_task = Arc::clone(&peak);

        let results = run_bounded_batch((0_u8..8).collect(), 3, move |item| {
            let active = Arc::clone(&active_for_task);
            let peak = Arc::clone(&peak_for_task);
            async move {
                let now = active.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(3)).await;
                active.fetch_sub(1, Ordering::SeqCst);
                item * 2
            }
        })
        .await
        .unwrap();

        assert_eq!(results.len(), 8);
        assert!(peak.load(Ordering::SeqCst) <= 3);
        assert!(peak.load(Ordering::SeqCst) >= 2);
    }

    #[tokio::test]
    async fn bounded_pool_rejects_zero_concurrency() {
        let result =
            run_bounded_batch::<u8, u8, _, _>(vec![1], 0, |item| async move { item }).await;
        assert!(matches!(result, Err(WorkerPoolError::InvalidConcurrency)));
    }

    #[tokio::test]
    async fn verifies_and_scans_the_same_single_object_stream() {
        let bytes = b"%PDF-1.7 worker fixture".to_vec();
        let (store, lease) = fixture(bytes.clone());
        let engine = FixtureEngine {
            verdict: ScanVerdict::Clean,
            fail: false,
        };

        let outcome = scan_leased_evidence(&store, &engine, &lease).await.unwrap();

        assert_eq!(outcome.verdict, ScanVerdict::Clean);
        assert_eq!(outcome.verified_object.byte_size, bytes.len() as u64);
        assert_eq!(store.opens.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn engine_cannot_return_clean_before_consuming_verified_stream() {
        let (store, lease) = fixture(b"%PDF-1.7 worker fixture".to_vec());

        // An adapter that reports Clean without reading the stream must fail
        // closed: the fanout writer cannot complete and verification is not
        // accepted as a completed scan.
        assert!(
            scan_leased_evidence(&store, &EarlyVerdictEngine, &lease)
                .await
                .is_err()
        );
        assert_eq!(store.opens.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn digest_mismatch_never_produces_a_clean_outcome() {
        let bytes = b"%PDF-1.7 worker fixture".to_vec();
        let (store, mut lease) = fixture(bytes);
        lease.sha256_hex = Some("0".repeat(64));
        let engine = FixtureEngine {
            verdict: ScanVerdict::Clean,
            fail: false,
        };

        assert!(scan_leased_evidence(&store, &engine, &lease).await.is_err());
        assert_eq!(store.opens.load(Ordering::SeqCst), 1);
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
    async fn invalid_signature_never_produces_a_clean_outcome() {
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
