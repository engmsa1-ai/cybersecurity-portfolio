-- Atomic, tenant-scoped evidence scan claims with expiring leases and fencing tokens.
-- Apply after 018_evidence_lifecycle_state_machine.sql.
BEGIN;

ALTER TABLE evidence_references
  DROP CONSTRAINT evidence_references_scan_status_check,
  ADD CONSTRAINT evidence_references_scan_status_check
    CHECK (scan_status IN ('pending','scanning','clean','malicious','error','not_applicable')),
  ADD COLUMN scan_claim_token uuid,
  ADD COLUMN scan_claimed_at timestamptz,
  ADD COLUMN scan_lease_expires_at timestamptz,
  ADD COLUMN scan_attempts integer NOT NULL DEFAULT 0
    CHECK (scan_attempts >= 0),
  ADD CONSTRAINT evidence_scan_lease_consistency CHECK (
    (scan_status = 'scanning'
      AND scan_claim_token IS NOT NULL
      AND scan_claimed_at IS NOT NULL
      AND scan_lease_expires_at IS NOT NULL
      AND scan_lease_expires_at > scan_claimed_at)
    OR
    (scan_status <> 'scanning'
      AND scan_claim_token IS NULL
      AND scan_claimed_at IS NULL
      AND scan_lease_expires_at IS NULL)
  );

CREATE INDEX evidence_scan_claim_queue_idx
  ON evidence_references (tenant_id, scan_status, scan_lease_expires_at, created_at)
  WHERE upload_status = 'quarantined'
    AND scan_status IN ('pending','error','scanning');

GRANT UPDATE (scan_status, scan_claim_token, scan_claimed_at,
              scan_lease_expires_at, scan_attempts)
  ON evidence_references TO evidence_scanner;

CREATE OR REPLACE FUNCTION enforce_evidence_scanner_actor()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
  lifecycle_changed boolean;
BEGIN
  lifecycle_changed :=
    NEW.upload_status IS DISTINCT FROM OLD.upload_status
    OR NEW.scan_status IS DISTINCT FROM OLD.scan_status
    OR NEW.uploaded_at IS DISTINCT FROM OLD.uploaded_at
    OR NEW.scan_claim_token IS DISTINCT FROM OLD.scan_claim_token
    OR NEW.scan_claimed_at IS DISTINCT FROM OLD.scan_claimed_at
    OR NEW.scan_lease_expires_at IS DISTINCT FROM OLD.scan_lease_expires_at
    OR NEW.scan_attempts IS DISTINCT FROM OLD.scan_attempts;

  IF NOT lifecycle_changed THEN
    RETURN NEW;
  END IF;

  IF current_user <> 'evidence_scanner' THEN
    RAISE EXCEPTION 'Evidence lifecycle transitions require the dedicated scanner role'
      USING ERRCODE = '42501';
  END IF;

  IF OLD.upload_status IN ('rejected', 'expired') THEN
    RAISE EXCEPTION 'Rejected or expired evidence cannot be reactivated'
      USING ERRCODE = '23514';
  END IF;

  IF NEW.upload_status IS DISTINCT FROM OLD.upload_status AND NOT (
       (OLD.upload_status = 'pending' AND NEW.upload_status IN ('uploaded','rejected'))
    OR (OLD.upload_status = 'uploaded' AND NEW.upload_status IN ('quarantined','rejected'))
    OR (OLD.upload_status = 'quarantined' AND NEW.upload_status IN ('available','rejected'))
    OR (OLD.upload_status = 'available' AND NEW.upload_status IN ('quarantined','rejected','expired'))
  ) THEN
    RAISE EXCEPTION 'Illegal evidence upload_status transition: % -> %',
      OLD.upload_status, NEW.upload_status
      USING ERRCODE = '23514';
  END IF;

  IF NEW.scan_status = 'scanning' THEN
    IF OLD.scan_status = 'scanning' THEN
      IF OLD.scan_lease_expires_at IS NULL
         OR OLD.scan_lease_expires_at > clock_timestamp()
         OR NEW.scan_claim_token IS NULL
         OR NEW.scan_claim_token = OLD.scan_claim_token
         OR NEW.scan_attempts <> OLD.scan_attempts + 1 THEN
        RAISE EXCEPTION 'An active scan lease cannot be stolen or renewed by another claim'
          USING ERRCODE = '23514';
      END IF;
    ELSE
      IF OLD.scan_status NOT IN ('pending','error','clean')
         OR (OLD.scan_status = 'clean' AND OLD.upload_status <> 'quarantined')
         OR NEW.scan_attempts <> OLD.scan_attempts + 1 THEN
        RAISE EXCEPTION 'Evidence is not eligible for a new scan claim'
          USING ERRCODE = '23514';
      END IF;
    END IF;

    IF NEW.upload_status <> 'quarantined'
       OR NEW.scan_claim_token IS NULL
       OR NEW.scan_claimed_at IS NULL
       OR NEW.scan_lease_expires_at IS NULL
       OR NEW.scan_lease_expires_at <= NEW.scan_claimed_at THEN
      RAISE EXCEPTION 'A scan claim requires a token and a valid lease interval'
        USING ERRCODE = '23514';
    END IF;
  ELSE
    IF NEW.scan_claim_token IS NOT NULL
       OR NEW.scan_claimed_at IS NOT NULL
       OR NEW.scan_lease_expires_at IS NOT NULL THEN
      RAISE EXCEPTION 'Scan lease fields must be cleared when a scan is not active'
        USING ERRCODE = '23514';
    END IF;

    IF NEW.scan_status IS DISTINCT FROM OLD.scan_status AND NOT (
         (OLD.scan_status = 'pending' AND NEW.scan_status = 'not_applicable')
      OR (OLD.scan_status = 'scanning' AND NEW.scan_status IN ('clean','malicious','error'))
    ) THEN
      RAISE EXCEPTION 'Illegal evidence scan_status transition: % -> %',
        OLD.scan_status, NEW.scan_status
        USING ERRCODE = '23514';
    END IF;
  END IF;

  IF NEW.scan_status <> 'scanning'
     AND NEW.scan_attempts IS DISTINCT FROM OLD.scan_attempts THEN
    RAISE EXCEPTION 'Scan attempt counter can change only when a scan lease is acquired'
      USING ERRCODE = '23514';
  END IF;

  IF NEW.upload_status = 'available'
     AND (NEW.scan_status <> 'clean' OR NEW.uploaded_at IS NULL) THEN
    RAISE EXCEPTION 'Evidence can become available only after upload completion and a clean scan'
      USING ERRCODE = '23514';
  END IF;

  IF NEW.scan_status = 'malicious'
     AND NEW.upload_status NOT IN ('quarantined','rejected') THEN
    RAISE EXCEPTION 'Malicious evidence must remain quarantined or rejected'
      USING ERRCODE = '23514';
  END IF;

  IF NEW.upload_status IN ('uploaded','quarantined','available')
     AND NEW.uploaded_at IS NULL THEN
    RAISE EXCEPTION 'Uploaded evidence states require uploaded_at'
      USING ERRCODE = '23514';
  END IF;

  NEW.updated_at := clock_timestamp();
  RETURN NEW;
END
$fn$;

DROP TRIGGER IF EXISTS evidence_scanner_actor_guard ON evidence_references;
CREATE TRIGGER evidence_scanner_actor_guard
  BEFORE UPDATE OF upload_status, scan_status, uploaded_at,
                   scan_claim_token, scan_claimed_at,
                   scan_lease_expires_at, scan_attempts
  ON evidence_references
  FOR EACH ROW
  EXECUTE FUNCTION enforce_evidence_scanner_actor();

-- Claims are atomic: row locks plus SKIP LOCKED prevent two workers from claiming
-- the same row. The random claim token fences off late results from expired workers.
CREATE OR REPLACE FUNCTION claim_evidence_scan_batch(
  p_batch_size integer,
  p_lease_seconds integer
)
RETURNS SETOF evidence_references
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $fn$
BEGIN
  IF p_batch_size IS NULL OR p_batch_size < 1 OR p_batch_size > 100 THEN
    RAISE EXCEPTION 'batch size must be between 1 and 100'
      USING ERRCODE = '22023';
  END IF;
  IF p_lease_seconds IS NULL OR p_lease_seconds < 30 OR p_lease_seconds > 3600 THEN
    RAISE EXCEPTION 'lease duration must be between 30 and 3600 seconds'
      USING ERRCODE = '22023';
  END IF;

  RETURN QUERY
  WITH candidates AS (
    SELECT e.id
      FROM public.evidence_references e
     WHERE e.tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
       AND e.upload_status = 'quarantined'
       AND (
         e.scan_status IN ('pending','error')
         OR (e.scan_status = 'clean' AND e.upload_status = 'quarantined')
         OR (e.scan_status = 'scanning' AND e.scan_lease_expires_at <= clock_timestamp())
       )
     ORDER BY e.created_at, e.id
     FOR UPDATE SKIP LOCKED
     LIMIT p_batch_size
  )
  UPDATE public.evidence_references e
     SET scan_status = 'scanning',
         scan_claim_token = gen_random_uuid(),
         scan_claimed_at = clock_timestamp(),
         scan_lease_expires_at = clock_timestamp() + make_interval(secs => p_lease_seconds),
         scan_attempts = e.scan_attempts + 1
    FROM candidates c
   WHERE e.id = c.id
  RETURNING e.*;
END
$fn$;

REVOKE ALL ON FUNCTION claim_evidence_scan_batch(integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION claim_evidence_scan_batch(integer, integer) TO evidence_scanner;

COMMENT ON FUNCTION claim_evidence_scan_batch(integer, integer) IS
  'Atomically claims tenant-scoped quarantined evidence using SKIP LOCKED, bounded leases, and per-claim fencing tokens. Workers must finalize with id, tenant_id, scan_status=scanning, and the exact scan_claim_token, then clear lease fields.';

COMMIT;
