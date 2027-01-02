-- Allow the current lease owner to extend an active scan lease without
-- changing its fencing token or attempt count. Expired leases remain reclaim-only.
BEGIN;

CREATE OR REPLACE FUNCTION enforce_evidence_scanner_actor()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
  lifecycle_changed boolean;
  valid_renewal boolean;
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
      valid_renewal :=
        OLD.scan_lease_expires_at > clock_timestamp()
        AND NEW.upload_status = OLD.upload_status
        AND NEW.upload_status = 'quarantined'
        AND NEW.scan_claim_token = OLD.scan_claim_token
        AND NEW.scan_claimed_at = OLD.scan_claimed_at
        AND NEW.scan_attempts = OLD.scan_attempts
        AND NEW.scan_lease_expires_at > OLD.scan_lease_expires_at;

      IF NOT valid_renewal THEN
        IF OLD.scan_lease_expires_at IS NULL
           OR OLD.scan_lease_expires_at > clock_timestamp()
           OR NEW.scan_claim_token IS NULL
           OR NEW.scan_claim_token = OLD.scan_claim_token
           OR NEW.scan_attempts <> OLD.scan_attempts + 1 THEN
          RAISE EXCEPTION 'An active scan lease cannot be stolen or changed outside owner renewal'
            USING ERRCODE = '23514';
        END IF;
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

CREATE OR REPLACE FUNCTION renew_evidence_scan_lease(
  p_evidence_id uuid,
  p_claim_token uuid,
  p_lease_seconds integer
)
RETURNS boolean
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $fn$
DECLARE
  renewed boolean := false;
  tenant_setting text;
BEGIN
  IF p_evidence_id IS NULL OR p_claim_token IS NULL THEN
    RAISE EXCEPTION 'evidence id and claim token are required'
      USING ERRCODE = '22023';
  END IF;
  IF p_lease_seconds IS NULL OR p_lease_seconds < 30 OR p_lease_seconds > 3600 THEN
    RAISE EXCEPTION 'lease duration must be between 30 and 3600 seconds'
      USING ERRCODE = '22023';
  END IF;

  tenant_setting := nullif(current_setting('app.tenant_id', true), '');
  IF tenant_setting IS NULL THEN
    RETURN false;
  END IF;

  UPDATE public.evidence_references
     SET scan_lease_expires_at = clock_timestamp() + make_interval(secs => p_lease_seconds)
   WHERE id = p_evidence_id
     AND tenant_id = tenant_setting::uuid
     AND upload_status = 'quarantined'
     AND scan_status = 'scanning'
     AND scan_claim_token = p_claim_token
     AND scan_lease_expires_at > clock_timestamp()
     AND scan_lease_expires_at < clock_timestamp() + make_interval(secs => p_lease_seconds)
  RETURNING true INTO renewed;

  RETURN coalesce(renewed, false);
END
$fn$;

REVOKE ALL ON FUNCTION renew_evidence_scan_lease(uuid, uuid, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION renew_evidence_scan_lease(uuid, uuid, integer) TO evidence_scanner;

COMMENT ON FUNCTION renew_evidence_scan_lease(uuid, uuid, integer) IS
  'Extends only an active tenant-scoped evidence scan lease for its exact fencing-token owner; does not increment attempts or permit expired-lease renewal.';

COMMIT;
