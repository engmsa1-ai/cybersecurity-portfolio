-- Enforce an explicit, fail-closed evidence lifecycle and scanner least privilege.
-- Apply after 004_evidence_scan_integrity.sql and 006_engagement_assignments.sql.
BEGIN;

-- updated_at is maintained by the trigger, not supplied by the scanner.
REVOKE UPDATE (updated_at) ON evidence_references FROM evidence_scanner;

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
    OR NEW.uploaded_at IS DISTINCT FROM OLD.uploaded_at;

  IF NOT lifecycle_changed THEN
    RETURN NEW;
  END IF;

  IF current_user <> 'evidence_scanner' THEN
    RAISE EXCEPTION 'Evidence lifecycle transitions require the dedicated scanner role'
      USING ERRCODE = '42501';
  END IF;

  -- Rejected and expired objects are terminal. A new object must receive a new
  -- evidence row and storage key rather than reviving an old reference.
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

  IF NEW.scan_status IS DISTINCT FROM OLD.scan_status AND NOT (
       (OLD.scan_status = 'pending' AND NEW.scan_status IN ('clean','malicious','error','not_applicable'))
    OR (OLD.scan_status = 'error' AND NEW.scan_status IN ('clean','malicious','error'))
    OR (OLD.scan_status = 'clean' AND NEW.scan_status IN ('malicious','error'))
  ) THEN
    RAISE EXCEPTION 'Illegal evidence scan_status transition: % -> %',
      OLD.scan_status, NEW.scan_status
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

COMMENT ON FUNCTION enforce_evidence_scanner_actor() IS
  'Restricts evidence lifecycle transitions to evidence_scanner, enforces legal state changes, and maintains updated_at server-side.';

COMMIT;
