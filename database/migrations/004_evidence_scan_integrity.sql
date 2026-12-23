-- Enforce safe evidence availability at the database layer.
-- No upload or scanner integration is enabled by this migration.
BEGIN;

ALTER TABLE evidence_references
  ADD CONSTRAINT evidence_available_requires_clean_scan
    CHECK (
      upload_status <> 'available'
      OR (scan_status = 'clean' AND uploaded_at IS NOT NULL)
    ),
  ADD CONSTRAINT evidence_uploaded_states_require_timestamp
    CHECK (
      upload_status NOT IN ('uploaded','quarantined','available')
      OR uploaded_at IS NOT NULL
    ),
  ADD CONSTRAINT evidence_malicious_must_remain_quarantined_or_rejected
    CHECK (
      scan_status <> 'malicious'
      OR upload_status IN ('quarantined','rejected')
    );

COMMENT ON CONSTRAINT evidence_available_requires_clean_scan ON evidence_references IS
  'Evidence cannot become available until a malware scanner marks it clean and upload completion is recorded.';


DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'evidence_scanner') THEN
    CREATE ROLE evidence_scanner NOLOGIN NOSUPERUSER NOBYPASSRLS;
  END IF;
END $$;

GRANT USAGE ON SCHEMA public TO evidence_scanner;
GRANT SELECT ON evidence_references TO evidence_scanner;
GRANT UPDATE (upload_status, scan_status, uploaded_at, updated_at)
  ON evidence_references TO evidence_scanner;

CREATE OR REPLACE FUNCTION enforce_evidence_scanner_actor()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  IF (
    NEW.upload_status IS DISTINCT FROM OLD.upload_status
    OR NEW.scan_status IS DISTINCT FROM OLD.scan_status
    OR NEW.uploaded_at IS DISTINCT FROM OLD.uploaded_at
  ) AND current_user <> 'evidence_scanner' THEN
    RAISE EXCEPTION 'Evidence lifecycle transitions require the dedicated scanner role'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;

CREATE TRIGGER evidence_scanner_actor_guard
  BEFORE UPDATE OF upload_status, scan_status, uploaded_at
  ON evidence_references
  FOR EACH ROW
  EXECUTE FUNCTION enforce_evidence_scanner_actor();

COMMIT;
