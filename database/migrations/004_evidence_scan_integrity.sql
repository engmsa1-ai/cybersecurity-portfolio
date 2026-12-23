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

COMMIT;
