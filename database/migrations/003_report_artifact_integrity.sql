-- Report artifact metadata and database-level publication integrity gate.
-- Private object storage and snapshot rendering are still external release requirements.
BEGIN;

ALTER TABLE assessment_reports
  ADD COLUMN artifact_sha256 char(64),
  ADD COLUMN artifact_size bigint,
  ADD COLUMN artifact_media_type text,
  ADD COLUMN artifact_stored_at timestamptz,
  ADD COLUMN published_at timestamptz,
  ADD COLUMN published_by uuid REFERENCES app_users(id);

ALTER TABLE assessment_reports
  ADD CONSTRAINT assessment_report_artifact_sha256_format
    CHECK (artifact_sha256 IS NULL OR artifact_sha256 ~ '^[0-9a-f]{64}$'),
  ADD CONSTRAINT assessment_report_artifact_size_positive
    CHECK (artifact_size IS NULL OR artifact_size > 0),
  ADD CONSTRAINT assessment_report_artifact_media_type_pdf
    CHECK (artifact_media_type IS NULL OR artifact_media_type = 'application/pdf'),
  ADD CONSTRAINT assessment_report_published_requires_artifact
    CHECK (
      status <> 'published'
      OR (
        storage_object_key IS NOT NULL
        AND artifact_sha256 IS NOT NULL
        AND artifact_size IS NOT NULL
        AND artifact_media_type = 'application/pdf'
        AND artifact_stored_at IS NOT NULL
        AND published_at IS NOT NULL
        AND published_by IS NOT NULL
      )
    );

CREATE UNIQUE INDEX assessment_report_storage_key_unique
  ON assessment_reports(storage_object_key)
  WHERE storage_object_key IS NOT NULL;

CREATE INDEX assessment_reports_published_idx
  ON assessment_reports(tenant_id, published_at DESC)
  WHERE status = 'published';

COMMENT ON COLUMN assessment_reports.artifact_sha256 IS
  'SHA-256 digest of the archived immutable PDF artifact; null until private storage is integrated.';
COMMENT ON COLUMN assessment_reports.storage_object_key IS
  'Opaque private object-store key; never a public URL.';
COMMENT ON CONSTRAINT assessment_report_published_requires_artifact ON assessment_reports IS
  'Prevents a report from becoming published without complete artifact provenance metadata.';

COMMIT;
