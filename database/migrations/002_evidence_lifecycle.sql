-- Evidence lifecycle metadata. Object storage remains private and is not provisioned by this migration.
BEGIN;

ALTER TABLE evidence_references
  ADD COLUMN upload_status text NOT NULL DEFAULT 'pending'
    CHECK (upload_status IN ('pending','uploaded','quarantined','available','rejected','expired')),
  ADD COLUMN scan_status text NOT NULL DEFAULT 'pending'
    CHECK (scan_status IN ('pending','clean','malicious','error','not_applicable')),
  ADD COLUMN uploaded_at timestamptz,
  ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now();

CREATE UNIQUE INDEX evidence_storage_key_unique ON evidence_references(storage_object_key);
CREATE INDEX evidence_tenant_state_idx ON evidence_references(tenant_id, upload_status, scan_status);

COMMIT;
