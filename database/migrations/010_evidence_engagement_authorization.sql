-- Restrict evidence metadata to callers with engagement access while preserving
-- the dedicated scanner service's tenant-scoped lifecycle operations.
BEGIN;

DROP POLICY IF EXISTS tenant_isolation ON evidence_references;

CREATE POLICY evidence_read_assigned_engagement
  ON evidence_references
  FOR SELECT
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND (
      app_can_access_engagement(tenant_id, engagement_id)
      OR current_user = 'evidence_scanner'
    )
  );

CREATE POLICY evidence_insert_assigned_engagement
  ON evidence_references
  FOR INSERT
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, engagement_id)
  );

CREATE POLICY evidence_update_scanner_only
  ON evidence_references
  FOR UPDATE
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND current_user = 'evidence_scanner'
    AND app_can_access_engagement(tenant_id, engagement_id)
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND current_user = 'evidence_scanner'
    AND app_can_access_engagement(tenant_id, engagement_id)
  );

GRANT EXECUTE ON FUNCTION app_can_access_engagement(uuid, uuid) TO evidence_scanner;

COMMENT ON POLICY evidence_read_assigned_engagement ON evidence_references IS
  'API callers may read evidence only for an engagement they can access; the dedicated scanner remains tenant-scoped.';
COMMENT ON POLICY evidence_insert_assigned_engagement ON evidence_references IS
  'Evidence metadata can be registered only inside an engagement visible to the authenticated member.';
COMMENT ON POLICY evidence_update_scanner_only ON evidence_references IS
  'Only the dedicated scanner role may advance evidence lifecycle metadata, and only within its tenant context.';

COMMIT;
