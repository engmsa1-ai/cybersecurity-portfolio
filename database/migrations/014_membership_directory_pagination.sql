-- Stable keyset pagination for the tenant membership directory.
BEGIN;
CREATE INDEX IF NOT EXISTS memberships_tenant_created_id_desc_idx
    ON memberships (tenant_id, created_at DESC, id DESC);
COMMIT;
