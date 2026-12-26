-- Permit only active tenant administrators and engagement managers to
-- create engagements before an engagement-level assignment exists.
-- Existing read/update visibility remains assignment-scoped.
BEGIN;

CREATE OR REPLACE FUNCTION app_can_create_engagement(p_tenant_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT
    p_tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND EXISTS (
      SELECT 1
        FROM public.memberships m
        JOIN public.app_users u ON u.id = m.user_id
       WHERE m.tenant_id = p_tenant_id
         AND m.user_id = nullif(current_setting('app.user_id', true), '')::uuid
         AND m.status = 'active'
         AND u.status = 'active'
         AND m.role IN ('tenant_administrator', 'engagement_manager')
    )
$$;

REVOKE ALL ON FUNCTION app_can_create_engagement(uuid) FROM PUBLIC;

DROP POLICY IF EXISTS engagement_assignment_isolation ON engagements;
DROP POLICY IF EXISTS engagement_select_assignment_isolation ON engagements;
DROP POLICY IF EXISTS engagement_update_assignment_isolation ON engagements;
DROP POLICY IF EXISTS engagement_insert_manager_only ON engagements;

CREATE POLICY engagement_select_assignment_isolation ON engagements
  FOR SELECT
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, id)
  );

CREATE POLICY engagement_update_assignment_isolation ON engagements
  FOR UPDATE
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, id)
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, id)
  );

CREATE POLICY engagement_insert_manager_only ON engagements
  FOR INSERT
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_create_engagement(tenant_id)
  );

COMMENT ON FUNCTION app_can_create_engagement(uuid) IS
  'Checks trusted transaction-local identity context for an active tenant administrator or engagement manager.';
COMMENT ON POLICY engagement_insert_manager_only ON engagements IS
  'Only active tenant administrators and engagement managers may create engagements.';
COMMENT ON POLICY engagement_select_assignment_isolation ON engagements IS
  'Engagement reads remain restricted to tenant administrators or explicitly assigned memberships.';
COMMENT ON POLICY engagement_update_assignment_isolation ON engagements IS
  'Engagement updates remain restricted to tenant administrators or explicitly assigned memberships.';

COMMIT;
