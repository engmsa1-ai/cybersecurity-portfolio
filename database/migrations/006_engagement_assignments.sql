-- Engagement-level authorization. Apply after 005_audit_append_only.sql.
-- SECURITY DEFINER helpers are owned by the migration owner; keep that role
-- non-login in production and do not grant ownership to the API runtime.
BEGIN;

CREATE TABLE engagement_assignments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  engagement_id uuid NOT NULL,
  membership_id uuid NOT NULL,
  assignment_role text NOT NULL CHECK (
    assignment_role IN ('engagement_manager','assessor','reviewer','client_viewer')
  ),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
  assigned_by_membership_id uuid NOT NULL,
  assigned_at timestamptz NOT NULL DEFAULT now(),
  revoked_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, engagement_id)
    REFERENCES engagements(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, membership_id)
    REFERENCES memberships(tenant_id, id) ON DELETE RESTRICT,
  FOREIGN KEY (tenant_id, assigned_by_membership_id)
    REFERENCES memberships(tenant_id, id) ON DELETE RESTRICT,
  CHECK ((status = 'active' AND revoked_at IS NULL) OR
         (status = 'revoked' AND revoked_at IS NOT NULL))
);

CREATE UNIQUE INDEX engagement_assignments_one_active_idx
  ON engagement_assignments(tenant_id, engagement_id, membership_id)
  WHERE status = 'active';
CREATE INDEX engagement_assignments_member_lookup_idx
  ON engagement_assignments(tenant_id, membership_id, engagement_id)
  WHERE status = 'active';

CREATE OR REPLACE FUNCTION app_can_access_engagement(p_tenant_id uuid, p_engagement_id uuid)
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
         AND (
           m.role = 'tenant_administrator'
           OR EXISTS (
             SELECT 1
               FROM public.engagement_assignments ea
              WHERE ea.tenant_id = p_tenant_id
                AND ea.engagement_id = p_engagement_id
                AND ea.membership_id = m.id
                AND ea.status = 'active'
           )
         )
    )
$$;

CREATE OR REPLACE FUNCTION app_can_manage_engagement(p_tenant_id uuid, p_engagement_id uuid)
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
         AND (
           m.role = 'tenant_administrator'
           OR EXISTS (
             SELECT 1
               FROM public.engagement_assignments ea
              WHERE ea.tenant_id = p_tenant_id
                AND ea.engagement_id = p_engagement_id
                AND ea.membership_id = m.id
                AND ea.assignment_role = 'engagement_manager'
                AND ea.status = 'active'
           )
         )
    )
$$;

REVOKE ALL ON FUNCTION app_can_access_engagement(uuid, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION app_can_manage_engagement(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION app_can_access_engagement(uuid, uuid) TO assessment_api_runtime;
GRANT EXECUTE ON FUNCTION app_can_manage_engagement(uuid, uuid) TO assessment_api_runtime;

ALTER TABLE engagement_assignments ENABLE ROW LEVEL SECURITY;
CREATE POLICY assignment_read_self_or_manager ON engagement_assignments
  FOR SELECT
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND (
      membership_id IN (
        SELECT m.id FROM memberships m
         WHERE m.tenant_id = tenant_id
           AND m.user_id = nullif(current_setting('app.user_id', true), '')::uuid
           AND m.status = 'active'
      )
      OR app_can_manage_engagement(tenant_id, engagement_id)
    )
  );
CREATE POLICY assignment_insert_manager_only ON engagement_assignments
  FOR INSERT
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_manage_engagement(tenant_id, engagement_id)
  );
CREATE POLICY assignment_update_manager_only ON engagement_assignments
  FOR UPDATE
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_manage_engagement(tenant_id, engagement_id)
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_manage_engagement(tenant_id, engagement_id)
  );

-- Replace tenant-only visibility with tenant + engagement assignment checks.
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'engagements','scope_items','control_assessments','evidence_references',
    'findings','remediation_actions','assessment_reports'
  ] LOOP
    EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON %I', t);
    EXECUTE format(
      'CREATE POLICY engagement_assignment_isolation ON %I
         USING (
           tenant_id = nullif(current_setting(''app.tenant_id'', true), '''')::uuid
           AND app_can_access_engagement(tenant_id, engagement_id)
         )
         WITH CHECK (
           tenant_id = nullif(current_setting(''app.tenant_id'', true), '''')::uuid
           AND app_can_access_engagement(tenant_id, engagement_id)
         )', t
    );
  END LOOP;
END
$$;

COMMENT ON TABLE engagement_assignments IS
  'Explicit, revocable user membership assignments to an engagement. Access is enforced by PostgreSQL RLS.';
COMMENT ON FUNCTION app_can_access_engagement(uuid, uuid) IS
  'Checks active tenant membership and tenant-admin bypass or an active engagement assignment using trusted transaction-local identity context.';
COMMENT ON FUNCTION app_can_manage_engagement(uuid, uuid) IS
  'Checks active tenant administrator or active engagement-manager assignment.';

COMMIT;
