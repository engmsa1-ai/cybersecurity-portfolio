-- Allow authorized tenant managers to create an engagement before any
-- engagement-level assignment exists. Tenant boundary remains enforced by RLS;
-- a BEFORE INSERT trigger validates the trusted actor and tenant role.
BEGIN;

CREATE OR REPLACE FUNCTION validate_engagement_creator()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
  context_user_id uuid;
  context_tenant_id uuid;
BEGIN
  -- Database superusers are already fully trusted and may seed fixtures or
  -- perform controlled maintenance without an application request context.
  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
     WHERE rolname = current_user AND rolsuper
  ) THEN
    RETURN NEW;
  END IF;

  context_user_id := nullif(current_setting('app.user_id', true), '')::uuid;
  context_tenant_id := nullif(current_setting('app.tenant_id', true), '')::uuid;

  IF context_user_id IS NULL
     OR context_tenant_id IS NULL
     OR NEW.created_by IS DISTINCT FROM context_user_id
     OR NEW.tenant_id IS DISTINCT FROM context_tenant_id THEN
    RAISE EXCEPTION 'engagement creator context does not match the new row'
      USING ERRCODE = '42501';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM public.memberships m
      JOIN public.app_users u ON u.id = m.user_id
     WHERE m.tenant_id = context_tenant_id
       AND m.user_id = context_user_id
       AND m.status = 'active'
       AND u.status = 'active'
       AND m.role IN ('tenant_administrator', 'engagement_manager')
  ) THEN
    RAISE EXCEPTION 'active tenant administrator or engagement manager required'
      USING ERRCODE = '42501';
  END IF;

  RETURN NEW;
END
$fn$;

DROP TRIGGER IF EXISTS engagements_validate_creator ON engagements;
CREATE TRIGGER engagements_validate_creator
  BEFORE INSERT ON engagements
  FOR EACH ROW EXECUTE FUNCTION validate_engagement_creator();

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
  WITH CHECK (true);

COMMENT ON FUNCTION validate_engagement_creator() IS
  'Rejects engagement inserts unless created_by and tenant_id match trusted transaction-local identity and the actor has an active administrator or engagement-manager membership.';
COMMENT ON TRIGGER engagements_validate_creator ON engagements IS
  'Enforces creator identity and tenant role before the tenant-scoped INSERT RLS check.';
COMMENT ON POLICY engagement_insert_manager_only ON engagements IS
  'INSERT authorization is enforced by the BEFORE INSERT creator trigger, which validates tenant_id, created_by, active user, and active tenant role against trusted transaction-local context.';

COMMIT;
