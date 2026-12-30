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

CREATE OR REPLACE FUNCTION app_is_engagement_creator(p_tenant_id uuid, p_created_by uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $$
  SELECT
    p_tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND p_created_by = nullif(current_setting('app.user_id', true), '')::uuid
    AND EXISTS (
      SELECT 1
        FROM public.memberships m
        JOIN public.app_users u ON u.id = m.user_id
       WHERE m.tenant_id = p_tenant_id
         AND m.user_id = p_created_by
         AND m.status = 'active'
         AND u.status = 'active'
         AND m.role = 'engagement_manager'
    )
$$;

REVOKE ALL ON FUNCTION app_is_engagement_creator(uuid, uuid) FROM PUBLIC;

CREATE OR REPLACE FUNCTION validate_engagement_assignment()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
BEGIN
  -- Revocation must remain possible after the target membership is suspended.
  -- New grants and reactivations require an active membership with a matching role.
  IF TG_OP = 'INSERT' THEN
    IF NOT EXISTS (
      SELECT 1 FROM public.memberships target
       WHERE target.id = NEW.membership_id
         AND target.tenant_id = NEW.tenant_id
         AND target.status = 'active'
         AND target.role = NEW.assignment_role
    ) THEN
      RAISE EXCEPTION 'assignment role must match an active tenant membership'
        USING ERRCODE = '23514';
    END IF;
  ELSIF NEW.status = 'active'
     OR NEW.membership_id IS DISTINCT FROM OLD.membership_id
     OR NEW.assignment_role IS DISTINCT FROM OLD.assignment_role THEN
    IF NOT EXISTS (
      SELECT 1 FROM public.memberships target
       WHERE target.id = NEW.membership_id
         AND target.tenant_id = NEW.tenant_id
         AND target.status = 'active'
         AND target.role = NEW.assignment_role
    ) THEN
      RAISE EXCEPTION 'assignment role must match an active tenant membership'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM public.memberships actor
     WHERE actor.id = NEW.assigned_by_membership_id
       AND actor.tenant_id = NEW.tenant_id
       AND actor.status = 'active'
       AND (nullif(current_setting('app.user_id', true), '') IS NULL
            OR actor.user_id = nullif(current_setting('app.user_id', true), '')::uuid)
       AND (
         actor.role = 'tenant_administrator'
         OR (
           actor.role = 'engagement_manager'
           AND NEW.assignment_role IN ('assessor','client_viewer')
         )
         OR (
           actor.role = 'engagement_manager'
           AND NEW.assignment_role = 'engagement_manager'
           AND NEW.membership_id = actor.id
           AND NEW.assigned_by_membership_id = actor.id
           AND EXISTS (
             SELECT 1 FROM public.engagements e
              WHERE e.tenant_id = NEW.tenant_id
                AND e.id = NEW.engagement_id
                AND e.created_by = actor.user_id
           )
         )
       )
  ) THEN
    RAISE EXCEPTION 'actor is not permitted to grant this assignment role'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END
$fn$;
CREATE OR REPLACE FUNCTION assign_engagement_creator_manager()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE
  creator_membership_id uuid;
BEGIN
  SELECT m.id
    INTO creator_membership_id
    FROM public.memberships m
    JOIN public.app_users u ON u.id = m.user_id
   WHERE m.tenant_id = NEW.tenant_id
     AND m.user_id = NEW.created_by
     AND m.status = 'active'
     AND u.status = 'active'
     AND m.role = 'engagement_manager';

  IF creator_membership_id IS NOT NULL THEN
    INSERT INTO public.engagement_assignments (
      tenant_id, engagement_id, membership_id, assignment_role, assigned_by_membership_id
    ) VALUES (
      NEW.tenant_id, NEW.id, creator_membership_id, 'engagement_manager', creator_membership_id
    );
  END IF;

  RETURN NEW;
END
$fn$;

REVOKE ALL ON FUNCTION assign_engagement_creator_manager() FROM PUBLIC;
DROP TRIGGER IF EXISTS engagements_assign_creator_manager ON engagements;
CREATE TRIGGER engagements_assign_creator_manager
  AFTER INSERT ON engagements
  FOR EACH ROW EXECUTE FUNCTION assign_engagement_creator_manager();

DROP POLICY IF EXISTS engagement_assignment_isolation ON engagements;
DROP POLICY IF EXISTS engagement_select_assignment_isolation ON engagements;
DROP POLICY IF EXISTS engagement_update_assignment_isolation ON engagements;
DROP POLICY IF EXISTS engagement_insert_manager_only ON engagements;

CREATE POLICY engagement_select_assignment_isolation ON engagements
  FOR SELECT
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND (
      app_can_access_engagement(tenant_id, id)
      OR app_is_engagement_creator(tenant_id, created_by)
    )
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
  );

COMMENT ON FUNCTION validate_engagement_creator() IS
  'Rejects engagement inserts unless created_by and tenant_id match trusted transaction-local identity and the actor has an active administrator or engagement-manager membership.';
COMMENT ON TRIGGER engagements_validate_creator ON engagements IS
  'Enforces creator identity and tenant role before the tenant-scoped INSERT RLS check.';
COMMENT ON FUNCTION app_is_engagement_creator(uuid, uuid) IS
  'Allows an active engagement-manager membership to read the engagement it created, including the INSERT RETURNING path before the automatic assignment trigger completes.';
COMMENT ON TRIGGER engagements_assign_creator_manager ON engagements IS
  'Automatically creates the initial engagement_manager assignment for an active engagement-manager creator; assignment and audit rows are committed with the engagement.';
COMMENT ON POLICY engagement_insert_manager_only ON engagements IS
  'INSERTs remain tenant-scoped; a BEFORE INSERT trigger validates creator identity and active tenant role. Engagement managers are automatically assigned as managers of engagements they create.';

COMMIT;
