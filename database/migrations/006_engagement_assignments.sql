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


-- Validate that the assigned role matches the target user's active tenant role.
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
       )
  ) THEN
    RAISE EXCEPTION 'actor is not permitted to grant this assignment role'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE TRIGGER engagement_assignment_validate
  BEFORE INSERT OR UPDATE OF membership_id, assignment_role, assigned_by_membership_id, status
  ON engagement_assignments
  FOR EACH ROW EXECUTE FUNCTION validate_engagement_assignment();

-- Persist assignment lifecycle events in the append-only audit stream.
CREATE OR REPLACE FUNCTION audit_engagement_assignment_change()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
  event_action text;
BEGIN
  IF TG_OP = 'INSERT' THEN
    event_action := 'engagement.assignment.created';
  ELSIF OLD.status IS DISTINCT FROM NEW.status AND NEW.status = 'revoked' THEN
    event_action := 'engagement.assignment.revoked';
  ELSE
    event_action := 'engagement.assignment.updated';
  END IF;

  INSERT INTO public.audit_events (
    tenant_id, actor_user_id, action, resource_type, resource_id,
    request_id, outcome, metadata
  ) VALUES (
    NEW.tenant_id,
    nullif(current_setting('app.user_id', true), '')::uuid,
    event_action,
    'engagement_assignment',
    NEW.id,
    nullif(current_setting('app.request_id', true), ''),
    'success',
    jsonb_build_object(
      'engagement_id', NEW.engagement_id,
      'membership_id', NEW.membership_id,
      'assignment_role', NEW.assignment_role,
      'status', NEW.status,
      'previous_status', CASE WHEN TG_OP = 'UPDATE' THEN OLD.status ELSE NULL END
    )
  );
  RETURN NEW;
END
$fn$;

CREATE TRIGGER engagement_assignment_audit
  AFTER INSERT OR UPDATE ON engagement_assignments
  FOR EACH ROW EXECUTE FUNCTION audit_engagement_assignment_change();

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

-- The dedicated scanner role evaluates evidence RLS policies through this helper.
GRANT EXECUTE ON FUNCTION app_can_access_engagement(uuid, uuid) TO evidence_scanner;

ALTER TABLE engagement_assignments ENABLE ROW LEVEL SECURITY;
CREATE POLICY assignment_read_self_or_manager ON engagement_assignments
  FOR SELECT
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND (
      membership_id IN (
        SELECT m.id FROM memberships m
         WHERE m.tenant_id = engagement_assignments.tenant_id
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
-- Parent and child records use different foreign-key shapes; keep each policy explicit.
DROP POLICY IF EXISTS tenant_isolation ON engagements;
CREATE POLICY engagement_assignment_isolation ON engagements
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, id)
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, id)
  );

DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'scope_items','control_assessments','evidence_references','findings','assessment_reports'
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

-- The dedicated scanner is a service identity, not a human engagement member.
-- Its separate tenant-scoped queue policy permits only the scanner role; column grants
-- and the evidence lifecycle trigger still constrain which fields it can change.
CREATE POLICY evidence_scanner_tenant_queue ON evidence_references
  FOR ALL
  USING (
    current_user = 'evidence_scanner'
    AND tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
  )
  WITH CHECK (
    current_user = 'evidence_scanner'
    AND tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
  );

DROP POLICY IF EXISTS tenant_isolation ON remediation_actions;
CREATE POLICY engagement_assignment_isolation ON remediation_actions
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND EXISTS (
      SELECT 1 FROM findings f
       WHERE f.tenant_id = remediation_actions.tenant_id
         AND f.id = remediation_actions.finding_id
         AND app_can_access_engagement(f.tenant_id, f.engagement_id)
    )
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND EXISTS (
      SELECT 1 FROM findings f
       WHERE f.tenant_id = remediation_actions.tenant_id
         AND f.id = remediation_actions.finding_id
         AND app_can_access_engagement(f.tenant_id, f.engagement_id)
    )
  );

COMMENT ON TABLE engagement_assignments IS
  'Explicit, revocable user membership assignments to an engagement. Access is enforced by PostgreSQL RLS.';
COMMENT ON FUNCTION app_can_access_engagement(uuid, uuid) IS
  'Checks active tenant membership and tenant-admin bypass or an active engagement assignment using trusted transaction-local identity context.';
COMMENT ON FUNCTION app_can_manage_engagement(uuid, uuid) IS
  'Checks active tenant administrator or active engagement-manager assignment.';

COMMIT;
