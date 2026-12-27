-- Findings and remediation authorization, assignment validation, and immutable audit coverage.
BEGIN;

DROP POLICY IF EXISTS engagement_assignment_isolation ON findings;
DROP POLICY IF EXISTS findings_read_assigned ON findings;
DROP POLICY IF EXISTS findings_insert_assigned ON findings;
DROP POLICY IF EXISTS findings_update_assigned ON findings;

CREATE POLICY findings_read_assigned ON findings
  FOR SELECT
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, engagement_id)
    AND EXISTS (
      SELECT 1 FROM memberships m
       WHERE m.tenant_id = findings.tenant_id
         AND m.user_id = nullif(current_setting('app.user_id', true), '')::uuid
         AND m.status = 'active'
         AND m.role <> 'client_viewer'
    )
  );
CREATE POLICY findings_insert_assigned ON findings
  FOR INSERT
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, engagement_id)
  );
CREATE POLICY findings_update_assigned ON findings
  FOR UPDATE
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, engagement_id)
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, engagement_id)
  );

DROP POLICY IF EXISTS engagement_assignment_isolation ON remediation_actions;
DROP POLICY IF EXISTS remediation_read_assigned ON remediation_actions;
DROP POLICY IF EXISTS remediation_insert_assigned ON remediation_actions;
DROP POLICY IF EXISTS remediation_update_assigned ON remediation_actions;

CREATE POLICY remediation_read_assigned ON remediation_actions
  FOR SELECT
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND EXISTS (
      SELECT 1 FROM findings f
       WHERE f.tenant_id = remediation_actions.tenant_id
         AND f.id = remediation_actions.finding_id
         AND app_can_access_engagement(f.tenant_id, f.engagement_id)
    )
    AND EXISTS (
      SELECT 1 FROM memberships m
       WHERE m.tenant_id = remediation_actions.tenant_id
         AND m.user_id = nullif(current_setting('app.user_id', true), '')::uuid
         AND m.status = 'active'
         AND m.role <> 'client_viewer'
    )
  );
CREATE POLICY remediation_insert_assigned ON remediation_actions
  FOR INSERT
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND EXISTS (
      SELECT 1 FROM findings f
       WHERE f.tenant_id = remediation_actions.tenant_id
         AND f.id = remediation_actions.finding_id
         AND app_can_access_engagement(f.tenant_id, f.engagement_id)
    )
  );
CREATE POLICY remediation_update_assigned ON remediation_actions
  FOR UPDATE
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

CREATE OR REPLACE FUNCTION guard_finding_write()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
  actor_id uuid;
  actor_role text;
  actor_membership_id uuid;
BEGIN
  actor_id := nullif(current_setting('app.user_id', true), '')::uuid;
  IF actor_id IS NULL
     OR NEW.tenant_id IS DISTINCT FROM nullif(current_setting('app.tenant_id', true), '')::uuid
     OR NOT COALESCE(app_can_access_engagement(NEW.tenant_id, NEW.engagement_id), false) THEN
    RAISE EXCEPTION 'finding tenant or engagement context is invalid' USING ERRCODE = '42501';
  END IF;

  SELECT m.id, m.role INTO actor_membership_id, actor_role
    FROM public.memberships m
    JOIN public.app_users u ON u.id=m.user_id
   WHERE m.tenant_id=NEW.tenant_id AND m.user_id=actor_id
     AND m.status='active' AND u.status='active'
   LIMIT 1;
  IF actor_membership_id IS NULL OR actor_role NOT IN ('tenant_administrator','engagement_manager','assessor') THEN
    RAISE EXCEPTION 'caller cannot mutate findings' USING ERRCODE = '42501';
  END IF;
  IF actor_role <> 'tenant_administrator' AND NOT EXISTS (
    SELECT 1 FROM public.engagement_assignments ea
     WHERE ea.tenant_id=NEW.tenant_id AND ea.engagement_id=NEW.engagement_id
       AND ea.membership_id=actor_membership_id
       AND ea.assignment_role IN ('engagement_manager','assessor') AND ea.status='active'
  ) THEN
    RAISE EXCEPTION 'finding write requires an assessor or engagement-manager assignment' USING ERRCODE = '42501';
  END IF;

  IF NEW.owner_user_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM public.memberships owner_membership
    JOIN public.engagement_assignments owner_assignment
      ON owner_assignment.tenant_id=owner_membership.tenant_id
     AND owner_assignment.membership_id=owner_membership.id
     AND owner_assignment.engagement_id=NEW.engagement_id
     AND owner_assignment.status='active'
    JOIN public.app_users owner_user ON owner_user.id=owner_membership.user_id
    WHERE owner_membership.tenant_id=NEW.tenant_id
      AND owner_membership.user_id=NEW.owner_user_id
      AND owner_membership.status='active' AND owner_user.status='active'
  ) THEN
    RAISE EXCEPTION 'finding owner must be an active member assigned to this engagement' USING ERRCODE = '23514';
  END IF;

  IF NEW.control_assessment_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM public.control_assessments ca
     WHERE ca.tenant_id=NEW.tenant_id AND ca.engagement_id=NEW.engagement_id
       AND ca.id=NEW.control_assessment_id
  ) THEN
    RAISE EXCEPTION 'linked control assessment must belong to the same engagement' USING ERRCODE = '23514';
  END IF;

  IF TG_OP='UPDATE' THEN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.engagement_id IS DISTINCT FROM OLD.engagement_id
       OR NEW.control_assessment_id IS DISTINCT FROM OLD.control_assessment_id
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'finding identity and parent links are immutable' USING ERRCODE = '23514';
    END IF;
    IF actor_role='assessor' AND OLD.owner_user_id IS DISTINCT FROM actor_id THEN
      RAISE EXCEPTION 'assessors may update only findings assigned to themselves' USING ERRCODE = '42501';
    END IF;
    IF NEW.status IN ('resolved','closed') AND actor_role='assessor' THEN
      RAISE EXCEPTION 'only tenant administrators or engagement managers may resolve or close findings' USING ERRCODE = '42501';
    END IF;
  END IF;
  RETURN NEW;
END
$fn$;

CREATE OR REPLACE FUNCTION audit_finding_write()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
BEGIN
  INSERT INTO public.audit_events (
    tenant_id, actor_user_id, action, resource_type, resource_id, request_id, outcome, metadata
  ) VALUES (
    NEW.tenant_id,
    nullif(current_setting('app.user_id', true), '')::uuid,
    CASE WHEN TG_OP='INSERT' THEN 'finding.created' ELSE 'finding.updated' END,
    'finding', NEW.id,
    nullif(current_setting('app.request_id', true), ''),
    'success',
    jsonb_build_object('engagement_id',NEW.engagement_id,'severity',NEW.severity,
      'status',NEW.status,'owner_user_id',NEW.owner_user_id)
  );
  RETURN NEW;
END
$fn$;

DROP TRIGGER IF EXISTS findings_guard_write ON findings;
DROP TRIGGER IF EXISTS findings_audit_write ON findings;
CREATE TRIGGER findings_guard_write
  BEFORE INSERT OR UPDATE ON findings
  FOR EACH ROW EXECUTE FUNCTION guard_finding_write();
CREATE TRIGGER findings_audit_write
  AFTER INSERT OR UPDATE ON findings
  FOR EACH ROW EXECUTE FUNCTION audit_finding_write();

CREATE OR REPLACE FUNCTION guard_remediation_write()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
  actor_id uuid;
  actor_role text;
  actor_membership_id uuid;
  parent_engagement_id uuid;
BEGIN
  actor_id := nullif(current_setting('app.user_id', true), '')::uuid;
  IF actor_id IS NULL
     OR NEW.tenant_id IS DISTINCT FROM nullif(current_setting('app.tenant_id', true), '')::uuid THEN
    RAISE EXCEPTION 'remediation tenant context is invalid' USING ERRCODE = '42501';
  END IF;

  SELECT f.engagement_id INTO parent_engagement_id
    FROM public.findings f
   WHERE f.tenant_id=NEW.tenant_id AND f.id=NEW.finding_id;
  IF parent_engagement_id IS NULL
     OR NOT COALESCE(app_can_access_engagement(NEW.tenant_id,parent_engagement_id),false) THEN
    RAISE EXCEPTION 'remediation parent finding is not accessible' USING ERRCODE = '42501';
  END IF;

  SELECT m.id,m.role INTO actor_membership_id,actor_role
    FROM public.memberships m JOIN public.app_users u ON u.id=m.user_id
   WHERE m.tenant_id=NEW.tenant_id AND m.user_id=actor_id
     AND m.status='active' AND u.status='active'
   LIMIT 1;
  IF actor_membership_id IS NULL OR actor_role NOT IN ('tenant_administrator','engagement_manager','assessor') THEN
    RAISE EXCEPTION 'caller cannot mutate remediation actions' USING ERRCODE = '42501';
  END IF;
  IF actor_role <> 'tenant_administrator' AND NOT EXISTS (
    SELECT 1 FROM public.engagement_assignments ea
     WHERE ea.tenant_id=NEW.tenant_id AND ea.engagement_id=parent_engagement_id
       AND ea.membership_id=actor_membership_id
       AND ea.assignment_role IN ('engagement_manager','assessor') AND ea.status='active'
  ) THEN
    RAISE EXCEPTION 'remediation write requires an assessor or engagement-manager assignment' USING ERRCODE = '42501';
  END IF;

  IF NEW.owner_user_id IS NOT NULL AND NOT EXISTS (
    SELECT 1 FROM public.memberships om
    JOIN public.engagement_assignments oa ON oa.tenant_id=om.tenant_id
      AND oa.membership_id=om.id AND oa.engagement_id=parent_engagement_id AND oa.status='active'
    JOIN public.app_users ou ON ou.id=om.user_id
    WHERE om.tenant_id=NEW.tenant_id AND om.user_id=NEW.owner_user_id
      AND om.status='active' AND ou.status='active'
  ) THEN
    RAISE EXCEPTION 'remediation owner must be an active member assigned to this engagement' USING ERRCODE = '23514';
  END IF;

  IF TG_OP='UPDATE' THEN
    IF NEW.id IS DISTINCT FROM OLD.id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.finding_id IS DISTINCT FROM OLD.finding_id OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'remediation identity and parent finding are immutable' USING ERRCODE = '23514';
    END IF;
    IF actor_role='assessor' AND OLD.owner_user_id IS DISTINCT FROM actor_id THEN
      RAISE EXCEPTION 'assessors may update only remediation actions assigned to themselves' USING ERRCODE = '42501';
    END IF;
    IF (NEW.status='completed') <> (NEW.completed_at IS NOT NULL) THEN
      RAISE EXCEPTION 'completed remediation actions require a completion timestamp' USING ERRCODE = '23514';
    END IF;
  ELSIF NEW.status='completed' OR NEW.completed_at IS NOT NULL THEN
    RAISE EXCEPTION 'new remediation actions must begin incomplete' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE OR REPLACE FUNCTION audit_remediation_write()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
BEGIN
  INSERT INTO public.audit_events (
    tenant_id, actor_user_id, action, resource_type, resource_id, request_id, outcome, metadata
  ) VALUES (
    NEW.tenant_id,
    nullif(current_setting('app.user_id', true), '')::uuid,
    CASE WHEN TG_OP='INSERT' THEN 'remediation.created' ELSE 'remediation.updated' END,
    'remediation_action', NEW.id,
    nullif(current_setting('app.request_id', true), ''),
    'success',
    jsonb_build_object('finding_id',NEW.finding_id,'status',NEW.status,
      'owner_user_id',NEW.owner_user_id,'due_date',NEW.due_date)
  );
  RETURN NEW;
END
$fn$;

DROP TRIGGER IF EXISTS remediation_guard_write ON remediation_actions;
DROP TRIGGER IF EXISTS remediation_audit_write ON remediation_actions;
CREATE TRIGGER remediation_guard_write
  BEFORE INSERT OR UPDATE ON remediation_actions
  FOR EACH ROW EXECUTE FUNCTION guard_remediation_write();
CREATE TRIGGER remediation_audit_write
  AFTER INSERT OR UPDATE ON remediation_actions
  FOR EACH ROW EXECUTE FUNCTION audit_remediation_write();

COMMENT ON POLICY findings_read_assigned ON findings IS
  'Non-client members may read findings only in an engagement they are assigned to.';
COMMENT ON FUNCTION guard_finding_write() IS
  'Enforces finding write roles, owner assignment, parent links, and immutable identity.';
COMMENT ON FUNCTION guard_remediation_write() IS
  'Enforces remediation write roles, owner assignment, parent finding, and immutable identity.';

COMMIT;
