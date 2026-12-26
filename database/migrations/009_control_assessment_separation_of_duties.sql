-- Control-assessment assignment, reviewer separation of duties, and immutable audit.
BEGIN;

ALTER TABLE control_assessments
  ADD COLUMN IF NOT EXISTS assigned_reviewer_user_id uuid REFERENCES app_users(id),
  ADD COLUMN IF NOT EXISTS review_notes text;

CREATE INDEX IF NOT EXISTS control_assessments_reviewer_idx
  ON control_assessments(tenant_id, engagement_id, assigned_reviewer_user_id)
  WHERE review_status = 'pending';

DROP POLICY IF EXISTS engagement_assignment_isolation ON control_assessments;
CREATE POLICY control_assessments_read_assigned ON control_assessments
  FOR SELECT
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, engagement_id)
  );
CREATE POLICY control_assessments_insert_assigned ON control_assessments
  FOR INSERT
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, engagement_id)
  );
CREATE POLICY control_assessments_update_assigned ON control_assessments
  FOR UPDATE
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, engagement_id)
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, engagement_id)
  );

CREATE OR REPLACE FUNCTION guard_control_assessment_mutation()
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
     OR NEW.tenant_id IS DISTINCT FROM nullif(current_setting('app.tenant_id', true), '')::uuid THEN
    RAISE EXCEPTION 'control assessment tenant or engagement context is invalid'
      USING ERRCODE = '42501';
  END IF;
  IF NOT COALESCE(app_can_access_engagement(NEW.tenant_id, NEW.engagement_id), false) THEN
    RAISE EXCEPTION 'control assessment engagement access is denied'
      USING ERRCODE = '42501';
  END IF;

  SELECT m.id, m.role
    INTO actor_membership_id, actor_role
    FROM public.memberships m
    JOIN public.app_users u ON u.id = m.user_id
   WHERE m.tenant_id = NEW.tenant_id
     AND m.user_id = actor_id
     AND m.status = 'active'
     AND u.status = 'active'
   LIMIT 1;
  IF actor_membership_id IS NULL THEN
    RAISE EXCEPTION 'active tenant membership is required'
      USING ERRCODE = '42501';
  END IF;

  IF TG_OP = 'INSERT' THEN
    IF actor_role NOT IN ('tenant_administrator','engagement_manager','assessor') THEN
      RAISE EXCEPTION 'caller cannot create control assessments'
        USING ERRCODE = '42501';
    END IF;
    IF NOT EXISTS (
      SELECT 1 FROM public.control_definitions cd
       WHERE cd.id = NEW.control_definition_id
         AND cd.active = true
    ) THEN
      RAISE EXCEPTION 'an active control definition is required'
        USING ERRCODE = '23514';
    END IF;
    IF NEW.scope_item_id IS NOT NULL AND NOT EXISTS (
      SELECT 1 FROM public.scope_items si
       WHERE si.tenant_id = NEW.tenant_id
         AND si.engagement_id = NEW.engagement_id
         AND si.id = NEW.scope_item_id
         AND si.scope_status = 'in_scope'
    ) THEN
      RAISE EXCEPTION 'scope item must be in scope for this engagement'
        USING ERRCODE = '23514';
    END IF;

    IF actor_role <> 'tenant_administrator' AND NOT EXISTS (
      SELECT 1 FROM public.engagement_assignments ea
       WHERE ea.tenant_id = NEW.tenant_id
         AND ea.engagement_id = NEW.engagement_id
         AND ea.membership_id = actor_membership_id
         AND ea.assignment_role IN ('engagement_manager','assessor')
         AND ea.status = 'active'
    ) THEN
      RAISE EXCEPTION 'assessor or engagement manager assignment is required'
        USING ERRCODE = '42501';
    END IF;

    NEW.assessor_user_id := actor_id;
    IF NEW.assigned_reviewer_user_id IS NOT NULL AND NOT EXISTS (
      SELECT 1
        FROM public.memberships reviewer_membership
        JOIN public.engagement_assignments reviewer_assignment
          ON reviewer_assignment.tenant_id = reviewer_membership.tenant_id
         AND reviewer_assignment.membership_id = reviewer_membership.id
         AND reviewer_assignment.engagement_id = NEW.engagement_id
         AND reviewer_assignment.assignment_role = 'reviewer'
         AND reviewer_assignment.status = 'active'
       WHERE reviewer_membership.tenant_id = NEW.tenant_id
         AND reviewer_membership.user_id = NEW.assigned_reviewer_user_id
         AND reviewer_membership.role = 'reviewer'
         AND reviewer_membership.status = 'active'
         AND NEW.assigned_reviewer_user_id <> NEW.assessor_user_id
    ) THEN
      RAISE EXCEPTION 'assigned reviewer must be a different active reviewer on this engagement'
        USING ERRCODE = '23514';
    END IF;

    NEW.reviewer_user_id := NULL;
    NEW.review_status := 'pending';
    IF NEW.status <> 'not_assessed' AND NEW.assessed_at IS NULL THEN
      NEW.assessed_at := now();
    END IF;
    RETURN NEW;
  END IF;

  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.engagement_id IS DISTINCT FROM OLD.engagement_id
     OR NEW.control_definition_id IS DISTINCT FROM OLD.control_definition_id
     OR NEW.scope_item_id IS DISTINCT FROM OLD.scope_item_id
     OR NEW.assessor_user_id IS DISTINCT FROM OLD.assessor_user_id
     OR NEW.assigned_reviewer_user_id IS DISTINCT FROM OLD.assigned_reviewer_user_id
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'control assessment identity and assignments are immutable'
      USING ERRCODE = '23514';
  END IF;

  IF NEW.review_status IS DISTINCT FROM OLD.review_status
     OR NEW.reviewer_user_id IS DISTINCT FROM OLD.reviewer_user_id
     OR NEW.review_notes IS DISTINCT FROM OLD.review_notes THEN
    IF OLD.review_status <> 'pending'
       OR NEW.review_status NOT IN ('accepted','rejected')
       OR NEW.reviewer_user_id IS DISTINCT FROM actor_id
       OR NEW.assigned_reviewer_user_id IS DISTINCT FROM actor_id
       OR actor_role <> 'reviewer'
       OR NEW.maturity_level IS DISTINCT FROM OLD.maturity_level
       OR NEW.status IS DISTINCT FROM OLD.status
       OR NEW.notes IS DISTINCT FROM OLD.notes
       OR NEW.assessed_at IS DISTINCT FROM OLD.assessed_at
       OR NOT EXISTS (
         SELECT 1 FROM public.engagement_assignments ea
          WHERE ea.tenant_id = NEW.tenant_id
            AND ea.engagement_id = NEW.engagement_id
            AND ea.membership_id = actor_membership_id
            AND ea.assignment_role = 'reviewer'
            AND ea.status = 'active'
       ) THEN
      RAISE EXCEPTION 'only the separately assigned reviewer may submit a review decision'
        USING ERRCODE = '42501';
    END IF;
  ELSE
    IF actor_id IS DISTINCT FROM OLD.assessor_user_id
       OR actor_role NOT IN ('tenant_administrator','engagement_manager','assessor')
       OR (actor_role <> 'tenant_administrator' AND NOT EXISTS (
         SELECT 1 FROM public.engagement_assignments ea
          WHERE ea.tenant_id = NEW.tenant_id
            AND ea.engagement_id = NEW.engagement_id
            AND ea.membership_id = actor_membership_id
            AND ea.assignment_role IN ('engagement_manager','assessor')
            AND ea.status = 'active'
       ))
       OR OLD.review_status <> 'pending'
       OR NEW.reviewer_user_id IS DISTINCT FROM OLD.reviewer_user_id
       OR NEW.review_notes IS DISTINCT FROM OLD.review_notes
       OR NEW.assessed_at IS DISTINCT FROM OLD.assessed_at THEN
      RAISE EXCEPTION 'only the assigned assessor may update a pending assessment'
        USING ERRCODE = '42501';
    END IF;
    IF NEW.status <> 'not_assessed' AND NEW.assessed_at IS NULL THEN
      NEW.assessed_at := now();
    END IF;
  END IF;
  RETURN NEW;
END
$fn$;

DROP TRIGGER IF EXISTS control_assessment_guard ON control_assessments;
CREATE TRIGGER control_assessment_guard
  BEFORE INSERT OR UPDATE ON control_assessments
  FOR EACH ROW EXECUTE FUNCTION guard_control_assessment_mutation();

CREATE OR REPLACE FUNCTION audit_control_assessment_change()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
  event_action text;
BEGIN
  IF TG_OP = 'INSERT' THEN
    event_action := 'control_assessment.created';
  ELSIF NEW.review_status IS DISTINCT FROM OLD.review_status THEN
    event_action := 'control_assessment.reviewed';
  ELSE
    event_action := 'control_assessment.updated';
  END IF;

  INSERT INTO public.audit_events (
    tenant_id, actor_user_id, action, resource_type, resource_id,
    request_id, outcome, metadata
  ) VALUES (
    NEW.tenant_id,
    nullif(current_setting('app.user_id', true), '')::uuid,
    event_action,
    'control_assessment',
    NEW.id,
    nullif(current_setting('app.request_id', true), ''),
    'success',
    jsonb_build_object(
      'engagement_id', NEW.engagement_id,
      'control_definition_id', NEW.control_definition_id,
      'assessor_user_id', NEW.assessor_user_id,
      'assigned_reviewer_user_id', NEW.assigned_reviewer_user_id,
      'review_status', NEW.review_status,
      'previous_review_status', CASE WHEN TG_OP = 'UPDATE' THEN OLD.review_status ELSE NULL END
    )
  );
  RETURN NEW;
END
$fn$;

DROP TRIGGER IF EXISTS control_assessment_audit ON control_assessments;
CREATE TRIGGER control_assessment_audit
  AFTER INSERT OR UPDATE ON control_assessments
  FOR EACH ROW EXECUTE FUNCTION audit_control_assessment_change();

COMMENT ON COLUMN control_assessments.assigned_reviewer_user_id IS
  'The distinct, active reviewer assigned to review this assessment; immutable after creation.';
COMMENT ON COLUMN control_assessments.review_notes IS
  'Reviewer-only decision notes, separate from assessor notes.';
COMMENT ON FUNCTION guard_control_assessment_mutation() IS
  'Enforces assessor/reviewer separation of duties, immutable assignment, and one-way review decisions.';
COMMENT ON FUNCTION audit_control_assessment_change() IS
  'Appends an audit event for every control assessment create, update, and review decision.';

COMMIT;
