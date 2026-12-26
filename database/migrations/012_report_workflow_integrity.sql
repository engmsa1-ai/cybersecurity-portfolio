-- Align report workflow columns, state transitions, and audit coverage with the Rust API.
-- Publication remains fail-closed until immutable private artifact storage is configured.
BEGIN;

ALTER TABLE assessment_reports
  ADD COLUMN IF NOT EXISTS rejected_by uuid REFERENCES app_users(id),
  ADD COLUMN IF NOT EXISTS rejected_at timestamptz,
  ADD COLUMN IF NOT EXISTS rejection_reason text;

ALTER TABLE assessment_reports
  DROP CONSTRAINT IF EXISTS assessment_reports_status_check,
  ADD CONSTRAINT assessment_reports_status_check
    CHECK (status IN ('draft','in_review','approved','rejected','published','withdrawn')),
  DROP CONSTRAINT IF EXISTS assessment_report_rejection_consistency,
  ADD CONSTRAINT assessment_report_rejection_consistency
    CHECK (
      (status = 'rejected'
        AND rejected_by IS NOT NULL
        AND rejected_at IS NOT NULL
        AND rejection_reason IS NOT NULL
        AND length(trim(rejection_reason)) BETWEEN 5 AND 2000)
      OR
      (status <> 'rejected'
        AND rejected_by IS NULL
        AND rejected_at IS NULL
        AND rejection_reason IS NULL)
    );

CREATE OR REPLACE FUNCTION guard_assessment_report_write()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
  actor_id uuid;
  actor_role text;
  actor_membership_id uuid;
  reviewer_assigned boolean;
BEGIN
  actor_id := nullif(current_setting('app.user_id', true), '')::uuid;
  IF actor_id IS NULL
     OR NEW.tenant_id IS DISTINCT FROM nullif(current_setting('app.tenant_id', true), '')::uuid
     OR NOT COALESCE(app_can_access_engagement(NEW.tenant_id, NEW.engagement_id), false) THEN
    RAISE EXCEPTION 'report tenant or engagement context is invalid' USING ERRCODE = '42501';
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
    RAISE EXCEPTION 'active tenant membership required for report changes' USING ERRCODE = '42501';
  END IF;

  IF TG_OP = 'INSERT' THEN
    IF actor_role NOT IN ('tenant_administrator','engagement_manager','assessor')
       OR NEW.status <> 'draft'
       OR NEW.generated_by IS DISTINCT FROM actor_id
       OR NEW.approved_by IS NOT NULL
       OR NEW.approved_at IS NOT NULL
       OR NEW.rejected_by IS NOT NULL
       OR NEW.rejected_at IS NOT NULL
       OR NEW.rejection_reason IS NOT NULL THEN
      RAISE EXCEPTION 'report drafts may only be created by an authorized author' USING ERRCODE = '42501';
    END IF;
    IF actor_role <> 'tenant_administrator' AND NOT EXISTS (
      SELECT 1 FROM public.engagement_assignments ea
       WHERE ea.tenant_id = NEW.tenant_id
         AND ea.engagement_id = NEW.engagement_id
         AND ea.membership_id = actor_membership_id
         AND ea.assignment_role IN ('engagement_manager','assessor')
         AND ea.status = 'active'
    ) THEN
      RAISE EXCEPTION 'report author must be assigned to the engagement' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;

  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.engagement_id IS DISTINCT FROM OLD.engagement_id
     OR NEW.report_version IS DISTINCT FROM OLD.report_version
     OR NEW.generated_by IS DISTINCT FROM OLD.generated_by
     OR NEW.generated_at IS DISTINCT FROM OLD.generated_at
     OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
    RAISE EXCEPTION 'report identity and author fields are immutable' USING ERRCODE = '23514';
  END IF;

  IF NEW.status IS NOT DISTINCT FROM OLD.status THEN
    RAISE EXCEPTION 'report updates must be an allowed lifecycle transition' USING ERRCODE = '23514';
  END IF;

  IF OLD.status = 'draft' AND NEW.status = 'in_review' THEN
    IF actor_role NOT IN ('tenant_administrator','engagement_manager') THEN
      RAISE EXCEPTION 'only an administrator or engagement manager may submit a report' USING ERRCODE = '42501';
    END IF;
    IF actor_role <> 'tenant_administrator' AND NOT EXISTS (
      SELECT 1 FROM public.engagement_assignments ea
       WHERE ea.tenant_id = NEW.tenant_id
         AND ea.engagement_id = NEW.engagement_id
         AND ea.membership_id = actor_membership_id
         AND ea.assignment_role = 'engagement_manager'
         AND ea.status = 'active'
    ) THEN
      RAISE EXCEPTION 'report submission requires an active engagement-manager assignment' USING ERRCODE = '42501';
    END IF;
    IF NEW.approved_by IS NOT NULL OR NEW.approved_at IS NOT NULL
       OR NEW.rejected_by IS NOT NULL OR NEW.rejected_at IS NOT NULL
       OR NEW.rejection_reason IS NOT NULL THEN
      RAISE EXCEPTION 'review decision fields must be empty when submitting a report' USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
  END IF;

  IF OLD.status = 'in_review' AND NEW.status IN ('approved','rejected') THEN
    IF actor_role NOT IN ('tenant_administrator','reviewer') THEN
      RAISE EXCEPTION 'only an administrator or reviewer may decide a report' USING ERRCODE = '42501';
    END IF;
    IF NEW.generated_by IS NOT DISTINCT FROM actor_id THEN
      RAISE EXCEPTION 'report authors cannot approve or reject their own reports' USING ERRCODE = '42501';
    END IF;
    IF actor_role = 'reviewer' THEN
      SELECT EXISTS (
        SELECT 1
          FROM public.engagement_assignments ea
         WHERE ea.tenant_id = NEW.tenant_id
           AND ea.engagement_id = NEW.engagement_id
           AND ea.membership_id = actor_membership_id
           AND ea.assignment_role = 'reviewer'
           AND ea.status = 'active'
      ) INTO reviewer_assigned;
      IF NOT reviewer_assigned THEN
        RAISE EXCEPTION 'reviewer must be actively assigned to this engagement' USING ERRCODE = '42501';
      END IF;
    END IF;

    IF NEW.status = 'approved' THEN
      IF NEW.approved_by IS DISTINCT FROM actor_id OR NEW.approved_at IS NULL
         OR NEW.rejected_by IS NOT NULL OR NEW.rejected_at IS NOT NULL
         OR NEW.rejection_reason IS NOT NULL THEN
        RAISE EXCEPTION 'approval metadata must identify the deciding reviewer' USING ERRCODE = '23514';
      END IF;
    ELSE
      IF NEW.rejected_by IS DISTINCT FROM actor_id OR NEW.rejected_at IS NULL
         OR NEW.rejection_reason IS NULL
         OR length(trim(NEW.rejection_reason)) NOT BETWEEN 5 AND 2000
         OR NEW.approved_by IS NOT NULL OR NEW.approved_at IS NOT NULL THEN
        RAISE EXCEPTION 'rejection requires a bounded reason and deciding reviewer' USING ERRCODE = '23514';
      END IF;
    END IF;
    RETURN NEW;
  END IF;

  RAISE EXCEPTION 'unsupported report lifecycle transition' USING ERRCODE = '23514';
END
$fn$;

CREATE OR REPLACE FUNCTION audit_assessment_report_write()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
  event_action text;
BEGIN
  IF TG_OP = 'INSERT' THEN
    event_action := 'report.draft_created';
  ELSIF NEW.status = 'in_review' THEN
    event_action := 'report.submitted';
  ELSIF NEW.status = 'approved' THEN
    event_action := 'report.approved';
  ELSIF NEW.status = 'rejected' THEN
    event_action := 'report.rejected';
  ELSE
    event_action := 'report.updated';
  END IF;

  INSERT INTO public.audit_events (
    tenant_id, actor_user_id, action, resource_type, resource_id,
    request_id, outcome, metadata
  ) VALUES (
    NEW.tenant_id,
    nullif(current_setting('app.user_id', true), '')::uuid,
    event_action,
    'assessment_report',
    NEW.id,
    nullif(current_setting('app.request_id', true), ''),
    'success',
    jsonb_build_object(
      'engagement_id', NEW.engagement_id,
      'report_version', NEW.report_version,
      'status', NEW.status,
      'generated_by', NEW.generated_by,
      'approved_by', NEW.approved_by,
      'rejected_by', NEW.rejected_by
    )
  );
  RETURN NEW;
END
$fn$;

DROP TRIGGER IF EXISTS assessment_reports_guard_write ON assessment_reports;
DROP TRIGGER IF EXISTS assessment_reports_audit_write ON assessment_reports;
CREATE TRIGGER assessment_reports_guard_write
  BEFORE INSERT OR UPDATE ON assessment_reports
  FOR EACH ROW EXECUTE FUNCTION guard_assessment_report_write();
CREATE TRIGGER assessment_reports_audit_write
  AFTER INSERT OR UPDATE ON assessment_reports
  FOR EACH ROW EXECUTE FUNCTION audit_assessment_report_write();

COMMENT ON COLUMN assessment_reports.rejection_reason IS
  'Required, bounded explanation for a rejected report; retained with the immutable audit history.';
COMMENT ON FUNCTION guard_assessment_report_write() IS
  'Enforces tenant context, report author permissions, allowed lifecycle transitions, reviewer assignment, and separation of duties.';
COMMENT ON FUNCTION audit_assessment_report_write() IS
  'Appends report draft, submission, approval, and rejection events to the append-only audit log.';

COMMIT;
