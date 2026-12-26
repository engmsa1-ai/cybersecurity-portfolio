-- Report workflow authorization, reviewer separation of duties, and audit coverage.
BEGIN;

ALTER TABLE assessment_reports
  DROP CONSTRAINT IF EXISTS assessment_reports_status_check;
ALTER TABLE assessment_reports
  ADD CONSTRAINT assessment_reports_status_check
  CHECK (status IN ('draft','in_review','approved','rejected','published','withdrawn'));

ALTER TABLE assessment_reports
  ADD COLUMN IF NOT EXISTS rejected_by uuid REFERENCES app_users(id),
  ADD COLUMN IF NOT EXISTS rejected_at timestamptz,
  ADD COLUMN IF NOT EXISTS rejection_reason text;

ALTER TABLE assessment_reports
  ADD CONSTRAINT assessment_report_rejection_metadata_consistent
  CHECK (
    (status = 'rejected' AND rejected_by IS NOT NULL AND rejected_at IS NOT NULL
      AND rejection_reason IS NOT NULL AND length(trim(rejection_reason)) BETWEEN 5 AND 2000)
    OR
    (status <> 'rejected' AND rejected_by IS NULL AND rejected_at IS NULL AND rejection_reason IS NULL)
  );

DROP POLICY IF EXISTS engagement_assignment_isolation ON assessment_reports;
DROP POLICY IF EXISTS assessment_reports_read_assigned ON assessment_reports;
DROP POLICY IF EXISTS assessment_reports_insert_assigned ON assessment_reports;
DROP POLICY IF EXISTS assessment_reports_update_assigned ON assessment_reports;

CREATE POLICY assessment_reports_read_assigned ON assessment_reports
  FOR SELECT
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, engagement_id)
    AND EXISTS (
      SELECT 1 FROM memberships m
       WHERE m.tenant_id = assessment_reports.tenant_id
         AND m.user_id = nullif(current_setting('app.user_id', true), '')::uuid
         AND m.status = 'active'
         AND (m.role <> 'client_viewer' OR assessment_reports.status = 'published')
    )
  );

CREATE POLICY assessment_reports_insert_assigned ON assessment_reports
  FOR INSERT
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, engagement_id)
  );

CREATE POLICY assessment_reports_update_assigned ON assessment_reports
  FOR UPDATE
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, engagement_id)
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, engagement_id)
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
BEGIN
  IF EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=current_user AND rolsuper) THEN
    RETURN NEW;
  END IF;

  actor_id := nullif(current_setting('app.user_id', true), '')::uuid;
  IF actor_id IS NULL
     OR NEW.tenant_id IS DISTINCT FROM nullif(current_setting('app.tenant_id', true), '')::uuid
     OR NOT COALESCE(app_can_access_engagement(NEW.tenant_id, NEW.engagement_id), false) THEN
    RAISE EXCEPTION 'report tenant or engagement context is invalid' USING ERRCODE = '42501';
  END IF;

  SELECT m.id,m.role INTO actor_membership_id,actor_role
    FROM public.memberships m
    JOIN public.app_users u ON u.id=m.user_id
   WHERE m.tenant_id=NEW.tenant_id AND m.user_id=actor_id
     AND m.status='active' AND u.status='active'
   LIMIT 1;
  IF actor_membership_id IS NULL THEN
    RAISE EXCEPTION 'active tenant membership is required' USING ERRCODE = '42501';
  END IF;

  IF TG_OP='INSERT' THEN
    IF actor_role NOT IN ('tenant_administrator','engagement_manager','assessor')
       OR NEW.generated_by IS DISTINCT FROM actor_id
       OR NEW.status <> 'draft'
       OR NEW.approved_by IS NOT NULL OR NEW.approved_at IS NOT NULL
       OR NEW.rejected_by IS NOT NULL OR NEW.rejected_at IS NOT NULL
       OR NEW.rejection_reason IS NOT NULL
       OR NOT EXISTS (
         SELECT 1 FROM public.engagements e
          WHERE e.tenant_id=NEW.tenant_id AND e.id=NEW.engagement_id
            AND e.status IN ('active','in_review','completed')
       )
       OR (actor_role <> 'tenant_administrator' AND NOT EXISTS (
         SELECT 1 FROM public.engagement_assignments ea
          WHERE ea.tenant_id=NEW.tenant_id AND ea.engagement_id=NEW.engagement_id
            AND ea.membership_id=actor_membership_id
            AND ea.assignment_role IN ('engagement_manager','assessor') AND ea.status='active'
       )) THEN
      RAISE EXCEPTION 'caller cannot create this report draft' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
  END IF;

  IF NEW.id IS DISTINCT FROM OLD.id
     OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.engagement_id IS DISTINCT FROM OLD.engagement_id
     OR NEW.report_version IS DISTINCT FROM OLD.report_version
     OR NEW.generated_by IS DISTINCT FROM OLD.generated_by
     OR NEW.generated_at IS DISTINCT FROM OLD.generated_at
     OR NEW.created_at IS DISTINCT FROM OLD.created_at
     OR NEW.storage_object_key IS DISTINCT FROM OLD.storage_object_key
     OR NEW.artifact_sha256 IS DISTINCT FROM OLD.artifact_sha256
     OR NEW.artifact_size IS DISTINCT FROM OLD.artifact_size
     OR NEW.artifact_media_type IS DISTINCT FROM OLD.artifact_media_type
     OR NEW.artifact_stored_at IS DISTINCT FROM OLD.artifact_stored_at
     OR NEW.published_at IS DISTINCT FROM OLD.published_at
     OR NEW.published_by IS DISTINCT FROM OLD.published_by THEN
    RAISE EXCEPTION 'report identity and artifact provenance are immutable through workflow API' USING ERRCODE = '23514';
  END IF;

  IF OLD.status='draft' AND NEW.status='in_review' THEN
    IF actor_role NOT IN ('tenant_administrator','engagement_manager')
       OR NEW.approved_by IS DISTINCT FROM OLD.approved_by
       OR NEW.approved_at IS DISTINCT FROM OLD.approved_at
       OR NEW.rejected_by IS DISTINCT FROM OLD.rejected_by
       OR NEW.rejected_at IS DISTINCT FROM OLD.rejected_at
       OR NEW.rejection_reason IS DISTINCT FROM OLD.rejection_reason THEN
      RAISE EXCEPTION 'only tenant administrators or engagement managers may submit draft reports' USING ERRCODE = '42501';
    END IF;
  ELSIF OLD.status='in_review' AND NEW.status IN ('approved','rejected') THEN
    IF actor_role NOT IN ('tenant_administrator','reviewer')
       OR OLD.generated_by IS NULL OR OLD.generated_by=actor_id
       OR (actor_role='reviewer' AND NOT EXISTS (
         SELECT 1 FROM public.engagement_assignments ea
          WHERE ea.tenant_id=NEW.tenant_id AND ea.engagement_id=NEW.engagement_id
            AND ea.membership_id=actor_membership_id
            AND ea.assignment_role='reviewer' AND ea.status='active'
       )) THEN
      RAISE EXCEPTION 'a separately assigned reviewer or tenant administrator must decide the report' USING ERRCODE = '42501';
    END IF;
    IF NEW.status='approved' THEN
      IF NEW.approved_by IS DISTINCT FROM actor_id OR NEW.approved_at IS NULL
         OR NEW.rejected_by IS NOT NULL OR NEW.rejected_at IS NOT NULL OR NEW.rejection_reason IS NOT NULL THEN
        RAISE EXCEPTION 'approval metadata must identify the reviewing actor' USING ERRCODE = '23514';
      END IF;
    ELSE
      IF NEW.rejected_by IS DISTINCT FROM actor_id OR NEW.rejected_at IS NULL
         OR NEW.rejection_reason IS NULL OR length(trim(NEW.rejection_reason)) NOT BETWEEN 5 AND 2000
         OR NEW.approved_by IS DISTINCT FROM OLD.approved_by
         OR NEW.approved_at IS DISTINCT FROM OLD.approved_at THEN
        RAISE EXCEPTION 'rejection metadata and reason are required' USING ERRCODE = '23514';
      END IF;
    END IF;
  ELSE
    RAISE EXCEPTION 'unsupported report state transition; publication remains disabled' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END
$fn$;

CREATE OR REPLACE FUNCTION audit_assessment_report_change()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE event_action text;
BEGIN
  IF TG_OP='INSERT' THEN
    event_action := 'report.draft_created';
  ELSIF NEW.status='in_review' THEN
    event_action := 'report.submitted';
  ELSIF NEW.status='approved' THEN
    event_action := 'report.approved';
  ELSE
    event_action := 'report.rejected';
  END IF;

  INSERT INTO public.audit_events (
    tenant_id, actor_user_id, action, resource_type, resource_id,
    request_id, outcome, metadata
  ) VALUES (
    NEW.tenant_id, nullif(current_setting('app.user_id', true), '')::uuid,
    event_action, 'assessment_report', NEW.id,
    nullif(current_setting('app.request_id', true), ''), 'success',
    jsonb_build_object('engagement_id',NEW.engagement_id,'report_version',NEW.report_version,
      'status',NEW.status,'previous_status',CASE WHEN TG_OP='UPDATE' THEN OLD.status ELSE NULL END,
      'rejection_reason',CASE WHEN NEW.status='rejected' THEN NEW.rejection_reason ELSE NULL END)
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
  FOR EACH ROW EXECUTE FUNCTION audit_assessment_report_change();

DROP POLICY IF EXISTS tenant_isolation ON audit_events;
DROP POLICY IF EXISTS audit_events_read_admin_reviewer ON audit_events;
CREATE POLICY audit_events_read_admin_reviewer ON audit_events
  FOR SELECT
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND EXISTS (
      SELECT 1 FROM memberships m
       WHERE m.tenant_id=audit_events.tenant_id
         AND m.user_id=nullif(current_setting('app.user_id', true), '')::uuid
         AND m.status='active'
         AND (m.role IN ('tenant_administrator','reviewer')
              OR audit_events.actor_user_id = m.user_id)
    )
  );

CREATE POLICY audit_events_insert_current_actor ON audit_events
  FOR INSERT
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND actor_user_id = nullif(current_setting('app.user_id', true), '')::uuid
  );

COMMENT ON FUNCTION guard_assessment_report_write() IS
  'Enforces report lifecycle transitions, tenant assignment, author/reviewer separation of duties, and publication fail-closed behavior.';
COMMENT ON FUNCTION audit_assessment_report_change() IS
  'Appends immutable audit events for report draft creation, submission, approval, and rejection.';

COMMIT;
