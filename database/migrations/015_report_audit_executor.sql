-- Route-level report audit writes use a narrowly scoped SECURITY DEFINER function.
-- The API runtime may append report events but never receives direct audit table INSERT.
BEGIN;

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'report_audit_executor') THEN
    CREATE ROLE report_audit_executor
      NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOINHERIT NOBYPASSRLS;
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_roles
     WHERE rolname = 'report_audit_executor'
       AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole
         OR rolreplication OR rolinherit OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION 'report audit executor must remain a restricted NOLOGIN role';
  END IF;
END
$roles$;

GRANT USAGE ON SCHEMA public TO report_audit_executor, assessment_api_runtime;
GRANT EXECUTE ON FUNCTION public.app_can_access_engagement(uuid, uuid)
  TO report_audit_executor;
GRANT SELECT ON public.assessment_reports, public.memberships, public.app_users,
  public.engagements, public.findings, public.evidence_references
  TO report_audit_executor;
GRANT EXECUTE ON FUNCTION public.app_can_access_engagement(uuid, uuid)
  TO report_audit_executor;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.audit_events FROM assessment_api_runtime;
REVOKE UPDATE, DELETE, TRUNCATE ON public.audit_events FROM report_audit_executor;
GRANT INSERT ON public.audit_events TO report_audit_executor;
GRANT USAGE, SELECT ON SEQUENCE public.audit_events_id_seq TO report_audit_executor;

CREATE OR REPLACE FUNCTION public.app_record_audit_event(
  p_action text,
  p_resource_type text,
  p_resource_id uuid,
  p_metadata jsonb DEFAULT NULL
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
DECLARE
  context_tenant_id uuid;
  context_actor_id uuid;
  resource_exists boolean := false;
BEGIN
  context_tenant_id := nullif(current_setting('app.tenant_id', true), '')::uuid;
  context_actor_id := nullif(current_setting('app.user_id', true), '')::uuid;

  IF context_tenant_id IS NULL
     OR context_actor_id IS NULL
     OR p_resource_id IS NULL
     OR NOT (
       (p_resource_type = 'report' AND p_action IN (
         'report.created', 'report.submitted', 'report.approved',
         'report.rejected', 'report.pdf_generated'
       ))
       OR (p_resource_type = 'engagement' AND p_action IN (
         'engagement.created', 'engagement.status_changed'
       ))
       OR (p_resource_type = 'finding' AND p_action IN (
         'finding.created', 'finding.updated'
       ))
       OR (p_resource_type = 'evidence_reference' AND p_action IN (
         'evidence.metadata_registered'
       ))
     ) THEN
    RAISE EXCEPTION 'invalid audit context, resource, or action'
      USING ERRCODE = '42501';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM public.memberships membership
      JOIN public.app_users app_user ON app_user.id = membership.user_id
     WHERE membership.tenant_id = context_tenant_id
       AND membership.user_id = context_actor_id
       AND membership.status = 'active'
       AND app_user.status = 'active'
  ) THEN
    RAISE EXCEPTION 'active tenant membership required for audit event'
      USING ERRCODE = '42501';
  END IF;

  IF p_resource_type = 'report' THEN
    SELECT EXISTS (
      SELECT 1 FROM public.assessment_reports resource
       WHERE resource.id = p_resource_id AND resource.tenant_id = context_tenant_id
    ) INTO resource_exists;
  ELSIF p_resource_type = 'engagement' THEN
    SELECT EXISTS (
      SELECT 1 FROM public.engagements resource
       WHERE resource.id = p_resource_id AND resource.tenant_id = context_tenant_id
    ) INTO resource_exists;
  ELSIF p_resource_type = 'finding' THEN
    SELECT EXISTS (
      SELECT 1 FROM public.findings resource
       WHERE resource.id = p_resource_id AND resource.tenant_id = context_tenant_id
    ) INTO resource_exists;
  ELSIF p_resource_type = 'evidence_reference' THEN
    SELECT EXISTS (
      SELECT 1 FROM public.evidence_references resource
       WHERE resource.id = p_resource_id AND resource.tenant_id = context_tenant_id
    ) INTO resource_exists;
  END IF;

  IF NOT resource_exists THEN
    RAISE EXCEPTION 'audit resource does not belong to the active tenant'
      USING ERRCODE = '42501';
  END IF;

  INSERT INTO public.audit_events (
    tenant_id, actor_user_id, action, resource_type, resource_id,
    request_id, outcome, metadata
  )
  VALUES (
    context_tenant_id, context_actor_id, p_action, p_resource_type, p_resource_id,
    nullif(current_setting('app.request_id', true), ''), 'success', p_metadata
  );
END
$function$;

ALTER FUNCTION public.app_record_audit_event(text, text, uuid, jsonb)
  OWNER TO report_audit_executor;
REVOKE ALL ON FUNCTION public.app_record_audit_event(text, text, uuid, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.app_record_audit_event(text, text, uuid, jsonb)
  TO assessment_api_runtime;

CREATE OR REPLACE FUNCTION public.app_record_report_audit(
  p_report_id uuid,
  p_action text
)
RETURNS void
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
  SELECT public.app_record_audit_event(p_action, 'report', p_report_id, NULL)
$function$;

ALTER FUNCTION public.app_record_report_audit(uuid, text)
  OWNER TO report_audit_executor;
REVOKE ALL ON FUNCTION public.app_record_report_audit(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.app_record_report_audit(uuid, text)
  TO assessment_api_runtime;

COMMIT;
