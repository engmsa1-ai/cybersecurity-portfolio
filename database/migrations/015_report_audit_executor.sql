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
GRANT SELECT ON public.assessment_reports, public.memberships, public.app_users
  TO report_audit_executor;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.audit_events FROM assessment_api_runtime;
REVOKE UPDATE, DELETE, TRUNCATE ON public.audit_events FROM report_audit_executor;
GRANT INSERT ON public.audit_events TO report_audit_executor;
GRANT USAGE, SELECT ON SEQUENCE public.audit_events_id_seq TO report_audit_executor;

CREATE OR REPLACE FUNCTION public.app_record_report_audit(
  p_report_id uuid,
  p_action text
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
DECLARE
  context_tenant_id uuid;
  context_actor_id uuid;
BEGIN
  context_tenant_id := nullif(current_setting('app.tenant_id', true), '')::uuid;
  context_actor_id := nullif(current_setting('app.user_id', true), '')::uuid;

  IF context_tenant_id IS NULL
     OR context_actor_id IS NULL
     OR p_report_id IS NULL
     OR p_action IS NULL
     OR p_action NOT IN (
       'report.created',
       'report.submitted',
       'report.approved',
       'report.rejected',
       'report.pdf_generated'
     ) THEN
    RAISE EXCEPTION 'invalid report audit context or action'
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
    RAISE EXCEPTION 'active tenant membership required for report audit'
      USING ERRCODE = '42501';
  END IF;

  IF NOT EXISTS (
    SELECT 1
      FROM public.assessment_reports report
     WHERE report.id = p_report_id
       AND report.tenant_id = context_tenant_id
  ) THEN
    RAISE EXCEPTION 'report does not belong to the active tenant'
      USING ERRCODE = '42501';
  END IF;

  INSERT INTO public.audit_events (
    tenant_id,
    actor_user_id,
    action,
    resource_type,
    resource_id,
    request_id,
    outcome
  )
  VALUES (
    context_tenant_id,
    context_actor_id,
    p_action,
    'report',
    p_report_id,
    nullif(current_setting('app.request_id', true), ''),
    'success'
  );
END
$function$;

ALTER FUNCTION public.app_record_report_audit(uuid, text)
  OWNER TO report_audit_executor;
REVOKE ALL ON FUNCTION public.app_record_report_audit(uuid, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.app_record_report_audit(uuid, text)
  TO assessment_api_runtime;

COMMIT;
