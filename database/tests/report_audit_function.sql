-- Exercise the report audit executor through the same restricted runtime role
-- used by the Rust API. The audit row must share the caller's transaction.
BEGIN;

DO $fixture$
DECLARE
  fixture_tenant uuid := gen_random_uuid();
  fixture_user uuid := gen_random_uuid();
  fixture_engagement uuid := gen_random_uuid();
  fixture_report uuid := gen_random_uuid();
BEGIN
  INSERT INTO tenants (id, slug, display_name)
  VALUES (fixture_tenant, 'report-audit-ci-' || fixture_tenant::text, 'Report audit CI fixture');

  INSERT INTO app_users (id, oidc_issuer, oidc_subject, status)
  VALUES (fixture_user, 'https://ci.example.invalid/issuer',
          'report-audit-' || fixture_user::text, 'active');

  INSERT INTO memberships (tenant_id, user_id, role, status)
  VALUES (fixture_tenant, fixture_user, 'tenant_administrator', 'active');

  INSERT INTO engagements (id, tenant_id, name, created_by)
  VALUES (fixture_engagement, fixture_tenant, 'Report audit CI engagement', fixture_user);

  INSERT INTO assessment_reports (
    id, tenant_id, engagement_id, report_version, status, generated_by
  )
  VALUES (
    fixture_report, fixture_tenant, fixture_engagement, 1, 'draft', fixture_user
  );

  PERFORM set_config('test.report_audit_tenant', fixture_tenant::text, true);
  PERFORM set_config('test.report_audit_user', fixture_user::text, true);
  PERFORM set_config('test.report_audit_report', fixture_report::text, true);
END
$fixture$;

SAVEPOINT before_report_audit;

SET LOCAL ROLE assessment_api_runtime;
SELECT set_config('app.tenant_id', current_setting('test.report_audit_tenant'), true);
SELECT set_config('app.user_id', current_setting('test.report_audit_user'), true);
SELECT set_config('app.request_id', 'report-audit-ci-request', true);

DO $runtime$
DECLARE
  fixture_report uuid := current_setting('test.report_audit_report')::uuid;
BEGIN
  IF has_table_privilege(current_user, 'public.audit_events', 'INSERT') THEN
    RAISE EXCEPTION 'API runtime must not receive direct audit_events INSERT';
  END IF;

  PERFORM public.app_record_report_audit(fixture_report, 'report.submitted');
  PERFORM public.app_record_report_audit(fixture_report, 'report.pdf_generated');

  BEGIN
    PERFORM public.app_record_report_audit(fixture_report, 'report.deleted');
    RAISE EXCEPTION 'unsupported report audit action unexpectedly succeeded';
  EXCEPTION
    WHEN insufficient_privilege THEN
      NULL;
  END;

  BEGIN
    PERFORM public.app_record_report_audit(gen_random_uuid(), 'report.approved');
    RAISE EXCEPTION 'cross-tenant or unknown report audit unexpectedly succeeded';
  EXCEPTION
    WHEN insufficient_privilege THEN
      NULL;
  END;
END
$runtime$;

RESET ROLE;

DO $verify$
DECLARE
  fixture_report uuid := current_setting('test.report_audit_report')::uuid;
  fixture_tenant uuid := current_setting('test.report_audit_tenant')::uuid;
BEGIN
  IF (
    SELECT count(*) FROM audit_events
     WHERE tenant_id = fixture_tenant
       AND resource_id = fixture_report
       AND action = 'report.submitted'
       AND resource_type = 'report'
       AND request_id = 'report-audit-ci-request'
       AND outcome = 'success'
  ) <> 1 THEN
    RAISE EXCEPTION 'restricted report audit function did not append the expected event';
  END IF;

  IF (
    SELECT count(*) FROM audit_events
     WHERE tenant_id = fixture_tenant
       AND resource_id = fixture_report
       AND action = 'report.pdf_generated'
       AND resource_type = 'report'
       AND request_id = 'report-audit-ci-request'
       AND outcome = 'success'
  ) <> 1 THEN
    RAISE EXCEPTION 'restricted report audit function did not append the PDF export event';
  END IF;
END
$verify$;

-- A route-level transaction rollback must also remove its audit event.
ROLLBACK TO SAVEPOINT before_report_audit;

DO $rollback_check$
DECLARE
  fixture_report uuid := current_setting('test.report_audit_report')::uuid;
  fixture_tenant uuid := current_setting('test.report_audit_tenant')::uuid;
BEGIN
  IF EXISTS (
    SELECT 1 FROM audit_events
     WHERE tenant_id = fixture_tenant
       AND resource_id = fixture_report
       AND action = 'report.submitted'
  ) THEN
    RAISE EXCEPTION 'report audit event survived transaction rollback';
  END IF;
END
$rollback_check$;

ROLLBACK;
