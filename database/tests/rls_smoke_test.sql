-- Disposable CI database only. Run as postgres/superuser after applying migration.
\set ON_ERROR_STOP on

CREATE ROLE app_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT assessment_api_runtime TO app_runtime;
CREATE ROLE audit_mutator_test NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO audit_mutator_test;
GRANT SELECT, UPDATE, DELETE ON audit_events TO audit_mutator_test;

DO $runtime_privilege_check$
BEGIN
  IF has_table_privilege('app_runtime', 'memberships', 'INSERT')
     OR has_table_privilege('app_runtime', 'memberships', 'UPDATE')
     OR has_table_privilege('app_runtime', 'memberships', 'DELETE')
     OR has_table_privilege('app_runtime', 'memberships', 'TRUNCATE') THEN
    RAISE EXCEPTION 'API runtime must not mutate tenant memberships without an admin-only workflow';
  END IF;
  IF has_table_privilege('app_runtime', 'audit_events', 'UPDATE')
     OR has_table_privilege('app_runtime', 'audit_events', 'DELETE')
     OR has_table_privilege('app_runtime', 'audit_events', 'TRUNCATE') THEN
    RAISE EXCEPTION 'API runtime has forbidden audit-event mutation privileges';
  END IF;
  IF has_table_privilege('app_runtime', 'evidence_references', 'UPDATE')
     OR has_table_privilege('app_runtime', 'evidence_references', 'DELETE') THEN
    RAISE EXCEPTION 'API runtime has forbidden evidence lifecycle privileges';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
     WHERE tgrelid = 'engagements'::regclass
       AND tgname = 'engagements_validate_creator'
       AND NOT tgisinternal
  ) THEN
    RAISE EXCEPTION 'engagement creator validation trigger is missing';
  END IF;
  IF NOT has_function_privilege('app_runtime', 'app_is_engagement_creator(uuid, uuid)', 'EXECUTE') THEN
    RAISE EXCEPTION 'API runtime lacks execute privilege on creator visibility helper';
  END IF;
END
$runtime_privilege_check$;

-- SECURITY DEFINER hardening: only the intended helpers may elevate privileges.
-- Every definer function must pin a safe search_path, avoid PUBLIC execution,
-- and remain owned by a migration/administrative role rather than the API runtime.
DO $security_definer_hardening$
DECLARE
  runtime_oid oid;
  executor_oid oid;
  definer_count integer;
BEGIN
  SELECT oid INTO runtime_oid
    FROM pg_catalog.pg_roles
   WHERE rolname = 'assessment_api_runtime';

  IF runtime_oid IS NULL THEN
    RAISE EXCEPTION 'assessment_api_runtime role is missing';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
     WHERE oid = runtime_oid
       AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole
            OR rolreplication OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION 'assessment_api_runtime has unsafe role attributes';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_class c
     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public'
       AND c.relkind IN ('r','p')
       AND c.relowner = runtime_oid
  ) THEN
    RAISE EXCEPTION 'assessment_api_runtime owns application tables';
  END IF;

  SELECT oid INTO executor_oid
    FROM pg_catalog.pg_roles
   WHERE rolname = 'assessment_membership_executor';

  IF executor_oid IS NULL OR EXISTS (
    SELECT 1 FROM pg_catalog.pg_roles
     WHERE oid = executor_oid
       AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole
            OR rolreplication OR rolbypassrls)
  ) THEN
    RAISE EXCEPTION 'membership executor role is missing or unsafe';
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_catalog.pg_class c
     JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname = 'public'
       AND c.relkind IN ('r','p')
       AND c.relowner = executor_oid
  ) THEN
    RAISE EXCEPTION 'membership executor must not own application tables';
  END IF;

  SELECT count(*) INTO definer_count
    FROM pg_catalog.pg_proc p
    JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
   WHERE p.prosecdef
     AND (
       (n.nspname = 'public' AND p.proname IN (
         'app_can_access_engagement',
         'app_can_manage_engagement',
         'app_is_engagement_creator',
         'assign_engagement_creator_manager'
       ))
       OR
       (n.nspname = 'membership_private' AND p.proname IN (
         'app_create_tenant_membership',
         'app_update_tenant_membership'
       ))
     );

  IF definer_count <> 6 THEN
    RAISE EXCEPTION 'expected six reviewed SECURITY DEFINER functions, found %', definer_count;
  END IF;

  IF EXISTS (
    SELECT 1
      FROM pg_catalog.pg_proc p
      JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
     WHERE p.prosecdef
       AND (
         (n.nspname = 'public' AND p.proname IN (
           'app_can_access_engagement',
           'app_can_manage_engagement',
           'app_is_engagement_creator',
           'assign_engagement_creator_manager'
         ))
         OR
         (n.nspname = 'membership_private' AND p.proname IN (
           'app_create_tenant_membership',
           'app_update_tenant_membership'
         ))
       )
       AND (
         p.proowner = runtime_oid
         OR (n.nspname = 'membership_private' AND p.proowner <> executor_oid)
         OR NOT (COALESCE(p.proconfig, ARRAY[]::text[])
                 @> ARRAY['search_path=pg_catalog, public']::text[])
         OR EXISTS (
           SELECT 1
             FROM pg_catalog.aclexplode(
               COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))
             ) acl
            WHERE acl.grantee = 0
              AND acl.privilege_type = 'EXECUTE'
         )
     )
  ) THEN
    RAISE EXCEPTION 'SECURITY DEFINER ownership, search_path, or PUBLIC EXECUTE policy is unsafe';
  END IF;

  IF NOT has_function_privilege('app_runtime', 'public.app_can_access_engagement(uuid, uuid)', 'EXECUTE')
     OR NOT has_function_privilege('app_runtime', 'public.app_can_manage_engagement(uuid, uuid)', 'EXECUTE')
     OR NOT has_function_privilege('app_runtime', 'public.app_is_engagement_creator(uuid, uuid)', 'EXECUTE')
     OR NOT has_function_privilege('app_runtime', 'membership_private.app_create_tenant_membership(uuid, uuid, text)', 'EXECUTE')
     OR NOT has_function_privilege('app_runtime', 'membership_private.app_update_tenant_membership(uuid, uuid, text, text)', 'EXECUTE') THEN
    RAISE EXCEPTION 'API runtime is missing an explicitly required authorization helper';
  END IF;
END
$security_definer_hardening$;


INSERT INTO tenants (id, slug, display_name) VALUES
 ('11111111-1111-4111-8111-111111111111','rls-tenant-a','RLS Tenant A'),
 ('22222222-2222-4222-8222-222222222222','rls-tenant-b','RLS Tenant B');

INSERT INTO app_users (id, oidc_issuer, oidc_subject, email, display_name) VALUES
 ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','https://issuer.example.test/','subject-a','a@example.test','Test A'),
 ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb','https://issuer.example.test/','subject-b','b@example.test','Test B'),
 ('cccccccc-cccc-4ccc-8ccc-cccccccccccc','https://issuer.example.test/','subject-c','c@example.test','Test C'),
 ('dddddddd-dddd-4ddd-8ddd-dddddddddddd','https://issuer.example.test/','subject-d','d@example.test','Test D'),
 ('ffffffff-ffff-4fff-8fff-ffffffffffff','https://issuer.example.test/','subject-f','f@example.test','Test F'),
 ('99999999-9999-4999-8999-999999999998','https://issuer.example.test/','subject-viewer','viewer@example.test','Test Client Viewer');

INSERT INTO memberships (tenant_id, user_id, role, status) VALUES
 ('11111111-1111-4111-8111-111111111111','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','tenant_administrator','active'),
 ('22222222-2222-4222-8222-222222222222','bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb','tenant_administrator','active');

INSERT INTO memberships (id, tenant_id, user_id, role, status) VALUES
 ('33333333-3333-4333-8333-333333333333','11111111-1111-4111-8111-111111111111',
  'cccccccc-cccc-4ccc-8ccc-cccccccccccc','assessor','active'),
 ('44444444-4444-4444-8444-444444444444','11111111-1111-4111-8111-111111111111',
  'dddddddd-dddd-4ddd-8ddd-dddddddddddd','engagement_manager','active');
INSERT INTO memberships (id, tenant_id, user_id, role, status) VALUES
 ('66666666-6666-4666-8666-666666666667','11111111-1111-4111-8111-111111111111',
  '99999999-9999-4999-8999-999999999998','client_viewer','active');

INSERT INTO engagements (id, tenant_id, name, created_by) VALUES
 ('aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa','11111111-1111-4111-8111-111111111111','Tenant A engagement','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'),
 ('bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb','22222222-2222-4222-8222-222222222222','Tenant B engagement','bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'),
 ('dddddddd-4444-4444-8444-dddddddddddd','11111111-1111-4111-8111-111111111111','Tenant A restricted engagement','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa');

INSERT INTO engagement_assignments (tenant_id, engagement_id, membership_id, assignment_role, assigned_by_membership_id)
VALUES ('11111111-1111-4111-8111-111111111111','aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',
        '33333333-3333-4333-8333-333333333333','assessor',
        (SELECT id FROM memberships WHERE tenant_id='11111111-1111-4111-8111-111111111111'
          AND user_id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'));
INSERT INTO engagement_assignments (tenant_id, engagement_id, membership_id, assignment_role, assigned_by_membership_id)
VALUES ('11111111-1111-4111-8111-111111111111','aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',
        '66666666-6666-4666-8666-666666666667','client_viewer',
        (SELECT id FROM memberships WHERE tenant_id='11111111-1111-4111-8111-111111111111'
          AND user_id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'));




-- A separately assigned reviewer is required for a review decision.
INSERT INTO app_users (id, oidc_issuer, oidc_subject, email, display_name) VALUES
 ('eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee','https://issuer.example.test/','subject-e','e@example.test','Test Reviewer');
INSERT INTO memberships (id, tenant_id, user_id, role, status) VALUES
 ('55555555-5555-4555-8555-555555555555','11111111-1111-4111-8111-111111111111',
  'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee','reviewer','active');
INSERT INTO engagement_assignments (tenant_id, engagement_id, membership_id, assignment_role, assigned_by_membership_id)
VALUES ('11111111-1111-4111-8111-111111111111','aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',
        '55555555-5555-4555-8555-555555555555','reviewer',
        (SELECT id FROM memberships WHERE tenant_id='11111111-1111-4111-8111-111111111111'
          AND user_id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'));
INSERT INTO control_definitions (id, framework, framework_version, control_code, title, description)
VALUES ('99999999-9999-4999-8999-999999999999','GL-CI','1.0','AC-01','Access control review','Synthetic CI control definition');

INSERT INTO evidence_references (tenant_id, engagement_id, evidence_type, storage_object_key, original_filename, media_type, byte_size)
VALUES ('11111111-1111-4111-8111-111111111111','aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',
        'other','quarantine/11111111-1111-4111-8111-111111111111/ci-evidence-a','synthetic.txt','text/plain',12);

INSERT INTO assessment_reports (id, tenant_id, engagement_id, report_version, status, generated_by, generated_at)
VALUES ('cccccccc-3333-4333-8333-cccccccccccc','11111111-1111-4111-8111-111111111111',
        'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',1,'approved',
        'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',now());

INSERT INTO assessment_reports (id, tenant_id, engagement_id, report_version, status, generated_by, generated_at)
VALUES ('bbbbbbbb-3333-4333-8333-bbbbbbbbbbbb','22222222-2222-4222-8222-222222222222',
        'bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb',1,'approved',
        'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',now());

INSERT INTO assessment_reports
  (id,tenant_id,engagement_id,report_version,status,storage_object_key,generated_by,
   approved_by,generated_at,approved_at,artifact_sha256,artifact_size,
   artifact_media_type,artifact_stored_at,published_at,published_by)
VALUES
 ('dddddddd-3333-4333-8333-dddddddddddd','11111111-1111-4111-8111-111111111111',
  'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',4,'published',
  'reports/11111111-1111-4111-8111-111111111111/ci-published-report-v2.pdf',
  'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
  now(),now(),repeat('a',64),128,'application/pdf',now(),now(),
  'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee');

-- Artifact metadata CHECK constraints reject malformed provenance even for
-- privileged fixture writers; runtime workflow writes are separately guarded.
DO $report_artifact_metadata_constraints$
DECLARE
  v_rejected boolean;
BEGIN
  v_rejected := false;
  BEGIN
    INSERT INTO assessment_reports
      (tenant_id,engagement_id,report_version,status,generated_by,generated_at,artifact_sha256)
    VALUES
      ('11111111-1111-4111-8111-111111111111',
       'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',90,'draft',
       'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',now(),repeat('A',64));
  EXCEPTION WHEN check_violation THEN
    v_rejected := true;
  END;
  IF NOT v_rejected THEN
    RAISE EXCEPTION 'uppercase/noncanonical SHA-256 digest was accepted';
  END IF;

  v_rejected := false;
  BEGIN
    INSERT INTO assessment_reports
      (tenant_id,engagement_id,report_version,status,generated_by,generated_at,artifact_size)
    VALUES
      ('11111111-1111-4111-8111-111111111111',
       'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',91,'draft',
       'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',now(),0);
  EXCEPTION WHEN check_violation THEN
    v_rejected := true;
  END;
  IF NOT v_rejected THEN
    RAISE EXCEPTION 'zero-byte report artifact was accepted';
  END IF;

  v_rejected := false;
  BEGIN
    INSERT INTO assessment_reports
      (tenant_id,engagement_id,report_version,status,generated_by,generated_at,artifact_media_type)
    VALUES
      ('11111111-1111-4111-8111-111111111111',
       'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',92,'draft',
       'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',now(),'application/octet-stream');
  EXCEPTION WHEN check_violation THEN
    v_rejected := true;
  END;
  IF NOT v_rejected THEN
    RAISE EXCEPTION 'non-PDF report artifact media type was accepted';
  END IF;

  v_rejected := false;
  BEGIN
    INSERT INTO assessment_reports
      (tenant_id,engagement_id,report_version,status,generated_by,generated_at)
    VALUES
      ('11111111-1111-4111-8111-111111111111',
       'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',93,'published',
       'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',now());
  EXCEPTION WHEN check_violation THEN
    v_rejected := true;
  END;
  IF NOT v_rejected THEN
    RAISE EXCEPTION 'published report without complete artifact provenance was accepted';
  END IF;
END
$report_artifact_metadata_constraints$;

-- Fail-closed tenant context and transaction-local pool isolation.
-- A connection without a verified tenant context must see no tenant-owned rows.
SET ROLE app_runtime;
BEGIN;
DO $missing_tenant_context$
BEGIN
  IF nullif(current_setting('app.tenant_id', true), '') IS NOT NULL THEN
    RAISE EXCEPTION 'test requires an unset tenant context';
  END IF;
  IF EXISTS (SELECT 1 FROM engagements)
     OR EXISTS (SELECT 1 FROM evidence_references)
     OR EXISTS (SELECT 1 FROM findings)
     OR EXISTS (SELECT 1 FROM assessment_reports)
     OR EXISTS (SELECT 1 FROM audit_events) THEN
    RAISE EXCEPTION 'tenant-owned rows are visible without tenant context';
  END IF;
END
$missing_tenant_context$;
ROLLBACK;

-- SET LOCAL semantics must clear tenant identity when the transaction ends,
-- even when the same pooled connection is reused for a later transaction.
BEGIN;
SELECT set_config('app.user_id','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $scoped_context$
BEGIN
  IF (SELECT count(*) FROM engagements) <> 2 THEN
    RAISE EXCEPTION 'authorized tenant context did not expose the expected tenant rows';
  END IF;
END
$scoped_context$;
COMMIT;

BEGIN;
DO $context_did_not_leak$
BEGIN
  IF nullif(current_setting('app.tenant_id', true), '') IS NOT NULL
     OR nullif(current_setting('app.user_id', true), '') IS NOT NULL THEN
    RAISE EXCEPTION 'transaction-local identity context leaked into the next transaction';
  END IF;
  IF EXISTS (SELECT 1 FROM engagements)
     OR EXISTS (SELECT 1 FROM evidence_references)
     OR EXISTS (SELECT 1 FROM findings)
     OR EXISTS (SELECT 1 FROM assessment_reports)
     OR EXISTS (SELECT 1 FROM audit_events) THEN
    RAISE EXCEPTION 'tenant-owned rows became visible after transaction context reset';
  END IF;
END
$context_did_not_leak$;
ROLLBACK;
RESET ROLE;

-- Two audit rows intentionally share one timestamp to exercise the composite cursor.
INSERT INTO audit_events (tenant_id, actor_user_id, action, resource_type, resource_id, occurred_at, outcome)
VALUES
 ('11111111-1111-4111-8111-111111111111','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','test.page_one','test',NULL,'2026-01-01T00:00:00Z','success'),
 ('11111111-1111-4111-8111-111111111111','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','test.page_two','test',NULL,'2026-01-01T00:00:00Z','success'),
 ('22222222-2222-4222-8222-222222222222','bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb','test.tenant_b_only','test',NULL,'2026-01-01T00:00:00Z','success');

SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',true);
DO $$
BEGIN
  IF (SELECT count(*) FROM memberships WHERE user_id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa') <> 1 THEN
    RAISE EXCEPTION 'membership self-bootstrap policy failed';
  END IF;
END $$;

SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);

-- Membership visibility must remain tenant-scoped after the verified tenant
-- context is installed. The other tenant's administrator membership is not visible.
DO $membership_tenant_isolation$
BEGIN
  IF (SELECT count(*) FROM memberships
       WHERE tenant_id = '11111111-1111-4111-8111-111111111111') <> 5 THEN
    RAISE EXCEPTION 'tenant A membership visibility does not match its five seeded members';
  END IF;
  IF EXISTS (
    SELECT 1 FROM memberships
     WHERE tenant_id = '22222222-2222-4222-8222-222222222222'
  ) THEN
    RAISE EXCEPTION 'tenant A context exposed tenant B membership records';
  END IF;
END
$membership_tenant_isolation$;

-- Audit event visibility is isolated by tenant in both directions.
DO $audit_event_tenant_isolation$
BEGIN
  IF (SELECT count(*) FROM audit_events WHERE action IN ('test.page_one','test.page_two')) <> 2 THEN
    RAISE EXCEPTION 'tenant A administrator cannot see its own audit events';
  END IF;
  IF EXISTS (SELECT 1 FROM audit_events WHERE action = 'test.tenant_b_only') THEN
    RAISE EXCEPTION 'tenant A context exposed tenant B audit events';
  END IF;
END
$audit_event_tenant_isolation$;

-- Switch identity and tenant context to prove tenant B can see its own event,
-- but cannot see tenant A's audit history.
SELECT set_config('app.user_id','bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',true);
SELECT set_config('app.tenant_id','22222222-2222-4222-8222-222222222222',true);
DO $audit_event_tenant_b_isolation$
BEGIN
  IF (SELECT count(*) FROM audit_events WHERE action = 'test.tenant_b_only') <> 1 THEN
    RAISE EXCEPTION 'tenant B administrator cannot see its own audit event';
  END IF;
  IF EXISTS (SELECT 1 FROM audit_events WHERE action IN ('test.page_one','test.page_two')) THEN
    RAISE EXCEPTION 'tenant B context exposed tenant A audit events';
  END IF;
END
$audit_event_tenant_b_isolation$;

-- Restore Tenant A context for the remaining assertions in this transaction.
SELECT set_config('app.user_id','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);

DO $assignment_audit_check$
BEGIN
  IF (SELECT count(*) FROM audit_events WHERE action = 'engagement.assignment.created' AND resource_type = 'engagement_assignment') < 1 THEN
    RAISE EXCEPTION 'assignment creation must automatically append an audit event';
  END IF;
END $assignment_audit_check$;

-- Tenant context and an administrator role do not grant direct membership DML.
-- Until a separately reviewed lifecycle workflow exists, every runtime write path
-- must fail at the SQL privilege boundary.
DO $membership_write_denials$
BEGIN
  BEGIN
    INSERT INTO memberships (tenant_id, user_id, role, status)
    VALUES ('11111111-1111-4111-8111-111111111111',
            'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
            'tenant_administrator', 'active');
    RAISE EXCEPTION 'runtime unexpectedly inserted a tenant membership';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;

  BEGIN
    UPDATE memberships
       SET role = 'tenant_administrator'
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
       AND user_id = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
    RAISE EXCEPTION 'runtime unexpectedly escalated a membership role';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;

  BEGIN
    DELETE FROM memberships
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
       AND user_id = 'cccccccc-cccc-4ccc-8ccc-cccccccccccc';
    RAISE EXCEPTION 'runtime unexpectedly deleted a tenant membership';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;

  BEGIN
    TRUNCATE TABLE memberships;
    RAISE EXCEPTION 'runtime unexpectedly truncated tenant memberships';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$membership_write_denials$;

-- The API can invoke only the narrow SECURITY DEFINER lifecycle functions.
-- Direct INSERT/UPDATE/DELETE/TRUNCATE remains denied at the table privilege layer.
SELECT membership_private.app_create_tenant_membership(
  '11111111-1111-4111-8111-111111111111',
  'ffffffff-ffff-4fff-8fff-ffffffffffff',
  'tenant_administrator'
);

DO $membership_create_check$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM memberships
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
       AND user_id = 'ffffffff-ffff-4fff-8fff-ffffffffffff'
       AND role = 'tenant_administrator'
       AND status = 'active'
  ) THEN
    RAISE EXCEPTION 'membership lifecycle function did not create the expected membership';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM audit_events
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
       AND actor_user_id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
       AND action = 'tenant.membership.created'
       AND resource_type = 'membership'
  ) THEN
    RAISE EXCEPTION 'membership creation did not append an audit event';
  END IF;
END
$membership_create_check$;

-- Repeating an identical membership update must be idempotent and must not
-- append a misleading duplicate audit event.
DO $membership_update_idempotency$
DECLARE
  target_membership_id uuid;
  returned_membership_id uuid;
  audit_count_before bigint;
  audit_count_after bigint;
BEGIN
  SELECT id INTO target_membership_id
    FROM memberships
   WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
     AND user_id = 'ffffffff-ffff-4fff-8fff-ffffffffffff'
     AND role = 'tenant_administrator'
     AND status = 'active';

  SELECT count(*) INTO audit_count_before
    FROM audit_events
   WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
     AND action = 'tenant.membership.updated'
     AND resource_type = 'membership'
     AND resource_id = target_membership_id;

  returned_membership_id := membership_private.app_update_tenant_membership(
    '11111111-1111-4111-8111-111111111111',
    target_membership_id,
    'tenant_administrator',
    'active'
  );

  SELECT count(*) INTO audit_count_after
    FROM audit_events
   WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
     AND action = 'tenant.membership.updated'
     AND resource_type = 'membership'
     AND resource_id = target_membership_id;

  IF target_membership_id IS NULL
     OR returned_membership_id IS DISTINCT FROM target_membership_id
     OR audit_count_after <> audit_count_before THEN
    RAISE EXCEPTION 'identical membership update was not idempotent or emitted a duplicate audit event';
  END IF;
END
$membership_update_idempotency$;

-- A caller cannot change their own role, even when they are a tenant administrator.
DO $membership_self_role_denial$
DECLARE own_membership_id uuid;
BEGIN
  SELECT id INTO own_membership_id FROM memberships
   WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
     AND user_id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  BEGIN
    PERFORM membership_private.app_update_tenant_membership(
      '11111111-1111-4111-8111-111111111111',
      own_membership_id, 'engagement_manager', 'active'
    );
    RAISE EXCEPTION 'membership lifecycle function unexpectedly allowed self role change';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$membership_self_role_denial$;

-- A tenant administrator may suspend their own membership only while another
-- active administrator remains. A sole active administrator cannot self-suspend.
DO $membership_admin_lifecycle$
DECLARE
  admin_a_id uuid;
  admin_f_id uuid;
BEGIN
  SELECT id INTO admin_a_id FROM memberships
   WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
     AND user_id = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  SELECT id INTO admin_f_id FROM memberships
   WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
     AND user_id = 'ffffffff-ffff-4fff-8fff-ffffffffffff';

  PERFORM membership_private.app_update_tenant_membership(
    '11111111-1111-4111-8111-111111111111',
    admin_a_id, 'tenant_administrator', 'suspended'
  );
  PERFORM set_config('app.user_id','ffffffff-ffff-4fff-8fff-ffffffffffff',true);

  PERFORM membership_private.app_update_tenant_membership(
    '11111111-1111-4111-8111-111111111111',
    admin_a_id, 'tenant_administrator', 'active'
  );
  PERFORM membership_private.app_update_tenant_membership(
    '11111111-1111-4111-8111-111111111111',
    admin_a_id, 'tenant_administrator', 'suspended'
  );

  BEGIN
    PERFORM membership_private.app_update_tenant_membership(
      '11111111-1111-4111-8111-111111111111',
      admin_f_id, 'tenant_administrator', 'suspended'
    );
    RAISE EXCEPTION 'membership lifecycle function unexpectedly removed the last active administrator';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;

  PERFORM membership_private.app_update_tenant_membership(
    '11111111-1111-4111-8111-111111111111',
    admin_a_id, 'tenant_administrator', 'active'
  );

  -- An administrator may change another member's role, but never their own.
  PERFORM membership_private.app_update_tenant_membership(
    '11111111-1111-4111-8111-111111111111',
    admin_a_id, 'reviewer', 'active'
  );
  PERFORM membership_private.app_update_tenant_membership(
    '11111111-1111-4111-8111-111111111111',
    admin_a_id, 'tenant_administrator', 'active'
  );

  BEGIN
    PERFORM membership_private.app_update_tenant_membership(
      '11111111-1111-4111-8111-111111111111',
      admin_f_id, 'reviewer', 'active'
    );
    RAISE EXCEPTION 'membership lifecycle function unexpectedly allowed self role change';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;

  IF (SELECT count(*) FROM audit_events
       WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
         AND action = 'tenant.membership.updated'
         AND resource_type = 'membership') < 5 THEN
    RAISE EXCEPTION 'membership updates did not append the expected audit events';
  END IF;
END
$membership_admin_lifecycle$;

DO $$
DECLARE
  first_time timestamptz;
  first_id bigint;
  second_count integer;
BEGIN
  SELECT occurred_at, id INTO first_time, first_id
    FROM audit_events
   WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
   ORDER BY occurred_at DESC, id DESC
   LIMIT 1;
  SELECT count(*)::int INTO second_count
    FROM (
      SELECT id
        FROM audit_events
       WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
         AND (occurred_at, id) < (first_time, first_id)
       ORDER BY occurred_at DESC, id DESC
       LIMIT 1
    ) next_page;
  IF second_count <> 1 THEN
    RAISE EXCEPTION 'composite audit cursor skipped a same-timestamp event';
  END IF;
END $$;


-- An engagement manager may create the initial engagement before any
-- engagement-level assignment exists. The API appends its audit event in
-- the same transaction; both writes must be accepted under the runtime role.
SAVEPOINT manager_engagement_test;
SELECT set_config('app.user_id','dddddddd-dddd-4ddd-8ddd-dddddddddddd',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
INSERT INTO engagements (tenant_id, name, created_by)
VALUES ('11111111-1111-4111-8111-111111111111',
        'Manager-created CI engagement',
        'dddddddd-dddd-4ddd-8ddd-dddddddddddd')
RETURNING id \gset manager_engagement_

INSERT INTO audit_events
  (tenant_id, actor_user_id, action, resource_type, resource_id, outcome)
VALUES
  ('11111111-1111-4111-8111-111111111111',
   'dddddddd-dddd-4ddd-8ddd-dddddddddddd',
   'engagement.created', 'engagement', :'manager_engagement_id'::uuid, 'success');

DO $manager_assignment_check$
BEGIN
  IF NOT EXISTS (
    SELECT 1
      FROM engagement_assignments ea
      JOIN engagements e ON e.id = ea.engagement_id AND e.tenant_id = ea.tenant_id
     WHERE e.name = 'Manager-created CI engagement'
       AND ea.membership_id = '44444444-4444-4444-8444-444444444444'
       AND ea.assignment_role = 'engagement_manager'
       AND ea.status = 'active'
  ) THEN
    RAISE EXCEPTION 'engagement manager creator was not automatically assigned';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM audit_events
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
       AND actor_user_id = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'
       AND action = 'engagement.assignment.created'
       AND resource_type = 'engagement_assignment'
  ) THEN
    RAISE EXCEPTION 'automatic creator assignment did not append its audit event';
  END IF;
END
$manager_assignment_check$;

DO $manager_audit_check$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM audit_events
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
       AND actor_user_id = 'dddddddd-dddd-4ddd-8ddd-dddddddddddd'
       AND action = 'engagement.created'
       AND resource_id IS NOT NULL
  ) THEN
    RAISE EXCEPTION 'manager engagement creation did not append its audit event';
  END IF;
END
$manager_audit_check$;
ROLLBACK TO SAVEPOINT manager_engagement_test;

-- Tenant administrators may see every engagement in their own tenant,
-- including engagements that have not been delegated to an individual assessor.
DO $$
BEGIN
  IF (SELECT count(*) FROM engagements) <> 2 THEN
    RAISE EXCEPTION 'tenant administrator should see both engagements in tenant A';
  END IF;
  IF EXISTS (
    SELECT 1 FROM engagements
     WHERE tenant_id = '22222222-2222-4222-8222-222222222222'
  ) THEN
    RAISE EXCEPTION 'tenant B engagement leaked to tenant A administrator';
  END IF;
END $$;


DO $$
BEGIN
  IF (SELECT count(*) FROM evidence_references) <> 1 THEN
    RAISE EXCEPTION 'tenant A should see only its evidence metadata';
  END IF;
END $$;

DO $$
BEGIN
  BEGIN
    UPDATE evidence_references
       SET upload_status = 'available', uploaded_at = now()
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111';
    RAISE EXCEPTION 'unscanned evidence became available unexpectedly';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END $$;

DO $$
BEGIN
  BEGIN
    UPDATE assessment_reports
       SET status = 'published'
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
       AND id = 'cccccccc-3333-4333-8333-cccccccccccc';
    RAISE EXCEPTION 'report publication without immutable artifact unexpectedly succeeded';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;
END $$;

DO $$
BEGIN
  BEGIN
    INSERT INTO evidence_references (tenant_id, engagement_id, evidence_type, storage_object_key, original_filename, media_type, byte_size)
    VALUES ('22222222-2222-4222-8222-222222222222','bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb',
            'other','quarantine/22222222-2222-4222-8222-222222222222/ci-evidence-b','synthetic.txt','text/plain',12);
    RAISE EXCEPTION 'cross-tenant evidence write unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END $$;

DO $$
BEGIN
  BEGIN
    INSERT INTO findings (tenant_id, engagement_id, title, description, severity)
    VALUES ('22222222-2222-4222-8222-222222222222','bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb',
            'Cross-tenant write attempt','This row must be rejected by RLS.','high');
    RAISE EXCEPTION 'cross-tenant write unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END $$;
ROLLBACK;
RESET ROLE;

-- Verify engagement assignment isolation for an assessor inside the same tenant.
SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','cccccccc-cccc-4ccc-8ccc-cccccccccccc',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $$
BEGIN
  IF (SELECT count(*) FROM engagements) <> 1 THEN
    RAISE EXCEPTION 'assessor must see only the explicitly assigned engagement';
  END IF;
  IF EXISTS (SELECT 1 FROM engagements WHERE id='dddddddd-4444-4444-8444-dddddddddddd') THEN
    RAISE EXCEPTION 'unassigned engagement leaked to assessor';
  END IF;
  IF (SELECT count(*) FROM evidence_references) <> 1 THEN
    RAISE EXCEPTION 'assessor must see evidence only from the assigned engagement';
  END IF;
  IF (SELECT count(*) FROM engagement_assignments) <> 1 THEN
    RAISE EXCEPTION 'assessor must see only their own assignment';
  END IF;
  BEGIN
    INSERT INTO engagements (tenant_id, name, created_by)
    VALUES ('11111111-1111-4111-8111-111111111111',
            'Assessor must not create engagements',
            'cccccccc-cccc-4ccc-8ccc-cccccccccccc');
    RAISE EXCEPTION 'assessor unexpectedly created an engagement';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END $$;
DO $$
BEGIN
  BEGIN
    INSERT INTO findings (tenant_id, engagement_id, title, description, severity)
    VALUES ('11111111-1111-4111-8111-111111111111','dddddddd-4444-4444-8444-dddddddddddd',
            'Unassigned engagement write','This row must be rejected by assignment RLS.','high');
    RAISE EXCEPTION 'assessor wrote to an unassigned engagement';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END $$;
ROLLBACK;
RESET ROLE;


-- Control assessment workflow: assigned reviewer, self-review prevention, immutable review, audit.
SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
INSERT INTO control_assessments
  (tenant_id, engagement_id, control_definition_id, maturity_level, status,
   assessor_user_id, assigned_reviewer_user_id, notes)
VALUES
  ('11111111-1111-4111-8111-111111111111',
   'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',
   '99999999-9999-4999-8999-999999999999',2,'in_progress',
   'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
   'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee','Synthetic assessment fixture');
DO $$
DECLARE assessment_id uuid;
BEGIN
  SELECT id INTO assessment_id FROM control_assessments
   WHERE tenant_id='11111111-1111-4111-8111-111111111111'
     AND control_definition_id='99999999-9999-4999-8999-999999999999';
  IF assessment_id IS NULL THEN
    RAISE EXCEPTION 'assessment creation failed';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM audit_events
     WHERE action='control_assessment.created'
       AND resource_id=assessment_id
  ) THEN
    RAISE EXCEPTION 'assessment creation audit event missing';
  END IF;
  BEGIN
    UPDATE control_assessments
       SET review_status='accepted',
           reviewer_user_id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
     WHERE id=assessment_id;
    RAISE EXCEPTION 'assessor was able to self-review';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END $$;
COMMIT;
RESET ROLE;

-- The assigned reviewer may decide once, but may not alter assessor-owned assessment fields.
SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $$
DECLARE assessment_id uuid;
BEGIN
  SELECT id INTO assessment_id FROM control_assessments
   WHERE tenant_id='11111111-1111-4111-8111-111111111111'
     AND control_definition_id='99999999-9999-4999-8999-999999999999';
  BEGIN
    UPDATE control_assessments
       SET review_status='accepted',
           reviewer_user_id='eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
           maturity_level=5
     WHERE id=assessment_id;
    RAISE EXCEPTION 'reviewer was able to modify assessor-owned fields';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END $$;
UPDATE control_assessments
   SET review_status='accepted',
       reviewer_user_id='eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
       review_notes='Reviewed in CI'
 WHERE tenant_id='11111111-1111-4111-8111-111111111111'
   AND control_definition_id='99999999-9999-4999-8999-999999999999'
   AND assigned_reviewer_user_id='eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee'
   AND review_status='pending';
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM control_assessments
     WHERE control_definition_id='99999999-9999-4999-8999-999999999999'
       AND review_status='accepted'
       AND reviewer_user_id='eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee'
  ) THEN
    RAISE EXCEPTION 'assigned reviewer decision was not recorded';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM audit_events
     WHERE action='control_assessment.reviewed'
       AND resource_type='control_assessment'
  ) THEN
    RAISE EXCEPTION 'review decision audit event missing';
  END IF;
END $$;
ROLLBACK;
RESET ROLE;

-- Revoke the assignment as tenant administrator; the database appends an audit event.
SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
UPDATE engagement_assignments
   SET status = 'revoked', revoked_at = now()
 WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
   AND engagement_id = 'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa'
   AND membership_id = '33333333-3333-4333-8333-333333333333'
   AND status = 'active';
DO $$
BEGIN
  IF (SELECT count(*) FROM audit_events WHERE action = 'engagement.assignment.revoked') <> 1 THEN
    RAISE EXCEPTION 'assignment revocation must automatically append an audit event';
  END IF;
END $$;
COMMIT;
RESET ROLE;

-- Revocation must immediately remove same-tenant engagement visibility.
SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','cccccccc-cccc-4ccc-8ccc-cccccccccccc',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $$
BEGIN
  IF (SELECT count(*) FROM engagements) <> 0 THEN
    RAISE EXCEPTION 'revoked assessor assignment still exposes engagement data';
  END IF;
END $$;
ROLLBACK;
RESET ROLE;

-- Verify the database trigger rejects every mutation, including TRUNCATE, for an over-privileged identity.
SET ROLE audit_mutator_test;
BEGIN;
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $$
BEGIN
  UPDATE audit_events SET outcome = 'failure'
   WHERE tenant_id = '11111111-1111-4111-8111-111111111111' AND action = 'test.page_one';
  RAISE EXCEPTION 'audit event update unexpectedly succeeded';
EXCEPTION WHEN insufficient_privilege THEN
  NULL;
END $$;
DO $$
BEGIN
  DELETE FROM audit_events
   WHERE tenant_id = '11111111-1111-4111-8111-111111111111' AND action = 'test.page_one';
  RAISE EXCEPTION 'audit event delete unexpectedly succeeded';
EXCEPTION WHEN insufficient_privilege THEN
  NULL;
END $$;
DO $$
BEGIN
  TRUNCATE TABLE audit_events;
  RAISE EXCEPTION 'audit event truncate unexpectedly succeeded';
EXCEPTION WHEN insufficient_privilege THEN
  NULL;
END $$;
ROLLBACK;
RESET ROLE;

-- The scanner may evaluate engagement RLS but cannot write to the audit trail
-- or invoke the trigger function as an ordinary SQL function.
DO $$
BEGIN
  IF NOT has_function_privilege('evidence_scanner', 'app_can_access_engagement(uuid, uuid)', 'EXECUTE') THEN
    RAISE EXCEPTION 'evidence scanner lacks execute privilege on engagement RLS helper';
  END IF;
  IF has_table_privilege('evidence_scanner', 'audit_events', 'INSERT')
     OR has_function_privilege('evidence_scanner', 'record_evidence_lifecycle_transition()', 'EXECUTE') THEN
    RAISE EXCEPTION 'evidence scanner has a direct audit write or trigger-function execution privilege';
  END IF;
END $$;

-- A second-tenant evidence row makes scanner RLS isolation observable.
INSERT INTO evidence_references
  (tenant_id, engagement_id, evidence_type, storage_object_key, original_filename, media_type, byte_size)
VALUES
  ('22222222-2222-4222-8222-222222222222',
   'bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb',
   'other',
   'quarantine/22222222-2222-4222-8222-222222222222/ci-evidence-b',
   'tenant-b.txt','text/plain',16);

-- Only the dedicated scanner role may advance evidence lifecycle state.
SET ROLE evidence_scanner;
BEGIN;
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
UPDATE evidence_references
   SET upload_status = 'available', scan_status = 'clean', uploaded_at = now()
 WHERE tenant_id = '11111111-1111-4111-8111-111111111111';
DO $$
BEGIN
  BEGIN
    INSERT INTO audit_events
      (tenant_id, action, resource_type, resource_id, outcome)
    VALUES
      ('11111111-1111-4111-8111-111111111111',
       'evidence.scanner_forged_event', 'evidence_reference',
       'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa', 'success');
    RAISE EXCEPTION 'evidence scanner unexpectedly inserted a forged audit event';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  IF (SELECT count(*) FROM evidence_references
       WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
         AND upload_status = 'available' AND scan_status = 'clean') <> 1 THEN
    RAISE EXCEPTION 'dedicated scanner role could not mark clean evidence available';
  END IF;

  IF EXISTS (
    SELECT 1 FROM evidence_references
     WHERE tenant_id = '22222222-2222-4222-8222-222222222222'
  ) THEN
    RAISE EXCEPTION 'evidence scanner crossed the active tenant boundary';
  END IF;

  BEGIN
    UPDATE evidence_references SET scan_status = 'malicious'
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111';
    RAISE EXCEPTION 'scanner marked an available artifact malicious without quarantine';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  BEGIN
    UPDATE evidence_references
       SET storage_object_key = 'quarantine/11111111-1111-4111-8111-111111111111/tampered'
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111';
    RAISE EXCEPTION 'scanner unexpectedly received storage-key mutation privilege';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    UPDATE evidence_references
       SET tenant_id = '22222222-2222-4222-8222-222222222222'
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111';
    RAISE EXCEPTION 'scanner unexpectedly received tenant identity mutation privilege';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    UPDATE evidence_references
       SET engagement_id = 'bbbbbbbb-1111-4111-8111-bbbbbbbbbbbb'
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111';
    RAISE EXCEPTION 'scanner unexpectedly received engagement identity mutation privilege';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;

  BEGIN
    UPDATE evidence_references
       SET evidence_type = 'other', original_filename = 'tampered.txt',
           media_type = 'application/octet-stream', byte_size = 17
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111';
    RAISE EXCEPTION 'scanner unexpectedly received evidence provenance mutation privilege';
  EXCEPTION WHEN insufficient_privilege THEN NULL;
  END;
END $$;
COMMIT;
RESET ROLE;

-- Scanner lifecycle changes must produce a durable, non-sensitive audit event.
DO $$
BEGIN
  IF (
    SELECT count(*)
      FROM audit_events
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
       AND action = 'evidence.lifecycle_updated'
       AND resource_type = 'evidence_reference'
       AND outcome = 'success'
       AND metadata->>'previous_upload_status' = 'pending'
       AND metadata->>'upload_status' = 'available'
       AND metadata->>'previous_scan_status' = 'pending'
       AND metadata->>'scan_status' = 'clean'
  ) <> 1 THEN
    RAISE EXCEPTION 'evidence lifecycle transition was not recorded exactly once in the audit trail';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM audit_events
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
       AND action = 'evidence.lifecycle_updated'
       AND (metadata ? 'storage_object_key' OR metadata ? 'download_url')
  ) THEN
    RAISE EXCEPTION 'evidence lifecycle audit event exposed private storage metadata';
  END IF;
END $$;

-- Transaction-local security context must not survive commit/rollback on a pooled session.
DO $$
BEGIN
  IF NULLIF(current_setting('app.user_id', true), '') IS NOT NULL THEN
    RAISE EXCEPTION 'transaction-local app.user_id leaked beyond its transaction';
  END IF;
  IF NULLIF(current_setting('app.tenant_id', true), '') IS NOT NULL THEN
    RAISE EXCEPTION 'transaction-local app.tenant_id leaked beyond its transaction';
  END IF;
END $$;


-- Scope items are engagement-scoped, audited, and soft-excluded rather than deleted.
SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
INSERT INTO scope_items (tenant_id, engagement_id, asset_alias, asset_type, scope_status, notes)
VALUES ('11111111-1111-4111-8111-111111111111',
        'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',
        'CI scope item', 'web_application', 'in_scope', 'Synthetic RLS fixture');
DO $$
BEGIN
  IF (SELECT count(*) FROM scope_items
       WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
         AND asset_alias = 'CI scope item') <> 1 THEN
    RAISE EXCEPTION 'tenant administrator could not read its scope item';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM audit_events
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
       AND action = 'scope_item.created'
       AND resource_type = 'scope_item'
  ) THEN
    RAISE EXCEPTION 'scope item creation did not append an audit event';
  END IF;
END $$;
ROLLBACK;
RESET ROLE;

-- A tenant member whose engagement assignment was revoked cannot read or mutate scope items.
SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','cccccccc-cccc-4ccc-8ccc-cccccccccccc',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $$
BEGIN
  IF EXISTS (
    SELECT 1 FROM scope_items
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
       AND engagement_id = 'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa'
  ) THEN
    RAISE EXCEPTION 'revoked assessor assignment still exposes scope items';
  END IF;
END $$;
ROLLBACK;
RESET ROLE;


-- Evidence metadata must follow engagement assignment RLS, not merely tenant membership.
SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $evidence_admin_visibility$
BEGIN
  IF (SELECT count(*) FROM evidence_references
       WHERE tenant_id='11111111-1111-4111-8111-111111111111') <> 1 THEN
    RAISE EXCEPTION 'tenant administrator should see evidence metadata in its tenant';
  END IF;
END
$evidence_admin_visibility$;
ROLLBACK;
RESET ROLE;

SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','cccccccc-cccc-4ccc-8ccc-cccccccccccc',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $evidence_revoked_visibility$
BEGIN
  IF EXISTS (
    SELECT 1 FROM evidence_references
     WHERE tenant_id='11111111-1111-4111-8111-111111111111'
       AND engagement_id='aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa'
  ) THEN
    RAISE EXCEPTION 'revoked assessor assignment still exposes evidence metadata';
  END IF;
END
$evidence_revoked_visibility$;
ROLLBACK;
RESET ROLE;


-- Findings and remediation actions inherit engagement assignment isolation and audit every write.
SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
INSERT INTO findings (id,tenant_id,engagement_id,title,description,severity,likelihood,impact)
VALUES ('66666666-6666-4666-8666-666666666666',
        '11111111-1111-4111-8111-111111111111',
        'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',
        'Synthetic CI finding','A synthetic finding used to verify database access controls.',
        'high',3,4);
UPDATE findings
   SET severity='critical'
 WHERE id='66666666-6666-4666-8666-666666666666';
INSERT INTO remediation_actions (id,tenant_id,finding_id,description,due_date)
VALUES ('77777777-7777-4777-8777-777777777777',
        '11111111-1111-4111-8111-111111111111',
        '66666666-6666-4666-8666-666666666666',
        'Apply and verify the documented corrective configuration.','2027-12-31');
UPDATE remediation_actions
   SET status='completed',completed_at=now()
 WHERE id='77777777-7777-4777-8777-777777777777';
DO $finding_audit_check$
BEGIN
  IF (SELECT count(*) FROM audit_events WHERE action='finding.created' AND resource_id='66666666-6666-4666-8666-666666666666') <> 1 THEN
    RAISE EXCEPTION 'finding creation must produce exactly one audit event';
  END IF;
  IF (SELECT count(*) FROM audit_events WHERE action='finding.updated' AND resource_id='66666666-6666-4666-8666-666666666666') <> 1 THEN
    RAISE EXCEPTION 'finding update must produce exactly one audit event';
  END IF;
  IF (SELECT count(*) FROM audit_events WHERE action='remediation.created' AND resource_id='77777777-7777-4777-8777-777777777777') <> 1 THEN
    RAISE EXCEPTION 'remediation creation must produce exactly one audit event';
  END IF;
  IF (SELECT count(*) FROM audit_events WHERE action='remediation.updated' AND resource_id='77777777-7777-4777-8777-777777777777') <> 1 THEN
    RAISE EXCEPTION 'remediation update must produce exactly one audit event';
  END IF;
END
$finding_audit_check$;
COMMIT;
RESET ROLE;

-- Audit-trigger failure must abort the originating finding write.
CREATE OR REPLACE FUNCTION public.ci_reject_selected_audit_event()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $ci$
BEGIN
  IF NEW.resource_id = '88888888-8888-4888-8888-888888888888'::uuid THEN
    RAISE EXCEPTION 'synthetic audit sink failure for rollback test';
  END IF;
  RETURN NEW;
END
$ci$;
CREATE TRIGGER ci_reject_selected_audit_event
  BEFORE INSERT ON audit_events
  FOR EACH ROW EXECUTE FUNCTION public.ci_reject_selected_audit_event();

SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $audit_failure_rollback$
BEGIN
  BEGIN
    INSERT INTO findings (id,tenant_id,engagement_id,title,description,severity,likelihood,impact)
    VALUES ('88888888-8888-4888-8888-888888888888',
            '11111111-1111-4111-8111-111111111111',
            'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',
            'Audit rollback test','Synthetic row must roll back when audit persistence fails.',
            'high',2,2);
    RAISE EXCEPTION 'finding write unexpectedly succeeded despite audit failure';
  EXCEPTION WHEN raise_exception THEN
    IF SQLERRM = 'finding write unexpectedly succeeded despite audit failure' THEN
      RAISE;
    END IF;
    IF SQLERRM <> 'synthetic audit sink failure for rollback test' THEN
      RAISE;
    END IF;
  END;
END
$audit_failure_rollback$;
COMMIT;
RESET ROLE;
DROP TRIGGER ci_reject_selected_audit_event ON audit_events;
DROP FUNCTION public.ci_reject_selected_audit_event();

DO $audit_failure_row_absent$
BEGIN
  IF EXISTS (SELECT 1 FROM findings WHERE id='88888888-8888-4888-8888-888888888888') THEN
    RAISE EXCEPTION 'finding row survived failed audit persistence';
  END IF;
  IF EXISTS (SELECT 1 FROM audit_events WHERE resource_id='88888888-8888-4888-8888-888888888888') THEN
    RAISE EXCEPTION 'audit event unexpectedly persisted after failed write';
  END IF;
END
$audit_failure_row_absent$;

-- A separately assigned reviewer can read but cannot mutate findings or remediation.
SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $reviewer_finding_write$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM findings WHERE id='66666666-6666-4666-8666-666666666666') THEN
    RAISE EXCEPTION 'assigned reviewer cannot read finding';
  END IF;
  BEGIN
    UPDATE findings SET severity='critical' WHERE id='66666666-6666-4666-8666-666666666666';
    RAISE EXCEPTION 'reviewer unexpectedly updated finding';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
  BEGIN
    UPDATE remediation_actions SET description='Unauthorized reviewer change attempt'
     WHERE id='77777777-7777-4777-8777-777777777777';
    RAISE EXCEPTION 'reviewer unexpectedly updated remediation action';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$reviewer_finding_write$;
ROLLBACK;
RESET ROLE;

-- Report isolation: each tenant administrator can read only its own report rows.
SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $tenant_a_report_isolation$
BEGIN
  IF (SELECT count(*) FROM assessment_reports) <> 2
     OR NOT EXISTS (
       SELECT 1 FROM assessment_reports
        WHERE id='cccccccc-3333-4333-8333-cccccccccccc'
     )
     OR EXISTS (
       SELECT 1 FROM assessment_reports
        WHERE id='bbbbbbbb-3333-4333-8333-bbbbbbbbbbbb'
     ) THEN
    RAISE EXCEPTION 'tenant A report visibility is not isolated to tenant A';
  END IF;
END
$tenant_a_report_isolation$;
COMMIT;
RESET ROLE;

SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',true);
SELECT set_config('app.tenant_id','22222222-2222-4222-8222-222222222222',true);
DO $tenant_b_report_isolation$
BEGIN
  IF (SELECT count(*) FROM assessment_reports) <> 1
     OR NOT EXISTS (
       SELECT 1 FROM assessment_reports
        WHERE id='bbbbbbbb-3333-4333-8333-bbbbbbbbbbbb'
     )
     OR EXISTS (
       SELECT 1 FROM assessment_reports
        WHERE id='cccccccc-3333-4333-8333-cccccccccccc'
     ) THEN
    RAISE EXCEPTION 'tenant B report visibility is not isolated to tenant B';
  END IF;
END
$tenant_b_report_isolation$;
ROLLBACK;
RESET ROLE;

-- Client viewers may read published reports in assigned engagements,
-- but must not see approved, unpublished reports.
SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','99999999-9999-4999-8999-999999999998',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $client_viewer_report_visibility$
BEGIN
  IF (SELECT count(*) FROM assessment_reports) <> 1
     OR NOT EXISTS (
       SELECT 1 FROM assessment_reports
        WHERE id='dddddddd-3333-4333-8333-dddddddddddd'
          AND status='published'
     )
     OR EXISTS (
       SELECT 1 FROM assessment_reports
        WHERE id='dddddddd-3333-4333-8333-dddddddddddd'
          AND status <> 'published'
     ) THEN
    RAISE EXCEPTION 'client viewer must see only published reports';
  END IF;
END
$client_viewer_report_visibility$;
ROLLBACK;
RESET ROLE;

-- Tenant B cannot observe Tenant A finding or its remediation child.
SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',true);
SELECT set_config('app.tenant_id','22222222-2222-4222-8222-222222222222',true);
DO $cross_tenant_finding$
BEGIN
  IF EXISTS (SELECT 1 FROM findings WHERE id='66666666-6666-4666-8666-666666666666') THEN
    RAISE EXCEPTION 'cross-tenant finding visibility detected';
  END IF;
  IF EXISTS (SELECT 1 FROM remediation_actions WHERE id='77777777-7777-4777-8777-777777777777') THEN
    RAISE EXCEPTION 'cross-tenant remediation visibility detected';
  END IF;
END
$cross_tenant_finding$;
ROLLBACK;
RESET ROLE;

-- Revoked assessor assignment immediately removes finding and remediation visibility.
SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','cccccccc-cccc-4ccc-8ccc-cccccccccccc',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $revoked_finding_visibility$
BEGIN
  IF EXISTS (SELECT 1 FROM findings WHERE id='66666666-6666-4666-8666-666666666666') THEN
    RAISE EXCEPTION 'revoked assessor still sees finding';
  END IF;
  IF EXISTS (SELECT 1 FROM remediation_actions WHERE id='77777777-7777-4777-8777-777777777777') THEN
    RAISE EXCEPTION 'revoked assessor still sees remediation';
  END IF;
END
$revoked_finding_visibility$;
ROLLBACK;
RESET ROLE;


-- The earlier assignment-revocation test intentionally revoked the assessor.
-- Restore that assignment as the fixture administrator so the following UPDATE
-- reaches the report workflow trigger instead of silently affecting zero rows.
BEGIN;
SELECT set_config('app.user_id','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
UPDATE engagement_assignments
   SET status='active', revoked_at=NULL
 WHERE tenant_id='11111111-1111-4111-8111-111111111111'
   AND engagement_id='aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa'
   AND membership_id='33333333-3333-4333-8333-333333333333'
   AND assignment_role='assessor'
   AND status='revoked';
DO $restore_assessor_assignment$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM engagement_assignments
     WHERE tenant_id='11111111-1111-4111-8111-111111111111'
       AND engagement_id='aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa'
       AND membership_id='33333333-3333-4333-8333-333333333333'
       AND assignment_role='assessor' AND status='active'
  ) THEN
    RAISE EXCEPTION 'assessor assignment fixture was not restored';
  END IF;
END
$restore_assessor_assignment$;
COMMIT;

-- Give the engagement manager an explicit assignment so the database
-- workflow guard, rather than engagement RLS, is what rejects the decision.
BEGIN;
SELECT set_config('app.user_id','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
INSERT INTO engagement_assignments
  (tenant_id, engagement_id, membership_id, assignment_role, assigned_by_membership_id)
VALUES
 ('11111111-1111-4111-8111-111111111111',
  'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',
  '44444444-4444-4444-8444-444444444444','engagement_manager',
  (SELECT id FROM memberships
    WHERE tenant_id='11111111-1111-4111-8111-111111111111'
      AND user_id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'));
COMMIT;

-- Report lifecycle: author, assessor, and engagement manager cannot approve;
-- only a separately assigned reviewer can decide the report.
SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
UPDATE engagements SET status='active' WHERE id='aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa';
INSERT INTO assessment_reports
  (id,tenant_id,engagement_id,report_version,status,generated_by,generated_at)
VALUES
  ('88888888-8888-4888-8888-888888888888',
   '11111111-1111-4111-8111-111111111111',
   'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',2,'draft',
   'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',now());
UPDATE assessment_reports SET status='in_review'
 WHERE id='88888888-8888-4888-8888-888888888888';
DO $report_author_separation$
BEGIN
  BEGIN
    UPDATE assessment_reports
       SET status='approved',approved_by='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',approved_at=now()
     WHERE id='88888888-8888-4888-8888-888888888888';
    RAISE EXCEPTION 'report author unexpectedly approved own report';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$report_author_separation$;

-- Assigned assessors may prepare report content but cannot make the review decision.
SELECT set_config('app.user_id','cccccccc-cccc-4ccc-8ccc-cccccccccccc',true);
DO $report_assessor_separation$
BEGIN
  BEGIN
    UPDATE assessment_reports
       SET status='approved',approved_by='cccccccc-cccc-4ccc-8ccc-cccccccccccc',approved_at=now()
     WHERE id='88888888-8888-4888-8888-888888888888';
    RAISE EXCEPTION 'assessor unexpectedly approved report';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$report_assessor_separation$;

-- Even an assigned engagement manager cannot bypass the reviewer decision boundary.
SELECT set_config('app.user_id','dddddddd-dddd-4ddd-8ddd-dddddddddddd',true);
DO $report_manager_separation$
BEGIN
  BEGIN
    UPDATE assessment_reports
       SET status='approved',approved_by='dddddddd-dddd-4ddd-8ddd-dddddddddddd',approved_at=now()
     WHERE id='88888888-8888-4888-8888-888888888888';
    RAISE EXCEPTION 'engagement manager unexpectedly approved report';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END
$report_manager_separation$;

SELECT set_config('app.user_id','eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',true);
UPDATE assessment_reports
   SET status='approved',approved_by='eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',approved_at=now()
 WHERE id='88888888-8888-4888-8888-888888888888';
-- Approved reports are immutable through the application runtime role.
-- The tenant administrator may manage the workflow, but cannot rewrite the
-- approved report identity, artifact provenance, or reopen its lifecycle.
DO $approved_report_immutability$
BEGIN
  BEGIN
    UPDATE assessment_reports
       SET report_version=report_version + 1
     WHERE id='88888888-8888-4888-8888-888888888888';
    RAISE EXCEPTION 'approved report version was unexpectedly mutable';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;

  BEGIN
    UPDATE assessment_reports
       SET storage_object_key='reports/11111111-1111-4111-8111-111111111111/tampered.pdf'
     WHERE id='88888888-8888-4888-8888-888888888888';
    RAISE EXCEPTION 'approved report artifact key was unexpectedly mutable';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;

  BEGIN
    UPDATE assessment_reports
       SET status='draft'
     WHERE id='88888888-8888-4888-8888-888888888888';
    RAISE EXCEPTION 'approved report lifecycle was unexpectedly reversible';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;
END
$approved_report_immutability$;

-- A published report is also terminal: the runtime role cannot withdraw it
-- or alter the archived artifact provenance after publication.
DO $published_report_immutability$
BEGIN
  BEGIN
    UPDATE assessment_reports
       SET status='withdrawn'
     WHERE id='dddddddd-3333-4333-8333-dddddddddddd';
    RAISE EXCEPTION 'published report lifecycle was unexpectedly mutable';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;

  BEGIN
    UPDATE assessment_reports
       SET artifact_sha256=repeat('b',64)
     WHERE id='dddddddd-3333-4333-8333-dddddddddddd';
    RAISE EXCEPTION 'published report digest was unexpectedly mutable';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;

  BEGIN
    UPDATE assessment_reports SET artifact_size=artifact_size + 1
     WHERE id='dddddddd-3333-4333-8333-dddddddddddd';
    RAISE EXCEPTION 'published report artifact size was unexpectedly mutable';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  BEGIN
    UPDATE assessment_reports SET artifact_media_type='application/octet-stream'
     WHERE id='dddddddd-3333-4333-8333-dddddddddddd';
    RAISE EXCEPTION 'published report media type was unexpectedly mutable';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  BEGIN
    UPDATE assessment_reports SET artifact_stored_at=artifact_stored_at + interval '1 second'
     WHERE id='dddddddd-3333-4333-8333-dddddddddddd';
    RAISE EXCEPTION 'published report storage timestamp was unexpectedly mutable';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  BEGIN
    UPDATE assessment_reports SET published_at=published_at + interval '1 second'
     WHERE id='dddddddd-3333-4333-8333-dddddddddddd';
    RAISE EXCEPTION 'published report publication timestamp was unexpectedly mutable';
  EXCEPTION WHEN check_violation THEN NULL;
  END;

  BEGIN
    UPDATE assessment_reports SET published_by='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'
     WHERE id='dddddddd-3333-4333-8333-dddddddddddd';
    RAISE EXCEPTION 'published report publisher identity was unexpectedly mutable';
  EXCEPTION WHEN check_violation THEN NULL;
  END;
END
$published_report_immutability$;

SELECT set_config('app.user_id','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',true);
INSERT INTO assessment_reports
  (id,tenant_id,engagement_id,report_version,status,generated_by,generated_at)
VALUES
  ('99999999-9999-4999-8999-999999999998',
   '11111111-1111-4111-8111-111111111111',
   'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',3,'draft',
   'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',now());
UPDATE assessment_reports SET status='in_review'
 WHERE id='99999999-9999-4999-8999-999999999998';
SELECT set_config('app.user_id','eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',true);
UPDATE assessment_reports
   SET status='rejected',rejected_by='eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
       rejected_at=now(),rejection_reason='Evidence references require clarification.'
 WHERE id='99999999-9999-4999-8999-999999999998';

DO $report_audit_check$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM audit_events
     WHERE action='report.draft_created'
       AND resource_id='88888888-8888-4888-8888-888888888888'
  ) OR NOT EXISTS (
    SELECT 1 FROM audit_events
     WHERE action='report.submitted'
       AND resource_id='88888888-8888-4888-8888-888888888888'
  ) OR NOT EXISTS (
    SELECT 1 FROM audit_events
     WHERE action='report.approved'
       AND resource_id='88888888-8888-4888-8888-888888888888'
       AND actor_user_id='eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee'
  ) OR NOT EXISTS (
    SELECT 1 FROM audit_events
     WHERE action='report.rejected'
       AND resource_id='99999999-9999-4999-8999-999999999998'
       AND actor_user_id='eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee'
  ) THEN
    RAISE EXCEPTION 'report lifecycle audit trail is incomplete';
  END IF;
END
$report_audit_check$;
COMMIT;
RESET ROLE;


-- Membership directory keyset pagination: deterministic tie-breaking, filters,
-- continuation without duplicates, and tenant isolation under the runtime role.
INSERT INTO app_users (id, oidc_issuer, oidc_subject, email, display_name) VALUES
 ('10101010-1010-4010-8010-101010101010','https://issuer.example.test/','pagination-a1','pagination-a1@example.test','Pagination A1'),
 ('10101010-1010-4010-8010-101010101011','https://issuer.example.test/','pagination-a2','pagination-a2@example.test','Pagination A2'),
 ('10101010-1010-4010-8010-101010101012','https://issuer.example.test/','pagination-a3','pagination-a3@example.test','Pagination A3'),
 ('10101010-1010-4010-8010-101010101013','https://issuer.example.test/','pagination-a4','pagination-a4@example.test','Pagination A4'),
 ('20202020-2020-4020-8020-202020202020','https://issuer.example.test/','pagination-b1','pagination-b1@example.test','Pagination B1');

INSERT INTO memberships (id, tenant_id, user_id, role, status, created_at) VALUES
 ('91000000-0000-4000-8000-000000000001','11111111-1111-4111-8111-111111111111','10101010-1010-4010-8010-101010101010','assessor','active','2099-12-31 23:59:59.123456+00'),
 ('91000000-0000-4000-8000-000000000002','11111111-1111-4111-8111-111111111111','10101010-1010-4010-8010-101010101011','reviewer','active','2099-12-31 23:59:59.123456+00'),
 ('91000000-0000-4000-8000-000000000003','11111111-1111-4111-8111-111111111111','10101010-1010-4010-8010-101010101012','client_viewer','active','2099-12-31 23:59:59.123456+00'),
 ('91000000-0000-4000-8000-000000000004','11111111-1111-4111-8111-111111111111','10101010-1010-4010-8010-101010101013','assessor','suspended','2099-12-31 23:59:59.123456+00'),
 ('92000000-0000-4000-8000-000000000001','22222222-2222-4222-8222-222222222222','20202020-2020-4020-8020-202020202020','assessor','active','2099-12-31 23:59:59.123456+00');

SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $membership_directory_keyset_a$
DECLARE
  v_page_one uuid[];
  v_page_two uuid[];
  v_cursor_created_at timestamptz;
  v_cursor_id uuid;
  v_filtered uuid[];
BEGIN
  SELECT array_agg(page.id ORDER BY page.created_at DESC, page.id DESC)
    INTO v_page_one
    FROM (
      SELECT m.id, m.created_at
        FROM memberships m
       WHERE m.tenant_id='11111111-1111-4111-8111-111111111111'
         AND m.status='active'
       ORDER BY m.created_at DESC, m.id DESC
       LIMIT 2
    ) page;

  IF v_page_one IS DISTINCT FROM ARRAY[
    '91000000-0000-4000-8000-000000000003'::uuid,
    '91000000-0000-4000-8000-000000000002'::uuid
  ] THEN
    RAISE EXCEPTION 'membership directory first page is not deterministically ordered: %', v_page_one;
  END IF;

  v_cursor_id := v_page_one[2];
  SELECT m.created_at INTO v_cursor_created_at
    FROM memberships m
   WHERE m.tenant_id='11111111-1111-4111-8111-111111111111'
     AND m.id=v_cursor_id;

  SELECT array_agg(page.id ORDER BY page.created_at DESC, page.id DESC)
    INTO v_page_two
    FROM (
      SELECT m.id, m.created_at
        FROM memberships m
       WHERE m.tenant_id='11111111-1111-4111-8111-111111111111'
         AND m.status='active'
         AND (m.created_at, m.id) < (v_cursor_created_at, v_cursor_id)
       ORDER BY m.created_at DESC, m.id DESC
       LIMIT 2
    ) page;

  IF v_page_two IS DISTINCT FROM ARRAY[
    '91000000-0000-4000-8000-000000000001'::uuid,
    '55555555-5555-4555-8555-555555555555'::uuid
  ] THEN
    RAISE EXCEPTION 'membership directory cursor did not continue after the tied timestamp: %', v_page_two;
  END IF;

  SELECT array_agg(m.id ORDER BY m.created_at DESC, m.id DESC)
    INTO v_filtered
    FROM memberships m
   WHERE m.tenant_id='11111111-1111-4111-8111-111111111111'
     AND m.role='reviewer'
     AND m.status='active';

  IF v_filtered IS DISTINCT FROM ARRAY[
    '91000000-0000-4000-8000-000000000002'::uuid,
    '55555555-5555-4555-8555-555555555555'::uuid
  ] THEN
    RAISE EXCEPTION 'membership directory role/status filters returned unexpected rows: %', v_filtered;
  END IF;

  IF EXISTS (
    SELECT 1 FROM memberships
     WHERE id='92000000-0000-4000-8000-000000000001'
  ) THEN
    RAISE EXCEPTION 'Tenant A membership directory exposed a Tenant B membership';
  END IF;
END
$membership_directory_keyset_a$;
COMMIT;
RESET ROLE;

SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',true);
SELECT set_config('app.tenant_id','22222222-2222-4222-8222-222222222222',true);
DO $membership_directory_keyset_b$
BEGIN
  IF EXISTS (
    SELECT 1 FROM memberships
     WHERE id IN (
       '91000000-0000-4000-8000-000000000001',
       '91000000-0000-4000-8000-000000000002',
       '91000000-0000-4000-8000-000000000003',
       '91000000-0000-4000-8000-000000000004'
     )
  ) THEN
    RAISE EXCEPTION 'Tenant B membership directory exposed Tenant A memberships';
  END IF;
  IF (SELECT count(*) FROM memberships
       WHERE id='92000000-0000-4000-8000-000000000001'
         AND tenant_id='22222222-2222-4222-8222-222222222222') <> 1 THEN
    RAISE EXCEPTION 'Tenant B could not read its own pagination fixture';
  END IF;
END
$membership_directory_keyset_b$;
ROLLBACK;
RESET ROLE;


-- Reviewer report visibility is limited to explicitly assigned engagements.
-- The reviewer is assigned to Tenant A's primary engagement only; a report
-- in the same tenant's restricted engagement must remain invisible.
INSERT INTO assessment_reports
  (id,tenant_id,engagement_id,report_version,status,generated_by,generated_at)
VALUES
  ('abababab-3333-4333-8333-abababababab',
   '11111111-1111-4111-8111-111111111111',
   'dddddddd-4444-4444-8444-dddddddddddd',1,'approved',
   'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',now());

SET ROLE app_runtime;
BEGIN;
SELECT set_config('app.user_id','eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',true);
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $reviewer_report_engagement_boundary$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM assessment_reports
     WHERE id='cccccccc-3333-4333-8333-cccccccccccc'
       AND engagement_id='aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa'
  ) THEN
    RAISE EXCEPTION 'assigned reviewer cannot read the report in the assigned engagement';
  END IF;

  IF EXISTS (
    SELECT 1 FROM assessment_reports
     WHERE id='abababab-3333-4333-8333-abababababab'
       AND engagement_id='dddddddd-4444-4444-8444-dddddddddddd'
  ) THEN
    RAISE EXCEPTION 'reviewer can read a report from an unassigned engagement in the same tenant';
  END IF;

  IF (SELECT count(*) FROM assessment_reports
       WHERE id IN (
         'cccccccc-3333-4333-8333-cccccccccccc',
         'abababab-3333-4333-8333-abababababab'
       )) <> 1 THEN
    RAISE EXCEPTION 'reviewer report visibility boundary returned an unexpected result';
  END IF;
END
$reviewer_report_engagement_boundary$;
ROLLBACK;
RESET ROLE;
