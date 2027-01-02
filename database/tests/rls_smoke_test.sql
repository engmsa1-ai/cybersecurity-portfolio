-- Disposable CI database only. Run as postgres/superuser after applying migration.
\set ON_ERROR_STOP on

CREATE ROLE app_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT assessment_api_runtime TO app_runtime;


-- Prove the documented production trust boundary: a dedicated LOGIN role can
-- explicitly assume the NOLOGIN scanner role, while the API runtime cannot.
CREATE ROLE evidence_scanner_worker_test
  LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
GRANT evidence_scanner TO evidence_scanner_worker_test;

DO $scanner$
BEGIN
  IF NOT pg_has_role('evidence_scanner_worker_test', 'evidence_scanner', 'MEMBER') THEN
    RAISE EXCEPTION 'dedicated scanner login is not a member of evidence_scanner';
  END IF;
  IF pg_has_role('evidence_scanner_worker_test', 'evidence_scanner', 'USAGE') THEN
    RAISE EXCEPTION 'dedicated scanner login must use explicit SET ROLE, not inherited privileges';
  END IF;
  IF pg_has_role('app_runtime', 'evidence_scanner', 'MEMBER') THEN
    RAISE EXCEPTION 'API runtime must not be able to assume evidence_scanner';
  END IF;
END $scanner$;

SET SESSION AUTHORIZATION evidence_scanner_worker_test;
BEGIN;
SET LOCAL ROLE evidence_scanner;
DO $scanner$
BEGIN
  IF current_user <> 'evidence_scanner' THEN
    RAISE EXCEPTION 'dedicated scanner login could not assume the NOLOGIN scanner role';
  END IF;
END $scanner$;
ROLLBACK;
-- Reconnect using psql's original postgres connection identity; the test role is unprivileged.
\connect

REVOKE evidence_scanner FROM evidence_scanner_worker_test;
DROP ROLE evidence_scanner_worker_test;

-- Runtime and scanner are separate trust domains; neither may bypass RLS.
DO $$
DECLARE
  role_name text;
  role_super boolean;
  role_bypass boolean;
BEGIN
  FOREACH role_name IN ARRAY ARRAY['app_runtime', 'evidence_scanner'] LOOP
    SELECT rolsuper, rolbypassrls
      INTO role_super, role_bypass
      FROM pg_roles
     WHERE rolname = role_name;
    IF NOT FOUND THEN
      RAISE EXCEPTION 'required database role % is missing', role_name;
    END IF;
    IF role_super OR role_bypass THEN
      RAISE EXCEPTION 'database role % must not be superuser or bypass RLS', role_name;
    END IF;
  END LOOP;

  IF pg_has_role('app_runtime', 'evidence_scanner', 'MEMBER') THEN
    RAISE EXCEPTION 'app_runtime must not inherit or assume evidence_scanner privileges';
  END IF;
END $$;

CREATE ROLE audit_mutator_test NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO audit_mutator_test;
GRANT SELECT, UPDATE, DELETE ON audit_events TO audit_mutator_test;

DO $$
BEGIN
  IF has_table_privilege('app_runtime', 'audit_events', 'UPDATE')
     OR has_table_privilege('app_runtime', 'audit_events', 'DELETE')
     OR has_table_privilege('app_runtime', 'audit_events', 'TRUNCATE') THEN
    RAISE EXCEPTION 'API runtime has forbidden audit-event mutation privileges';
  END IF;
  IF has_table_privilege('app_runtime', 'evidence_references', 'UPDATE')
     OR has_table_privilege('app_runtime', 'evidence_references', 'DELETE') THEN
    RAISE EXCEPTION 'API runtime has forbidden evidence lifecycle privileges';
  END IF;
END $$;

INSERT INTO tenants (id, slug, display_name) VALUES
 ('11111111-1111-4111-8111-111111111111','rls-tenant-a','RLS Tenant A'),
 ('22222222-2222-4222-8222-222222222222','rls-tenant-b','RLS Tenant B');

INSERT INTO app_users (id, oidc_issuer, oidc_subject, email, display_name) VALUES
 ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','https://issuer.example.test/','subject-a','a@example.test','Test A'),
 ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb','https://issuer.example.test/','subject-b','b@example.test','Test B'),
 ('cccccccc-cccc-4ccc-8ccc-cccccccccccc','https://issuer.example.test/','subject-c','c@example.test','Test C');

INSERT INTO memberships (tenant_id, user_id, role, status) VALUES
 ('11111111-1111-4111-8111-111111111111','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','tenant_administrator','active'),
 ('22222222-2222-4222-8222-222222222222','bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb','tenant_administrator','active');

INSERT INTO memberships (id, tenant_id, user_id, role, status) VALUES
 ('33333333-3333-4333-8333-333333333333','11111111-1111-4111-8111-111111111111',
  'cccccccc-cccc-4ccc-8ccc-cccccccccccc','assessor','active');

INSERT INTO engagements (id, tenant_id, name, created_by) VALUES
 ('aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa','11111111-1111-4111-8111-111111111111','Tenant A engagement','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'),
 ('bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb','22222222-2222-4222-8222-222222222222','Tenant B engagement','bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb'),
 ('dddddddd-4444-4444-8444-dddddddddddd','11111111-1111-4111-8111-111111111111','Tenant A restricted engagement','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa');

INSERT INTO engagement_assignments (tenant_id, engagement_id, membership_id, assignment_role, assigned_by_membership_id)
VALUES ('11111111-1111-4111-8111-111111111111','aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',
        '33333333-3333-4333-8333-333333333333','assessor',
        (SELECT id FROM memberships WHERE tenant_id='11111111-1111-4111-8111-111111111111'
          AND user_id='aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'));


INSERT INTO evidence_references (tenant_id, engagement_id, evidence_type, storage_object_key, original_filename, media_type, byte_size)
VALUES ('11111111-1111-4111-8111-111111111111','aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',
        'other','quarantine/11111111-1111-4111-8111-111111111111/ci-evidence-a','synthetic.txt','text/plain',12);

-- Evidence in a same-tenant but unassigned engagement must remain invisible to the assessor.
INSERT INTO evidence_references (tenant_id, engagement_id, evidence_type, storage_object_key, original_filename, media_type, byte_size)
VALUES ('11111111-1111-4111-8111-111111111111','dddddddd-4444-4444-8444-dddddddddddd',
        'other','quarantine/11111111-1111-4111-8111-111111111111/ci-evidence-unassigned','restricted.txt','text/plain',16);

-- A second tenant's evidence must never enter tenant A's scanner queue.
INSERT INTO evidence_references (tenant_id, engagement_id, evidence_type, storage_object_key, original_filename, media_type, byte_size)
VALUES ('22222222-2222-4222-8222-222222222222','bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb',
        'other','quarantine/22222222-2222-4222-8222-222222222222/ci-evidence-b','tenant-b.txt','text/plain',14);

INSERT INTO assessment_reports (id, tenant_id, engagement_id, report_version, status, generated_by, generated_at)
VALUES ('cccccccc-3333-4333-8333-cccccccccccc','11111111-1111-4111-8111-111111111111',
        'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',1,'approved',
        'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',now());

-- Two audit rows intentionally share one timestamp to exercise the composite cursor.
INSERT INTO audit_events (tenant_id, actor_user_id, action, resource_type, resource_id, occurred_at, outcome)
VALUES
 ('11111111-1111-4111-8111-111111111111','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','test.page_one','test',NULL,'2026-01-01T00:00:00Z','success'),
 ('11111111-1111-4111-8111-111111111111','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','test.page_two','test',NULL,'2026-01-01T00:00:00Z','success');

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
DO $$
BEGIN
  IF (SELECT count(*) FROM audit_events WHERE action = 'engagement.assignment.created' AND resource_type = 'engagement_assignment') <> 1 THEN
    RAISE EXCEPTION 'assignment creation must automatically append an audit event';
  END IF;
END $$;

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
  IF (SELECT count(*) FROM evidence_references) <> 2 THEN
    RAISE EXCEPTION 'tenant administrator should see evidence metadata from both tenant A engagements';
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
    RAISE EXCEPTION 'assessor must see only assigned-engagement evidence, not same-tenant unassigned evidence';
  END IF;
  IF (SELECT count(*) FROM engagement_assignments) <> 1 THEN
    RAISE EXCEPTION 'assessor must see only their own assignment';
  END IF;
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

DO $$
BEGIN
  BEGIN
    INSERT INTO evidence_references
      (tenant_id, engagement_id, evidence_type, storage_object_key, original_filename, media_type, byte_size)
    VALUES
      ('11111111-1111-4111-8111-111111111111',
       'dddddddd-4444-4444-8444-dddddddddddd',
       'other',
       'quarantine/11111111-1111-4111-8111-111111111111/assessor-unassigned-write',
       'assessor-unassigned.txt',
       'text/plain',
       24);
    RAISE EXCEPTION 'assessor inserted evidence into an unassigned engagement';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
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

-- Verify the database trigger rejects mutation even for a deliberately over-privileged test identity.
SET ROLE audit_mutator_test;
BEGIN;
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $$
BEGIN
  BEGIN
    UPDATE audit_events SET outcome = 'failure'
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111' AND action = 'test.page_one';
    RAISE EXCEPTION 'audit event update unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
  BEGIN
    DELETE FROM audit_events
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111' AND action = 'test.page_one';
    RAISE EXCEPTION 'audit event delete unexpectedly succeeded';
  EXCEPTION WHEN insufficient_privilege THEN
    NULL;
  END;
END $$;
ROLLBACK;
RESET ROLE;

-- The scanner must be able to evaluate evidence RLS and claim batches,
-- while the application runtime must not invoke the scanner-only claim API.
DO $rls$
BEGIN
  IF NOT has_function_privilege('evidence_scanner', 'app_can_access_engagement(uuid, uuid)', 'EXECUTE') THEN
    RAISE EXCEPTION 'evidence scanner lacks execute privilege on engagement RLS helper';
  END IF;
  IF NOT has_function_privilege('evidence_scanner', 'claim_evidence_scan_batch(integer, integer)', 'EXECUTE') THEN
    RAISE EXCEPTION 'evidence scanner lacks execute privilege on atomic claim function';
  END IF;
  IF has_function_privilege('app_runtime', 'claim_evidence_scan_batch(integer, integer)', 'EXECUTE') THEN
    RAISE EXCEPTION 'application runtime must not execute scanner claim function';
  END IF;
  IF NOT has_function_privilege('evidence_scanner', 'renew_evidence_scan_lease(uuid, uuid, integer)', 'EXECUTE') THEN
    RAISE EXCEPTION 'evidence scanner lacks execute privilege on lease renewal function';
  END IF;
  IF has_function_privilege('app_runtime', 'renew_evidence_scan_lease(uuid, uuid, integer)', 'EXECUTE') THEN
    RAISE EXCEPTION 'application runtime must not execute scanner lease renewal function';
  END IF;
END $rls$;

-- Scanner receives lifecycle-only column privileges, not ownership or row-shaping powers.
DO $$
BEGIN
  IF has_column_privilege('evidence_scanner', 'evidence_references', 'tenant_id', 'UPDATE')
     OR has_column_privilege('evidence_scanner', 'evidence_references', 'engagement_id', 'UPDATE')
     OR has_column_privilege('evidence_scanner', 'evidence_references', 'storage_object_key', 'UPDATE')
     OR has_column_privilege('evidence_scanner', 'evidence_references', 'evidence_type', 'UPDATE')
     OR has_column_privilege('evidence_scanner', 'evidence_references', 'updated_at', 'UPDATE') THEN
    RAISE EXCEPTION 'evidence_scanner has UPDATE access to protected evidence metadata';
  END IF;
  IF has_table_privilege('evidence_scanner', 'evidence_references', 'INSERT')
     OR has_table_privilege('evidence_scanner', 'evidence_references', 'DELETE') THEN
    RAISE EXCEPTION 'evidence_scanner must not insert or delete evidence records';
  END IF;
  IF NOT has_column_privilege('evidence_scanner', 'evidence_references', 'scan_claim_token', 'UPDATE')
     OR NOT has_column_privilege('evidence_scanner', 'evidence_references', 'scan_claimed_at', 'UPDATE')
     OR NOT has_column_privilege('evidence_scanner', 'evidence_references', 'scan_lease_expires_at', 'UPDATE')
     OR NOT has_column_privilege('evidence_scanner', 'evidence_references', 'scan_attempts', 'UPDATE') THEN
    RAISE EXCEPTION 'evidence_scanner lacks the narrowly scoped scan lease update privileges';
  END IF;
END $$;

-- Only the dedicated scanner role may advance evidence lifecycle state.
SET ROLE evidence_scanner;
BEGIN;
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
DO $rls$
BEGIN
  IF (SELECT count(*) FROM evidence_references) <> 2 THEN
    RAISE EXCEPTION 'tenant A scanner queue must contain exactly its two evidence records';
  END IF;
  IF EXISTS (SELECT 1 FROM evidence_references
              WHERE tenant_id = '22222222-2222-4222-8222-222222222222') THEN
    RAISE EXCEPTION 'tenant B evidence leaked into tenant A scanner queue';
  END IF;
  UPDATE evidence_references
     SET upload_status = 'quarantined', scan_status = 'error'
   WHERE tenant_id = '22222222-2222-4222-8222-222222222222';
  IF FOUND THEN
    RAISE EXCEPTION 'tenant A scanner modified tenant B evidence';
  END IF;
END $rls$;
SELECT set_config('app.tenant_id','22222222-2222-4222-8222-222222222222',true);
DO $rls$
BEGIN
  IF (SELECT count(*) FROM evidence_references) <> 1 THEN
    RAISE EXCEPTION 'tenant B scanner queue must contain exactly its own evidence record';
  END IF;
END $rls$;
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
-- Exercise the intended upload pipeline rather than jumping from pending to available.
UPDATE evidence_references
   SET upload_status = 'uploaded', uploaded_at = now()
 WHERE tenant_id = '11111111-1111-4111-8111-111111111111';
UPDATE evidence_references
   SET upload_status = 'quarantined'
 WHERE tenant_id = '11111111-1111-4111-8111-111111111111';

-- A scanner cannot bypass the lease API by writing a verdict or attempt counter directly.
DO $rls$
BEGIN
  BEGIN
    UPDATE evidence_references
       SET scan_status = 'clean'
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111';
    RAISE EXCEPTION 'scanner recorded a clean verdict without a lease';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;
  BEGIN
    UPDATE evidence_references
       SET scan_attempts = 99
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111';
    RAISE EXCEPTION 'scanner modified attempt counter without acquiring a lease';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;
END $rls$;

-- Invalid batch and lease parameters fail closed.
DO $rls$
BEGIN
  BEGIN
    PERFORM * FROM claim_evidence_scan_batch(0, 120);
    RAISE EXCEPTION 'zero-sized scanner batch was accepted';
  EXCEPTION WHEN invalid_parameter_value THEN
    NULL;
  END;
  BEGIN
    PERFORM * FROM claim_evidence_scan_batch(10, 10);
    RAISE EXCEPTION 'too-short scanner lease was accepted';
  EXCEPTION WHEN invalid_parameter_value THEN
    NULL;
  END;
END $rls$;

-- Atomic claim test: the first batch owns both rows; a second worker gets none
-- while the first worker's leases are still valid.
DO $rls$
DECLARE
  first_claim_count integer;
  second_claim_count integer;
BEGIN
  SELECT count(*) INTO first_claim_count
    FROM claim_evidence_scan_batch(10, 120);
  IF first_claim_count <> 2 THEN
    RAISE EXCEPTION 'first scanner worker should claim exactly two records, got %', first_claim_count;
  END IF;

  SELECT count(*) INTO second_claim_count
    FROM claim_evidence_scan_batch(10, 120);
  IF second_claim_count <> 0 THEN
    RAISE EXCEPTION 'second scanner worker duplicated an active claim';
  END IF;

  IF EXISTS (
    SELECT 1 FROM evidence_references
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
       AND (scan_status <> 'scanning' OR scan_claim_token IS NULL
            OR scan_lease_expires_at <= clock_timestamp() OR scan_attempts <> 1)
  ) THEN
    RAISE EXCEPTION 'scanner claim did not persist a valid lease and attempt count';
  END IF;
END $rls$;

-- The current owner can extend its active lease without rotating the fencing token
-- or incrementing attempts; a wrong token and the API role cannot renew it.
DO $rls$
DECLARE
  evidence_id uuid;
  claim_token uuid;
  old_attempts integer;
  old_expiry timestamptz;
  new_token uuid;
  new_attempts integer;
  new_expiry timestamptz;
BEGIN
  SELECT id, scan_claim_token, scan_attempts, scan_lease_expires_at
    INTO evidence_id, claim_token, old_attempts, old_expiry
    FROM evidence_references
   WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
     AND scan_status = 'scanning'
   ORDER BY created_at, id
   LIMIT 1;

  IF NOT renew_evidence_scan_lease(evidence_id, claim_token, 300) THEN
    RAISE EXCEPTION 'current scanner lease owner could not renew its active lease';
  END IF;

  SELECT scan_claim_token, scan_attempts, scan_lease_expires_at
    INTO new_token, new_attempts, new_expiry
    FROM evidence_references WHERE id = evidence_id;
  IF new_token <> claim_token OR new_attempts <> old_attempts OR new_expiry <= old_expiry THEN
    RAISE EXCEPTION 'lease renewal changed fencing token/attempt count or failed to extend expiry';
  END IF;

  IF renew_evidence_scan_lease(evidence_id, claim_token, 30) THEN
    RAISE EXCEPTION 'lease renewal shortened or failed to extend an existing lease';
  END IF;

  IF renew_evidence_scan_lease(evidence_id, '00000000-0000-4000-8000-000000000000', 300) THEN
    RAISE EXCEPTION 'lease renewal accepted a non-owner fencing token';
  END IF;
END $rls$;

-- A stale worker token must not be able to finalize a row.
DO $rls$
BEGIN
  UPDATE evidence_references
     SET scan_status = 'clean',
         scan_claim_token = NULL,
         scan_claimed_at = NULL,
         scan_lease_expires_at = NULL
   WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
     AND scan_status = 'scanning'
     AND scan_claim_token = '00000000-0000-4000-8000-000000000000';
  IF FOUND THEN
    RAISE EXCEPTION 'stale scan token unexpectedly finalized evidence';
  END IF;
END $rls$;

DO $rls$
BEGIN
  BEGIN
    UPDATE evidence_references
       SET upload_status = 'available',
           scan_status = 'malicious',
           scan_claim_token = NULL,
           scan_claimed_at = NULL,
           scan_lease_expires_at = NULL
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111';
    RAISE EXCEPTION 'scanner made malicious evidence available unexpectedly';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;
END $rls$;

-- Terminal-state regression: rejected evidence cannot be reactivated.
DO $rls$
BEGIN
  BEGIN
    UPDATE evidence_references
       SET upload_status = 'rejected',
           scan_status = 'malicious',
           scan_claim_token = NULL,
           scan_claimed_at = NULL,
           scan_lease_expires_at = NULL
     WHERE id = (
       SELECT id FROM evidence_references
        WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
        ORDER BY created_at
        LIMIT 1
     );
    UPDATE evidence_references
       SET upload_status = 'available', scan_status = 'clean'
     WHERE id = (
       SELECT id FROM evidence_references
        WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
        ORDER BY created_at
        LIMIT 1
     );
    RAISE EXCEPTION 'rejected evidence was reactivated unexpectedly';
  EXCEPTION WHEN check_violation THEN
    NULL;
  END;
END $rls$;

-- Finalization clears the lease; production workers must include the exact
-- returned claim token in this WHERE clause to fence off expired workers.
UPDATE evidence_references
   SET scan_status = 'clean',
       scan_claim_token = NULL,
       scan_claimed_at = NULL,
       scan_lease_expires_at = NULL
 WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
   AND scan_status = 'scanning'
   AND scan_claim_token IS NOT NULL;
UPDATE evidence_references
   SET upload_status = 'available'
 WHERE tenant_id = '11111111-1111-4111-8111-111111111111';
DO $$
BEGIN
  IF (SELECT count(*) FROM evidence_references
       WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
         AND upload_status = 'available' AND scan_status = 'clean') <> 2 THEN
    RAISE EXCEPTION 'dedicated scanner role could not mark both tenant-queue evidence records available';
  END IF;
  IF EXISTS (
    SELECT 1 FROM evidence_references
     WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
       AND (uploaded_at IS NULL OR updated_at < uploaded_at)
  ) THEN
    RAISE EXCEPTION 'scanner lifecycle trigger did not maintain uploaded_at/updated_at consistently';
  END IF;
END $$;
COMMIT;
RESET ROLE;
