-- Disposable CI database only. Run as postgres/superuser after applying migration.
\set ON_ERROR_STOP on

CREATE ROLE app_runtime NOLOGIN NOSUPERUSER NOBYPASSRLS;
GRANT USAGE ON SCHEMA public TO app_runtime;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO app_runtime;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO app_runtime;

INSERT INTO tenants (id, slug, display_name) VALUES
 ('11111111-1111-4111-8111-111111111111','rls-tenant-a','RLS Tenant A'),
 ('22222222-2222-4222-8222-222222222222','rls-tenant-b','RLS Tenant B');

INSERT INTO app_users (id, oidc_issuer, oidc_subject, email, display_name) VALUES
 ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','https://issuer.example.test/','subject-a','a@example.test','Test A'),
 ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb','https://issuer.example.test/','subject-b','b@example.test','Test B');

INSERT INTO memberships (tenant_id, user_id, role, status) VALUES
 ('11111111-1111-4111-8111-111111111111','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa','tenant_administrator','active'),
 ('22222222-2222-4222-8222-222222222222','bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb','tenant_administrator','active');

INSERT INTO engagements (id, tenant_id, name, created_by) VALUES
 ('aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa','11111111-1111-4111-8111-111111111111','Tenant A engagement','aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa'),
 ('bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb','22222222-2222-4222-8222-222222222222','Tenant B engagement','bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb');


INSERT INTO evidence_references (tenant_id, engagement_id, evidence_type, storage_object_key, original_filename, media_type, byte_size)
VALUES ('11111111-1111-4111-8111-111111111111','aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',
        'other','quarantine/11111111-1111-4111-8111-111111111111/ci-evidence-a','synthetic.txt','text/plain',12);

INSERT INTO assessment_reports (id, tenant_id, engagement_id, report_version, status, generated_by, generated_at)
VALUES ('cccccccc-3333-4333-8333-cccccccccccc','11111111-1111-4111-8111-111111111111',
        'aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa',1,'approved',
        'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',now());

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
  IF (SELECT count(*) FROM engagements) <> 1 THEN
    RAISE EXCEPTION 'tenant A should see exactly one engagement';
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

-- Only the dedicated scanner role may advance evidence lifecycle state.
SET ROLE evidence_scanner;
BEGIN;
SELECT set_config('app.tenant_id','11111111-1111-4111-8111-111111111111',true);
UPDATE evidence_references
   SET upload_status = 'available', scan_status = 'clean', uploaded_at = now()
 WHERE tenant_id = '11111111-1111-4111-8111-111111111111';
DO $$
BEGIN
  IF (SELECT count(*) FROM evidence_references
       WHERE tenant_id = '11111111-1111-4111-8111-111111111111'
         AND upload_status = 'available' AND scan_status = 'clean') <> 1 THEN
    RAISE EXCEPTION 'dedicated scanner role could not mark clean evidence available';
  END IF;
END $$;
COMMIT;
RESET ROLE;
