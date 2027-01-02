-- Integration tests for tenant membership lifecycle functions.
-- Run as the disposable PostgreSQL migration owner after all migrations.
BEGIN;

INSERT INTO public.tenants (id, slug, display_name, status)
VALUES
  ('11111111-1111-4111-8111-111111111111', 'membership-ci-a', 'Membership CI A', 'active'),
  ('22222222-2222-4222-8222-222222222222', 'membership-ci-b', 'Membership CI B', 'active')
ON CONFLICT (id) DO NOTHING;

INSERT INTO public.app_users (id, oidc_issuer, oidc_subject, email, status)
VALUES
  ('aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'https://ci.example.invalid/', 'membership-admin', 'admin@example.invalid', 'active'),
  ('bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb', 'https://ci.example.invalid/', 'membership-target', 'target@example.invalid', 'active'),
  ('cccccccc-cccc-4ccc-8ccc-cccccccccccc', 'https://ci.example.invalid/', 'membership-second-admin', 'admin2@example.invalid', 'active'),
  ('dddddddd-dddd-4ddd-8ddd-dddddddddddd', 'https://ci.example.invalid/', 'membership-nonadmin', 'member@example.invalid', 'active'),
  ('eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee', 'https://ci.example.invalid/', 'membership-cross-tenant', 'other@example.invalid', 'active')
ON CONFLICT (id) DO UPDATE SET status = EXCLUDED.status;

INSERT INTO public.memberships (id, tenant_id, user_id, role, status)
VALUES
  ('33333333-3333-4333-8333-333333333333', '11111111-1111-4111-8111-111111111111',
   'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', 'tenant_administrator', 'active'),
  ('44444444-4444-4444-8444-444444444444', '11111111-1111-4111-8111-111111111111',
   'dddddddd-dddd-4ddd-8ddd-dddddddddddd', 'assessor', 'active')
ON CONFLICT (id) DO NOTHING;

SET ROLE assessment_api_runtime;
SELECT set_config('app.tenant_id', '11111111-1111-4111-8111-111111111111', true);
SELECT set_config('app.user_id', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', true);
SELECT set_config('app.request_id', 'membership-lifecycle-ci', true);

DO $test$
DECLARE
  created_id uuid;
  duplicate_rejected boolean := false;
  non_admin_rejected boolean := false;
  cross_tenant_rejected boolean := false;
  last_admin_rejected boolean := false;
  invalid_role_rejected boolean := false;
BEGIN
  created_id := membership_private.app_create_tenant_membership(
    '11111111-1111-4111-8111-111111111111',
    'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
    'assessor'
  );
  IF created_id IS NULL THEN
    RAISE EXCEPTION 'membership create returned null';
  END IF;

  BEGIN
    PERFORM membership_private.app_create_tenant_membership(
      '11111111-1111-4111-8111-111111111111',
      'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
      'assessor'
    );
  EXCEPTION WHEN unique_violation THEN
    duplicate_rejected := true;
  END;
  IF NOT duplicate_rejected THEN
    RAISE EXCEPTION 'duplicate membership was not rejected';
  END IF;

  PERFORM set_config('app.user_id', 'dddddddd-dddd-4ddd-8ddd-dddddddddddd', true);
  BEGIN
    PERFORM membership_private.app_create_tenant_membership(
      '11111111-1111-4111-8111-111111111111',
      'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
      'assessor'
    );
  EXCEPTION WHEN insufficient_privilege THEN
    non_admin_rejected := true;
  END;
  IF NOT non_admin_rejected THEN
    RAISE EXCEPTION 'non-administrator membership create was not rejected';
  END IF;

  PERFORM set_config('app.user_id', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', true);
  PERFORM set_config('app.tenant_id', '22222222-2222-4222-8222-222222222222', true);
  BEGIN
    PERFORM membership_private.app_create_tenant_membership(
      '22222222-2222-4222-8222-222222222222',
      'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
      'assessor'
    );
  EXCEPTION WHEN insufficient_privilege THEN
    cross_tenant_rejected := true;
  END;
  IF NOT cross_tenant_rejected THEN
    RAISE EXCEPTION 'cross-tenant membership create was not rejected';
  END IF;

  PERFORM set_config('app.tenant_id', '11111111-1111-4111-8111-111111111111', true);
  BEGIN
    PERFORM membership_private.app_update_tenant_membership(
      '11111111-1111-4111-8111-111111111111',
      '33333333-3333-4333-8333-333333333333',
      'assessor',
      'active'
    );
  EXCEPTION WHEN insufficient_privilege THEN
    last_admin_rejected := true;
  END;
  IF NOT last_admin_rejected THEN
    RAISE EXCEPTION 'last active administrator demotion was not rejected';
  END IF;

  BEGIN
    PERFORM membership_private.app_create_tenant_membership(
      '11111111-1111-4111-8111-111111111111',
      'eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee',
      'platform_superuser'
    );
  EXCEPTION WHEN insufficient_privilege THEN
    invalid_role_rejected := true;
  END;
  IF NOT invalid_role_rejected THEN
    RAISE EXCEPTION 'invalid membership role was not rejected';
  END IF;

  PERFORM set_config('app.user_id', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa', true);
  created_id := membership_private.app_create_tenant_membership(
    '11111111-1111-4111-8111-111111111111',
    'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
    'tenant_administrator'
  );
  IF created_id IS NULL THEN
    RAISE EXCEPTION 'second administrator creation failed';
  END IF;

  PERFORM membership_private.app_update_tenant_membership(
    '11111111-1111-4111-8111-111111111111',
    '33333333-3333-4333-8333-333333333333',
    'assessor',
    'active'
  );
END
$test$;

RESET ROLE;

DO $audit$
BEGIN
  IF (SELECT count(*) FROM public.audit_events
       WHERE request_id = 'membership-lifecycle-ci'
         AND action IN ('tenant.membership.created', 'tenant.membership.updated')
         AND outcome = 'success') < 3 THEN
    RAISE EXCEPTION 'membership lifecycle audit events were not committed';
  END IF;
END
$audit$;

ROLLBACK;
