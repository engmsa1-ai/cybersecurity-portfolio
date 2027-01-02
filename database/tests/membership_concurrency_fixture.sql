-- Disposable fixture for the concurrent last-administrator protection test.
BEGIN;

INSERT INTO public.tenants (id, slug, display_name, status)
VALUES ('77777777-7777-4777-8777-777777777777',
        'membership-concurrency-ci', 'Membership Concurrency CI', 'active')
ON CONFLICT (id) DO UPDATE SET status = 'active';

INSERT INTO public.app_users (id, oidc_issuer, oidc_subject, email, status)
VALUES
  ('88888888-8888-4888-8888-888888888888', 'https://ci.example.invalid/', 'membership-race-admin-one', 'race-admin-one@example.invalid', 'active'),
  ('99999999-9999-4999-8999-999999999999', 'https://ci.example.invalid/', 'membership-race-admin-two', 'race-admin-two@example.invalid', 'active')
ON CONFLICT (id) DO UPDATE SET status = 'active';

INSERT INTO public.memberships (id, tenant_id, user_id, role, status)
VALUES
  ('aaaaaaaa-1111-4111-8111-111111111111', '77777777-7777-4777-8777-777777777777',
   '88888888-8888-4888-8888-888888888888', 'tenant_administrator', 'active'),
  ('bbbbbbbb-2222-4222-8222-222222222222', '77777777-7777-4777-8777-777777777777',
   '99999999-9999-4999-8999-999999999999', 'tenant_administrator', 'active')
ON CONFLICT (id) DO UPDATE
  SET role = 'tenant_administrator', status = 'active';

COMMIT;
