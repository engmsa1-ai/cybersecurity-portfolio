-- Disposable fixture for reviewer authorization versus assignment revocation races.
BEGIN;

INSERT INTO public.tenants (id, slug, display_name, status)
VALUES ('12121212-1212-4212-8212-121212121212',
        'reviewer-race-ci', 'Reviewer Assignment Race CI', 'active')
ON CONFLICT (id) DO UPDATE SET status = 'active';

INSERT INTO public.app_users (id, oidc_issuer, oidc_subject, email, status)
VALUES
  ('13131313-1313-4313-8313-131313131313', 'https://ci.example.invalid/', 'reviewer-race-admin', 'reviewer-race-admin@example.invalid', 'active'),
  ('14141414-1414-4414-8414-141414141414', 'https://ci.example.invalid/', 'reviewer-race-reviewer', 'reviewer-race-reviewer@example.invalid', 'active')
ON CONFLICT (id) DO UPDATE SET status = 'active';

INSERT INTO public.memberships (id, tenant_id, user_id, role, status)
VALUES
  ('15151515-1515-4515-8515-151515151515', '12121212-1212-4212-8212-121212121212',
   '13131313-1313-4313-8313-131313131313', 'tenant_administrator', 'active'),
  ('16161616-1616-4616-8616-161616161616', '12121212-1212-4212-8212-121212121212',
   '14141414-1414-4414-8414-141414141414', 'reviewer', 'active')
ON CONFLICT (id) DO UPDATE SET role = EXCLUDED.role, status = 'active';

INSERT INTO public.engagements (id, tenant_id, name, created_by)
VALUES ('17171717-1717-4717-8717-171717171717',
        '12121212-1212-4212-8212-121212121212',
        'Reviewer concurrency engagement',
        '13131313-1313-4313-8313-131313131313')
ON CONFLICT (id) DO NOTHING;

INSERT INTO public.assessment_reports (
  id, tenant_id, engagement_id, report_version, status, generated_by
)
VALUES ('18181818-1818-4818-8818-181818181818',
        '12121212-1212-4212-8212-121212121212',
        '17171717-1717-4717-8717-171717171717',
        1, 'in_review', '13131313-1313-4313-8313-131313131313')
ON CONFLICT (id) DO UPDATE SET status = 'in_review';

SELECT set_config('app.tenant_id', '12121212-1212-4212-8212-121212121212', true);
SELECT set_config('app.user_id', '13131313-1313-4313-8313-131313131313', true);
SELECT set_config('app.request_id', 'reviewer-race-fixture', true);

INSERT INTO public.engagement_assignments (
  id, tenant_id, engagement_id, membership_id, assignment_role,
  status, assigned_by_membership_id
)
VALUES ('19191919-1919-4919-8919-191919191919',
        '12121212-1212-4212-8212-121212121212',
        '17171717-1717-4717-8717-171717171717',
        '16161616-1616-4616-8616-161616161616',
        'reviewer', 'active',
        '15151515-1515-4515-8515-151515151515')
ON CONFLICT (id) DO UPDATE SET
  membership_id = EXCLUDED.membership_id,
  assignment_role = EXCLUDED.assignment_role,
  status = 'active',
  revoked_at = NULL,
  assigned_by_membership_id = EXCLUDED.assigned_by_membership_id;

COMMIT;
