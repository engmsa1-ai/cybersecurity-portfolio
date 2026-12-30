-- Exercise portal session SECURITY DEFINER functions using the restricted runtime role.
-- Includes the exact maximum lifetime to catch database timestamp boundary drift.
BEGIN;

INSERT INTO public.app_users (id, oidc_issuer, oidc_subject, status)
VALUES (
  'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
  'https://ci.example.invalid/issuer',
  'portal-session-ci-user',
  'active'
)
ON CONFLICT (id) DO UPDATE SET status = 'active';

INSERT INTO public.app_users (id, oidc_issuer, oidc_subject, status)
VALUES (
  'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb',
  'https://ci.example.invalid/issuer',
  'portal-session-ci-disabled-user',
  'disabled'
)
ON CONFLICT (id) DO UPDATE SET status = 'disabled';

SET LOCAL ROLE portal_session_runtime;

DO $test$
DECLARE
  user_id uuid := 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  inactive_user_id uuid := 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  session_hash bytea := decode(repeat('31', 32), 'hex');
  expired_session_hash bytea := decode(repeat('51', 32), 'hex');
  inactive_session_hash bytea := decode(repeat('61', 32), 'hex');
  csrf_hash bytea := decode(repeat('42', 32), 'hex');
  created_user uuid;
  validated_user uuid;
  returned_csrf_hash bytea;
  created_at timestamptz;
  last_seen_at timestamptz;
  expires_at timestamptz;
  first_revoke boolean;
  second_revoke boolean;
BEGIN
  created_user := public.portal_session_create(
    session_hash, user_id, csrf_hash, 43200
  );

  IF created_user IS DISTINCT FROM user_id THEN
    RAISE EXCEPTION 'maximum-lifetime session was not created for the active user';
  END IF;

  -- Inspect protected table state only as the migration owner; the runtime
  -- role is intentionally limited to the SECURITY DEFINER function surface.
  RESET ROLE;
  SELECT sessions.created_at, sessions.last_seen_at, sessions.expires_at
    INTO created_at, last_seen_at, expires_at
    FROM public.portal_sessions AS sessions
   WHERE sessions.session_token_hash = session_hash;
  SET LOCAL ROLE portal_session_runtime;

  IF created_at IS NULL
     OR last_seen_at IS DISTINCT FROM created_at
     OR expires_at IS DISTINCT FROM created_at + interval '12 hours' THEN
    RAISE EXCEPTION 'session creation timestamps do not share one exact 12-hour boundary';
  END IF;

  validated_user := public.portal_session_validate(session_hash);
  IF validated_user IS DISTINCT FROM user_id THEN
    RAISE EXCEPTION 'newly created session did not validate';
  END IF;

  RESET ROLE;
  SELECT sessions.last_seen_at, sessions.expires_at
    INTO last_seen_at, expires_at
    FROM public.portal_sessions AS sessions
   WHERE sessions.session_token_hash = session_hash;
  SET LOCAL ROLE portal_session_runtime;

  IF last_seen_at IS NULL OR last_seen_at >= expires_at THEN
    RAISE EXCEPTION 'session validation moved last_seen_at to or beyond expires_at';
  END IF;

  returned_csrf_hash := public.portal_session_csrf_hash(session_hash);
  IF returned_csrf_hash IS DISTINCT FROM csrf_hash THEN
    RAISE EXCEPTION 'session CSRF digest did not match the stored digest';
  END IF;

  first_revoke := public.portal_session_revoke(session_hash);
  second_revoke := public.portal_session_revoke(session_hash);
  IF first_revoke IS DISTINCT FROM true OR second_revoke IS DISTINCT FROM false THEN
    RAISE EXCEPTION 'session revocation is not idempotent';
  END IF;

  validated_user := public.portal_session_validate(session_hash);
  IF validated_user IS NOT NULL THEN
    RAISE EXCEPTION 'revoked session unexpectedly validated';
  END IF;

  IF public.portal_session_csrf_hash(session_hash) IS NOT NULL THEN
    RAISE EXCEPTION 'revoked session unexpectedly returned a CSRF digest';
  END IF;

  created_user := public.portal_session_create(
    inactive_session_hash, inactive_user_id, csrf_hash, 60
  );
  IF created_user IS NOT NULL THEN
    RAISE EXCEPTION 'inactive local account unexpectedly received a portal session';
  END IF;

  created_user := public.portal_session_create(
    expired_session_hash, user_id, csrf_hash, 1
  );
  IF created_user IS DISTINCT FROM user_id THEN
    RAISE EXCEPTION 'short-lived session could not be created';
  END IF;

  PERFORM pg_sleep(1.1);
  validated_user := public.portal_session_validate(expired_session_hash);
  IF validated_user IS NOT NULL THEN
    RAISE EXCEPTION 'expired session unexpectedly validated';
  END IF;
END
$test$;

ROLLBACK;
