-- Correct timestamp-boundary races in portal session creation and validation.
-- Use one captured timestamp for created_at, last_seen_at, and expires_at.
-- Clamp activity updates strictly below expires_at to preserve the validated
-- portal_session_last_seen_before_expiry constraint at the database boundary.
BEGIN;

CREATE OR REPLACE FUNCTION public.portal_session_create(
  p_session_hash bytea,
  p_user_id uuid,
  p_csrf_hash bytea,
  p_lifetime_seconds integer
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
DECLARE
  created_user_id uuid;
  session_created_at timestamptz := clock_timestamp();
BEGIN
  IF octet_length(p_session_hash) IS DISTINCT FROM 32
     OR octet_length(p_csrf_hash) IS DISTINCT FROM 32
     OR p_user_id IS NULL
     OR p_lifetime_seconds NOT BETWEEN 1 AND 43200 THEN
    RAISE EXCEPTION 'invalid portal session input' USING ERRCODE = '22023';
  END IF;

  INSERT INTO public.portal_sessions
    (session_token_hash, user_id, csrf_token_hash, created_at, last_seen_at, expires_at)
  SELECT p_session_hash, users.id, p_csrf_hash,
         session_created_at, session_created_at,
         session_created_at + make_interval(secs => p_lifetime_seconds)
    FROM public.app_users AS users
   WHERE users.id = p_user_id AND users.status = 'active'
  RETURNING user_id INTO created_user_id;

  RETURN created_user_id;
END
$function$;

CREATE OR REPLACE FUNCTION public.portal_session_validate(p_session_hash bytea)
RETURNS uuid
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
  UPDATE public.portal_sessions AS sessions
     SET last_seen_at = LEAST(
       GREATEST(sessions.last_seen_at, clock_timestamp()),
       sessions.expires_at - interval '1 microsecond'
     )
    FROM public.app_users AS users
   WHERE octet_length(p_session_hash) = 32
     AND sessions.session_token_hash = p_session_hash
     AND sessions.user_id = users.id
     AND sessions.revoked_at IS NULL
     AND sessions.expires_at > clock_timestamp()
     AND users.status = 'active'
  RETURNING sessions.user_id
$function$;

COMMENT ON FUNCTION public.portal_session_create(bytea,uuid,bytea,integer) IS
  'Creates a bounded opaque portal session using one captured database timestamp for creation and expiry, avoiding maximum-lifetime boundary drift.';
COMMENT ON FUNCTION public.portal_session_validate(bytea) IS
  'Validates active, unexpired, unrevoked sessions and clamps activity strictly before absolute expiry.';

COMMIT;
