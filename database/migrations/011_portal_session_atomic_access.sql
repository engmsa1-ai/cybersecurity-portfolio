-- Restrict portal session storage to narrowly scoped SECURITY DEFINER functions.
-- Runtime credentials receive EXECUTE only; raw session/CSRF tokens remain outside PostgreSQL.
BEGIN;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'portal_session_executor') THEN
    CREATE ROLE portal_session_executor NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'portal_session_runtime') THEN
    CREATE ROLE portal_session_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_roles
     WHERE rolname IN ('portal_session_executor', 'portal_session_runtime')
       AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls OR rolinherit OR rolreplication)
  ) THEN
    RAISE EXCEPTION 'portal session roles must remain restricted NOLOGIN roles';
  END IF;
  IF EXISTS (
    SELECT 1
      FROM pg_auth_members membership
      JOIN pg_roles granted_role ON granted_role.oid = membership.roleid
      JOIN pg_roles member_role ON member_role.oid = membership.member
     WHERE granted_role.rolname = 'portal_session_executor'
       AND member_role.rolname = 'portal_session_runtime'
  ) THEN
    RAISE EXCEPTION 'portal session runtime must not inherit executor role';
  END IF;
END
$$;

ALTER TABLE public.portal_sessions OWNER TO portal_session_executor;
GRANT USAGE ON SCHEMA public TO portal_session_executor, portal_session_runtime;
GRANT SELECT ON TABLE public.app_users TO portal_session_executor;
GRANT SELECT, INSERT, UPDATE ON TABLE public.portal_sessions TO portal_session_executor;
REVOKE ALL ON TABLE public.portal_sessions FROM PUBLIC, portal_session_runtime;

ALTER TABLE public.portal_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.portal_sessions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS portal_session_executor_only ON public.portal_sessions;
CREATE POLICY portal_session_executor_only
  ON public.portal_sessions
  FOR ALL
  TO portal_session_executor
  USING (true)
  WITH CHECK (true);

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
DECLARE created_user_id uuid;
BEGIN
  IF octet_length(p_session_hash) IS DISTINCT FROM 32
     OR octet_length(p_csrf_hash) IS DISTINCT FROM 32
     OR p_user_id IS NULL
     OR p_lifetime_seconds NOT BETWEEN 1 AND 43200 THEN
    RAISE EXCEPTION 'invalid portal session input' USING ERRCODE = '22023';
  END IF;

  INSERT INTO public.portal_sessions
    (session_token_hash, user_id, csrf_token_hash, expires_at)
  SELECT p_session_hash, users.id, p_csrf_hash,
         clock_timestamp() + make_interval(secs => p_lifetime_seconds)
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
     SET last_seen_at = GREATEST(sessions.last_seen_at, clock_timestamp())
    FROM public.app_users AS users
   WHERE octet_length(p_session_hash) = 32
     AND sessions.session_token_hash = p_session_hash
     AND sessions.user_id = users.id
     AND sessions.revoked_at IS NULL
     AND sessions.expires_at > clock_timestamp()
     AND users.status = 'active'
  RETURNING sessions.user_id
$function$;

CREATE OR REPLACE FUNCTION public.portal_session_csrf_hash(p_session_hash bytea)
RETURNS bytea
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
  SELECT sessions.csrf_token_hash
    FROM public.portal_sessions AS sessions
    JOIN public.app_users AS users ON users.id = sessions.user_id
   WHERE octet_length(p_session_hash) = 32
     AND sessions.session_token_hash = p_session_hash
     AND sessions.revoked_at IS NULL
     AND sessions.expires_at > clock_timestamp()
     AND users.status = 'active'
$function$;

CREATE OR REPLACE FUNCTION public.portal_session_revoke(p_session_hash bytea)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
DECLARE changed_rows integer;
BEGIN
  IF octet_length(p_session_hash) IS DISTINCT FROM 32 THEN
    RETURN false;
  END IF;
  UPDATE public.portal_sessions
     SET revoked_at = clock_timestamp()
   WHERE session_token_hash = p_session_hash AND revoked_at IS NULL;
  GET DIAGNOSTICS changed_rows = ROW_COUNT;
  RETURN changed_rows = 1;
END
$function$;

CREATE OR REPLACE FUNCTION public.portal_session_revoke_user(p_user_id uuid)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
DECLARE changed_rows bigint;
BEGIN
  IF p_user_id IS NULL THEN
    RETURN 0;
  END IF;
  UPDATE public.portal_sessions
     SET revoked_at = clock_timestamp()
   WHERE user_id = p_user_id AND revoked_at IS NULL;
  GET DIAGNOSTICS changed_rows = ROW_COUNT;
  RETURN changed_rows;
END
$function$;

ALTER FUNCTION public.portal_session_create(bytea,uuid,bytea,integer) OWNER TO portal_session_executor;
ALTER FUNCTION public.portal_session_validate(bytea) OWNER TO portal_session_executor;
ALTER FUNCTION public.portal_session_csrf_hash(bytea) OWNER TO portal_session_executor;
ALTER FUNCTION public.portal_session_revoke(bytea) OWNER TO portal_session_executor;
ALTER FUNCTION public.portal_session_revoke_user(uuid) OWNER TO portal_session_executor;

REVOKE ALL ON FUNCTION public.portal_session_create(bytea,uuid,bytea,integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.portal_session_validate(bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.portal_session_csrf_hash(bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.portal_session_revoke(bytea) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.portal_session_revoke_user(uuid) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.portal_session_create(bytea,uuid,bytea,integer) TO portal_session_runtime;
GRANT EXECUTE ON FUNCTION public.portal_session_validate(bytea) TO portal_session_runtime;
GRANT EXECUTE ON FUNCTION public.portal_session_csrf_hash(bytea) TO portal_session_runtime;
GRANT EXECUTE ON FUNCTION public.portal_session_revoke(bytea) TO portal_session_runtime;
GRANT EXECUTE ON FUNCTION public.portal_session_revoke_user(uuid) TO portal_session_runtime;

COMMENT ON TABLE public.portal_sessions IS
  'Server-side portal sessions. Runtime access is restricted to five SECURITY DEFINER functions; raw session and CSRF tokens are never stored.';
COMMENT ON FUNCTION public.portal_session_validate(bytea) IS
  'Validates active, unexpired, unrevoked sessions and advances last_seen_at atomically.';
COMMENT ON FUNCTION public.portal_session_revoke(bytea) IS
  'Idempotently revokes one opaque portal session by its SHA-256 token digest.';

COMMIT;
