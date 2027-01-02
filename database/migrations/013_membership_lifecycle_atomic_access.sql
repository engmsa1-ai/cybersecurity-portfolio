-- Atomic tenant-membership lifecycle with database-enforced authorization.
-- Runtime receives EXECUTE only; membership writes are performed by a restricted owner.
BEGIN;

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'membership_executor') THEN
    CREATE ROLE membership_executor NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'assessment_api_runtime') THEN
    CREATE ROLE assessment_api_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_roles
     WHERE rolname = 'membership_executor'
       AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls OR rolinherit OR rolreplication)
  ) THEN
    RAISE EXCEPTION 'membership roles must remain restricted NOLOGIN roles';
  END IF;
  IF EXISTS (
    SELECT 1
      FROM pg_auth_members membership
      JOIN pg_roles granted_role ON granted_role.oid = membership.roleid
      JOIN pg_roles member_role ON member_role.oid = membership.member
     WHERE granted_role.rolname = 'membership_executor'
       AND member_role.rolname = 'assessment_api_runtime'
  ) THEN
    RAISE EXCEPTION 'API runtime must not inherit membership executor privileges';
  END IF;
END
$roles$;

CREATE SCHEMA IF NOT EXISTS membership_private AUTHORIZATION membership_executor;
ALTER SCHEMA membership_private OWNER TO membership_executor;
REVOKE ALL ON SCHEMA membership_private FROM PUBLIC;
GRANT USAGE ON SCHEMA public, membership_private TO membership_executor, assessment_api_runtime;
GRANT SELECT ON public.memberships TO assessment_api_runtime;
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.memberships FROM assessment_api_runtime;

GRANT SELECT ON public.tenants, public.app_users TO membership_executor;
GRANT SELECT, INSERT, UPDATE ON public.memberships TO membership_executor;
GRANT INSERT ON public.audit_events TO membership_executor;
GRANT USAGE, SELECT ON SEQUENCE public.audit_events_id_seq TO membership_executor;

CREATE OR REPLACE FUNCTION membership_private.app_create_tenant_membership(
  p_tenant_id uuid,
  p_user_id uuid,
  p_role text
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, membership_private
AS $function$
DECLARE
  actor_id uuid;
  new_membership_id uuid;
BEGIN
  actor_id := nullif(current_setting('app.user_id', true), '')::uuid;
  IF p_tenant_id IS NULL
     OR p_tenant_id IS DISTINCT FROM nullif(current_setting('app.tenant_id', true), '')::uuid
     OR actor_id IS NULL
     OR p_user_id IS NULL
     OR p_role IS NULL
     OR p_role NOT IN ('tenant_administrator','engagement_manager','assessor','reviewer','client_viewer') THEN
    RAISE EXCEPTION 'invalid or unauthorized membership create request'
      USING ERRCODE = '42501';
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended('tenant-membership:' || p_tenant_id::text, 0)
  );

  IF NOT EXISTS (
    SELECT 1
      FROM public.tenants tenant
      JOIN public.memberships actor ON actor.tenant_id = tenant.id
      JOIN public.app_users actor_user ON actor_user.id = actor.user_id
     WHERE tenant.id = p_tenant_id
       AND tenant.status = 'active'
       AND actor.user_id = actor_id
       AND actor.status = 'active'
       AND actor.role = 'tenant_administrator'
       AND actor_user.status = 'active'
  ) THEN
    RAISE EXCEPTION 'active tenant administrator required'
      USING ERRCODE = '42501';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM public.app_users target
     WHERE target.id = p_user_id AND target.status = 'active'
  ) THEN
    RAISE EXCEPTION 'target account must exist and be active'
      USING ERRCODE = '23503';
  END IF;

  INSERT INTO public.memberships (tenant_id, user_id, role, status)
  VALUES (p_tenant_id, p_user_id, p_role, 'active')
  RETURNING id INTO new_membership_id;

  INSERT INTO public.audit_events (
    tenant_id, actor_user_id, action, resource_type, resource_id,
    request_id, outcome, metadata
  ) VALUES (
    p_tenant_id, actor_id, 'tenant.membership.created', 'membership',
    new_membership_id, nullif(current_setting('app.request_id', true), ''),
    'success', jsonb_build_object('user_id', p_user_id, 'role', p_role, 'status', 'active')
  );

  RETURN new_membership_id;
END
$function$;

CREATE OR REPLACE FUNCTION membership_private.app_update_tenant_membership(
  p_tenant_id uuid,
  p_membership_id uuid,
  p_role text,
  p_status text
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public, membership_private
AS $function$
DECLARE
  actor_id uuid;
  existing_role text;
  current_status text;
  target_user_id uuid;
  other_active_administrators bigint;
BEGIN
  actor_id := nullif(current_setting('app.user_id', true), '')::uuid;
  IF p_tenant_id IS NULL
     OR p_tenant_id IS DISTINCT FROM nullif(current_setting('app.tenant_id', true), '')::uuid
     OR actor_id IS NULL
     OR p_membership_id IS NULL
     OR p_role IS NULL
     OR p_status IS NULL
     OR p_role NOT IN ('tenant_administrator','engagement_manager','assessor','reviewer','client_viewer')
     OR p_status NOT IN ('active','suspended','revoked') THEN
    RAISE EXCEPTION 'invalid or unauthorized membership update request'
      USING ERRCODE = '42501';
  END IF;

  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended('tenant-membership:' || p_tenant_id::text, 0)
  );

  IF NOT EXISTS (
    SELECT 1
      FROM public.tenants tenant
      JOIN public.memberships actor ON actor.tenant_id = tenant.id
      JOIN public.app_users actor_user ON actor_user.id = actor.user_id
     WHERE tenant.id = p_tenant_id
       AND tenant.status = 'active'
       AND actor.user_id = actor_id
       AND actor.status = 'active'
       AND actor.role = 'tenant_administrator'
       AND actor_user.status = 'active'
  ) THEN
    RAISE EXCEPTION 'active tenant administrator required'
      USING ERRCODE = '42501';
  END IF;

  SELECT target.role, target.status, target.user_id
    INTO existing_role, current_status, target_user_id
    FROM public.memberships target
   WHERE target.tenant_id = p_tenant_id
     AND target.id = p_membership_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'membership not found in requested tenant'
      USING ERRCODE = 'P0002';
  END IF;

  IF existing_role = 'tenant_administrator'
     AND current_status = 'active'
     AND NOT (p_role = 'tenant_administrator' AND p_status = 'active') THEN
    SELECT count(*)
      INTO other_active_administrators
      FROM public.memberships other_admin
      JOIN public.app_users other_user ON other_user.id = other_admin.user_id
     WHERE other_admin.tenant_id = p_tenant_id
       AND other_admin.id <> p_membership_id
       AND other_admin.role = 'tenant_administrator'
       AND other_admin.status = 'active'
       AND other_user.status = 'active';

    IF other_active_administrators < 1 THEN
      RAISE EXCEPTION 'cannot remove the last active tenant administrator'
        USING ERRCODE = '42501';
    END IF;
  END IF;

  UPDATE public.memberships
     SET role = p_role, status = p_status
   WHERE tenant_id = p_tenant_id AND id = p_membership_id;

  INSERT INTO public.audit_events (
    tenant_id, actor_user_id, action, resource_type, resource_id,
    request_id, outcome, metadata
  ) VALUES (
    p_tenant_id, actor_id, 'tenant.membership.updated', 'membership',
    p_membership_id, nullif(current_setting('app.request_id', true), ''),
    'success', jsonb_build_object(
      'user_id', target_user_id,
      'previous_role', existing_role,
      'previous_status', current_status,
      'role', p_role,
      'status', p_status
    )
  );

  RETURN p_membership_id;
END
$function$;

ALTER FUNCTION membership_private.app_create_tenant_membership(uuid, uuid, text)
  OWNER TO membership_executor;
ALTER FUNCTION membership_private.app_update_tenant_membership(uuid, uuid, text, text)
  OWNER TO membership_executor;

REVOKE ALL ON FUNCTION membership_private.app_create_tenant_membership(uuid, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION membership_private.app_update_tenant_membership(uuid, uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION membership_private.app_create_tenant_membership(uuid, uuid, text)
  TO assessment_api_runtime;
GRANT EXECUTE ON FUNCTION membership_private.app_update_tenant_membership(uuid, uuid, text, text)
  TO assessment_api_runtime;

COMMENT ON FUNCTION membership_private.app_create_tenant_membership(uuid, uuid, text) IS
  'Creates an active membership only for an active account, under an active tenant administrator; records an append-only audit event.';
COMMENT ON FUNCTION membership_private.app_update_tenant_membership(uuid, uuid, text, text) IS
  'Updates membership role/status under an active tenant administrator, serializes tenant lifecycle changes, and prevents removal of the last active administrator.';

COMMIT;
