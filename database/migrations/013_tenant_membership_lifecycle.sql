-- Narrow tenant membership lifecycle boundary.
-- Runtime DML on memberships remains revoked; only these reviewed functions may write.
-- The migration owner must remain a controlled, non-runtime administrative identity.
BEGIN;

CREATE OR REPLACE FUNCTION public.app_create_tenant_membership(
  p_tenant_id uuid,
  p_target_user_id uuid,
  p_role text
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE
  v_actor_id uuid;
  v_membership_id uuid;
BEGIN
  v_actor_id := nullif(current_setting('app.user_id', true), '')::uuid;

  IF p_tenant_id IS NULL
     OR p_target_user_id IS NULL
     OR p_role NOT IN ('tenant_administrator','engagement_manager','assessor','reviewer','client_viewer')
     OR v_actor_id IS NULL
     OR nullif(current_setting('app.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id
     OR p_target_user_id = v_actor_id THEN
    RAISE EXCEPTION 'invalid or unauthorized membership creation request'
      USING ERRCODE = '42501';
  END IF;

  -- Serialize all lifecycle changes for this tenant. This lock also makes
  -- last-active-administrator checks safe against concurrent membership changes.
  PERFORM 1
    FROM public.tenants t
   WHERE t.id = p_tenant_id
     AND t.status = 'active'
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'active tenant required'
      USING ERRCODE = '42501';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM public.app_users u
     WHERE u.id = v_actor_id AND u.status = 'active'
  ) OR NOT EXISTS (
    SELECT 1 FROM public.memberships actor
     WHERE actor.tenant_id = p_tenant_id
       AND actor.user_id = v_actor_id
       AND actor.status = 'active'
       AND actor.role = 'tenant_administrator'
  ) THEN
    RAISE EXCEPTION 'active tenant administrator required'
      USING ERRCODE = '42501';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM public.app_users target
     WHERE target.id = p_target_user_id
       AND target.status = 'active'
  ) THEN
    RAISE EXCEPTION 'target account must be active'
      USING ERRCODE = '23514';
  END IF;

  INSERT INTO public.memberships (tenant_id, user_id, role, status)
  VALUES (p_tenant_id, p_target_user_id, p_role, 'active')
  RETURNING id INTO v_membership_id;

  INSERT INTO public.audit_events (
    tenant_id, actor_user_id, action, resource_type, resource_id,
    request_id, outcome, metadata
  ) VALUES (
    p_tenant_id, v_actor_id, 'tenant.membership.created', 'membership', v_membership_id,
    nullif(current_setting('app.request_id', true), ''), 'success',
    jsonb_build_object('target_user_id', p_target_user_id, 'role', p_role, 'status', 'active')
  );

  RETURN v_membership_id;
END
$fn$;

CREATE OR REPLACE FUNCTION public.app_update_tenant_membership(
  p_tenant_id uuid,
  p_membership_id uuid,
  p_new_role text,
  p_new_status text
)
RETURNS uuid
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $fn$
DECLARE
  v_actor_id uuid;
  v_target_user_id uuid;
  v_old_role text;
  v_old_status text;
  v_membership_id uuid;
  v_active_admins bigint;
BEGIN
  v_actor_id := nullif(current_setting('app.user_id', true), '')::uuid;

  IF p_tenant_id IS NULL
     OR p_membership_id IS NULL
     OR p_new_role NOT IN ('tenant_administrator','engagement_manager','assessor','reviewer','client_viewer')
     OR p_new_status NOT IN ('active','suspended','revoked')
     OR v_actor_id IS NULL
     OR nullif(current_setting('app.tenant_id', true), '')::uuid IS DISTINCT FROM p_tenant_id THEN
    RAISE EXCEPTION 'invalid or unauthorized membership update request'
      USING ERRCODE = '42501';
  END IF;

  -- Keep the same lock order in both lifecycle functions.
  PERFORM 1
    FROM public.tenants t
   WHERE t.id = p_tenant_id
     AND t.status = 'active'
   FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'active tenant required'
      USING ERRCODE = '42501';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM public.app_users u
     WHERE u.id = v_actor_id AND u.status = 'active'
  ) OR NOT EXISTS (
    SELECT 1 FROM public.memberships actor
     WHERE actor.tenant_id = p_tenant_id
       AND actor.user_id = v_actor_id
       AND actor.status = 'active'
       AND actor.role = 'tenant_administrator'
  ) THEN
    RAISE EXCEPTION 'active tenant administrator required'
      USING ERRCODE = '42501';
  END IF;

  SELECT target.user_id, target.role, target.status, target.id
    INTO v_target_user_id, v_old_role, v_old_status, v_membership_id
    FROM public.memberships target
   WHERE target.tenant_id = p_tenant_id
     AND target.id = p_membership_id
   FOR UPDATE;

  IF NOT FOUND THEN
    RAISE EXCEPTION 'target membership not found'
      USING ERRCODE = '42501';
  END IF;

  -- A caller may suspend or revoke their own membership only if another
  -- active administrator remains. Changing one's own role is never allowed.
  IF v_target_user_id = v_actor_id AND p_new_role IS DISTINCT FROM v_old_role THEN
    RAISE EXCEPTION 'self role changes are prohibited'
      USING ERRCODE = '42501';
  END IF;

  IF v_old_role = 'tenant_administrator'
     AND v_old_status = 'active'
     AND (p_new_role <> 'tenant_administrator' OR p_new_status <> 'active') THEN
    SELECT count(*) INTO v_active_admins
      FROM public.memberships m
     WHERE m.tenant_id = p_tenant_id
       AND m.role = 'tenant_administrator'
       AND m.status = 'active';

    IF v_active_admins <= 1 THEN
      RAISE EXCEPTION 'the last active tenant administrator cannot be suspended, revoked, or demoted'
        USING ERRCODE = '23514';
    END IF;
  END IF;

  IF v_old_role = p_new_role AND v_old_status = p_new_status THEN
    RETURN v_membership_id;
  END IF;

  UPDATE public.memberships
     SET role = p_new_role,
         status = p_new_status
   WHERE tenant_id = p_tenant_id
     AND id = p_membership_id;

  INSERT INTO public.audit_events (
    tenant_id, actor_user_id, action, resource_type, resource_id,
    request_id, outcome, metadata
  ) VALUES (
    p_tenant_id, v_actor_id, 'tenant.membership.updated', 'membership', v_membership_id,
    nullif(current_setting('app.request_id', true), ''), 'success',
    jsonb_build_object(
      'target_user_id', v_target_user_id,
      'previous_role', v_old_role,
      'new_role', p_new_role,
      'previous_status', v_old_status,
      'new_status', p_new_status
    )
  );

  RETURN v_membership_id;
END
$fn$;

REVOKE ALL ON FUNCTION public.app_create_tenant_membership(uuid, uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.app_update_tenant_membership(uuid, uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.app_create_tenant_membership(uuid, uuid, text) TO assessment_api_runtime;
GRANT EXECUTE ON FUNCTION public.app_update_tenant_membership(uuid, uuid, text, text) TO assessment_api_runtime;

COMMENT ON FUNCTION public.app_create_tenant_membership(uuid, uuid, text) IS
  'Creates an active membership for another active account, only for a verified tenant administrator; appends an audit event in the same transaction.';
COMMENT ON FUNCTION public.app_update_tenant_membership(uuid, uuid, text, text) IS
  'Updates membership role/status for a verified tenant administrator; serializes tenant lifecycle changes, prevents self-role changes, and protects the last active administrator.';

COMMIT;
