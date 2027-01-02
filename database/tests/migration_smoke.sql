-- Read-only structural smoke assertions after applying all ordered migrations.
-- Run with psql -v ON_ERROR_STOP=1 against a disposable PostgreSQL database.
DO $$
DECLARE
  required_table text;
  required_constraint text;
  report_status_constraint text;
BEGIN
  FOREACH required_table IN ARRAY ARRAY[
    'tenants','app_users','memberships','engagements','scope_items',
    'control_definitions','control_assessments','evidence_references',
    'findings','remediation_actions','assessment_reports','audit_events',
    'engagement_assignments','portal_sessions','oidc_login_transactions'
  ] LOOP
    IF to_regclass(format('public.%I', required_table)) IS NULL THEN
      RAISE EXCEPTION 'required table missing: %', required_table;
    END IF;
  END LOOP;

  FOREACH required_constraint IN ARRAY ARRAY[
    'portal_session_token_hash_length',
    'portal_session_csrf_hash_length',
    'portal_session_expiry_after_creation',
    'portal_session_last_seen_after_creation',
    'portal_session_maximum_lifetime',
    'portal_session_last_seen_before_expiry'
  ] LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_constraint
       WHERE conname = required_constraint
         AND convalidated
    ) THEN
      RAISE EXCEPTION 'required validated constraint missing: %', required_constraint;
    END IF;
  END LOOP;

  IF NOT EXISTS (
    SELECT 1 FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relname = 'engagements'
      AND c.relrowsecurity
      AND c.relforcerowsecurity
  ) THEN
    RAISE EXCEPTION 'engagements must have RLS enabled and forced';
  END IF;

  SELECT lower(pg_get_constraintdef(oid))
    INTO report_status_constraint
    FROM pg_constraint
   WHERE conrelid = 'public.assessment_reports'::regclass
     AND conname = 'assessment_reports_status_check'
     AND contype = 'c'
     AND convalidated;

  IF report_status_constraint IS NULL
     OR position('rejected' IN report_status_constraint) = 0
     OR position('withdrawn' IN report_status_constraint) = 0 THEN
    RAISE EXCEPTION 'assessment report status constraint must validate rejected and withdrawn lifecycle states';
  END IF;

  IF has_table_privilege('assessment_api_runtime', 'public.audit_events', 'INSERT')
     OR has_table_privilege('assessment_api_runtime', 'public.audit_events', 'UPDATE')
     OR has_table_privilege('assessment_api_runtime', 'public.audit_events', 'DELETE')
     OR has_table_privilege('assessment_api_runtime', 'public.audit_events', 'TRUNCATE') THEN
    RAISE EXCEPTION 'API runtime must not mutate audit_events directly';
  END IF;

  IF NOT has_function_privilege(
       'assessment_api_runtime',
       'public.app_record_report_audit(uuid,text)',
       'EXECUTE'
     ) THEN
    RAISE EXCEPTION 'API runtime must execute the restricted report audit function';
  END IF;

  IF NOT has_function_privilege(
       'assessment_api_runtime',
       'public.app_record_audit_event(text,text,uuid,jsonb)',
       'EXECUTE'
     ) THEN
    RAISE EXCEPTION 'API runtime must execute the centralized audit event function';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM pg_proc p
      CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl_entry
     WHERE p.oid = 'public.app_record_audit_event(text,text,uuid,jsonb)'::regprocedure
       AND acl_entry.grantee = 0
       AND acl_entry.privilege_type = 'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'PUBLIC must not execute the centralized audit event function';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_proc p
     WHERE p.oid = 'public.app_record_audit_event(text,text,uuid,jsonb)'::regprocedure
       AND p.prosecdef
       AND p.proowner = 'report_audit_executor'::regrole
       AND 'search_path=pg_catalog, public' = ANY(p.proconfig)
  ) THEN
    RAISE EXCEPTION 'centralized audit function must use restricted SECURITY DEFINER execution';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM pg_proc p
      CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl_entry
     WHERE p.oid = 'public.app_record_report_audit(uuid,text)'::regprocedure
       AND acl_entry.grantee = 0
       AND acl_entry.privilege_type = 'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'PUBLIC must not execute the report audit function';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_proc p
     WHERE p.oid = 'public.app_record_report_audit(uuid,text)'::regprocedure
       AND p.prosecdef
       AND p.proowner = 'report_audit_executor'::regrole
       AND 'search_path=pg_catalog, public' = ANY(p.proconfig)
  ) THEN
    RAISE EXCEPTION 'report audit function security mismatch: owner=%, security_definer=%, config=%',
      (SELECT pg_get_userbyid(p.proowner) FROM pg_proc p
        WHERE p.oid = 'public.app_record_report_audit(uuid,text)'::regprocedure),
      (SELECT p.prosecdef FROM pg_proc p
        WHERE p.oid = 'public.app_record_report_audit(uuid,text)'::regprocedure),
      (SELECT p.proconfig FROM pg_proc p
        WHERE p.oid = 'public.app_record_report_audit(uuid,text)'::regprocedure);
  END IF;

  IF has_table_privilege('report_audit_executor', 'public.audit_events', 'UPDATE')
     OR has_table_privilege('report_audit_executor', 'public.audit_events', 'DELETE')
     OR has_table_privilege('report_audit_executor', 'public.audit_events', 'TRUNCATE') THEN
    RAISE EXCEPTION 'report audit executor must have append-only privileges';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
     WHERE tgname = 'audit_events_append_only'
       AND NOT tgisinternal
  ) THEN
    RAISE EXCEPTION 'append-only audit trigger missing';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
     WHERE tgname = 'evidence_scanner_actor_guard'
       AND NOT tgisinternal
  ) THEN
    RAISE EXCEPTION 'evidence scanner actor guard missing';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_trigger
     WHERE tgname = 'engagement_assignment_serialize'
       AND tgrelid = 'public.engagement_assignments'::regclass
       AND NOT tgisinternal
  ) THEN
    RAISE EXCEPTION 'engagement assignment serialization trigger missing';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_proc p
     WHERE p.oid = 'public.lock_engagement_assignment_mutation()'::regprocedure
       AND NOT p.prosecdef
       AND 'search_path=pg_catalog, public' = ANY(p.proconfig)
  ) THEN
    RAISE EXCEPTION 'engagement assignment serialization trigger function contract mismatch';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'evidence_scanner'
                 AND NOT rolsuper AND NOT rolbypassrls) THEN
    RAISE EXCEPTION 'evidence_scanner role must be non-superuser and NOBYPASSRLS';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_proc p
    JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public'
      AND p.proname = 'app_can_access_engagement'
      AND p.prosecdef
  ) THEN
    RAISE EXCEPTION 'SECURITY DEFINER engagement access function missing';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relname = 'oidc_login_transactions'
      AND c.relrowsecurity
      AND c.relforcerowsecurity
  ) THEN
    RAISE EXCEPTION 'OIDC login transaction table must have RLS enabled and forced';
  END IF;

  FOREACH required_constraint IN ARRAY ARRAY[
    'oidc_login_state_hash_length',
    'oidc_login_nonce_hash_length',
    'oidc_login_pkce_envelope_minimum_length',
    'oidc_login_encryption_key_id_length',
    'oidc_login_expiry_after_creation',
    'oidc_login_maximum_lifetime',
    'oidc_login_consumption_after_creation',
    'oidc_login_consumption_before_expiry'
  ] LOOP
    IF NOT EXISTS (
      SELECT 1 FROM pg_constraint
       WHERE conname = required_constraint
         AND convalidated
    ) THEN
      RAISE EXCEPTION 'required validated OIDC transaction constraint missing: %', required_constraint;
    END IF;
  END LOOP;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
     WHERE schemaname = 'public'
       AND tablename = 'oidc_login_transactions'
       AND policyname = 'oidc_transaction_executor_only'
       AND roles = ARRAY['oidc_transaction_executor']::name[]
       AND cmd = 'ALL'
  ) THEN
    RAISE EXCEPTION 'OIDC transaction table must have only the narrowly scoped executor policy';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_roles
     WHERE rolname = 'oidc_transaction_executor'
       AND NOT rolcanlogin AND NOT rolsuper AND NOT rolbypassrls
       AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolinherit
  ) OR NOT EXISTS (
    SELECT 1 FROM pg_roles
     WHERE rolname = 'oidc_transaction_runtime'
       AND NOT rolcanlogin AND NOT rolsuper AND NOT rolbypassrls
       AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolinherit
  ) THEN
    RAISE EXCEPTION 'OIDC transaction roles must be restricted NOLOGIN roles';
  END IF;

  IF has_table_privilege('oidc_transaction_runtime',
                         'public.oidc_login_transactions', 'SELECT')
     OR has_table_privilege('oidc_transaction_runtime',
                            'public.oidc_login_transactions', 'INSERT')
     OR has_table_privilege('oidc_transaction_runtime',
                            'public.oidc_login_transactions', 'UPDATE')
     OR has_table_privilege('oidc_transaction_runtime',
                            'public.oidc_login_transactions', 'DELETE') THEN
    RAISE EXCEPTION 'OIDC runtime role must not have direct table privileges';
  END IF;

  IF NOT has_function_privilege(
       'oidc_transaction_runtime',
       'public.oidc_create_login_transaction(bytea,bytea,bytea,text,integer)',
       'EXECUTE'
     ) OR NOT has_function_privilege(
       'oidc_transaction_runtime',
       'public.oidc_consume_login_transaction(bytea,bytea)',
       'EXECUTE'
     ) THEN
    RAISE EXCEPTION 'OIDC runtime role must have EXECUTE on both transaction functions';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM pg_proc p
      CROSS JOIN LATERAL aclexplode(
        COALESCE(p.proacl, acldefault('f', p.proowner))
      ) acl_entry
     WHERE p.oid IN (
       'public.oidc_create_login_transaction(bytea,bytea,bytea,text,integer)'::regprocedure,
       'public.oidc_consume_login_transaction(bytea,bytea)'::regprocedure
     )
       AND acl_entry.grantee = 0
       AND acl_entry.privilege_type = 'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'PUBLIC must not execute OIDC transaction functions';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM pg_proc p
     WHERE p.oid IN (
       'public.oidc_create_login_transaction(bytea,bytea,bytea,text,integer)'::regprocedure,
       'public.oidc_consume_login_transaction(bytea,bytea)'::regprocedure
     )
       AND (NOT p.prosecdef
         OR p.proowner <> 'oidc_transaction_executor'::regrole
         OR NOT ('search_path=pg_catalog, public' = ANY(p.proconfig)))
  ) THEN
    RAISE EXCEPTION 'OIDC transaction functions must be SECURITY DEFINER with fixed search_path and restricted owner';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM pg_class c
      CROSS JOIN LATERAL aclexplode(
        COALESCE(c.relacl, acldefault('r', c.relowner))
      ) acl_entry
     WHERE c.oid = 'public.oidc_login_transactions'::regclass
       AND acl_entry.grantee = 0
       AND acl_entry.privilege_type IN ('SELECT','INSERT','UPDATE','DELETE')
  ) THEN
    RAISE EXCEPTION 'PUBLIC must not have privileges on OIDC login transactions';
  END IF;


  IF NOT EXISTS (
    SELECT 1 FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname = 'public'
      AND c.relname = 'portal_sessions'
      AND c.relrowsecurity
      AND c.relforcerowsecurity
  ) THEN
    RAISE EXCEPTION 'portal_sessions must have RLS enabled and forced';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM pg_policies
     WHERE schemaname = 'public'
       AND tablename = 'portal_sessions'
       AND policyname = 'portal_session_executor_only'
       AND roles = ARRAY['portal_session_executor']::name[]
       AND cmd = 'ALL'
  ) THEN
    RAISE EXCEPTION 'portal session table must have only the executor policy';
  END IF;

  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'portal_session_executor'
                 AND NOT rolcanlogin AND NOT rolsuper AND NOT rolbypassrls
                 AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolinherit)
     OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'portal_session_runtime'
                 AND NOT rolcanlogin AND NOT rolsuper AND NOT rolbypassrls
                 AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolinherit) THEN
    RAISE EXCEPTION 'portal session roles must remain restricted NOLOGIN roles';
  END IF;

  IF has_table_privilege('portal_session_runtime', 'public.portal_sessions', 'SELECT')
     OR has_table_privilege('portal_session_runtime', 'public.portal_sessions', 'INSERT')
     OR has_table_privilege('portal_session_runtime', 'public.portal_sessions', 'UPDATE')
     OR has_table_privilege('portal_session_runtime', 'public.portal_sessions', 'DELETE') THEN
    RAISE EXCEPTION 'portal session runtime must not have direct table privileges';
  END IF;

  IF has_schema_privilege('portal_session_executor', 'public', 'CREATE')
     OR has_schema_privilege('portal_session_runtime', 'public', 'CREATE') THEN
    RAISE EXCEPTION 'portal session roles must not retain CREATE on public schema';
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

  IF NOT has_function_privilege('portal_session_runtime',
       'public.portal_session_create(bytea,uuid,bytea,integer)', 'EXECUTE')
     OR NOT has_function_privilege('portal_session_runtime',
       'public.portal_session_validate(bytea)', 'EXECUTE')
     OR NOT has_function_privilege('portal_session_runtime',
       'public.portal_session_csrf_hash(bytea)', 'EXECUTE')
     OR NOT has_function_privilege('portal_session_runtime',
       'public.portal_session_revoke(bytea)', 'EXECUTE')
 THEN
    RAISE EXCEPTION 'portal session runtime must have EXECUTE on all lifecycle functions';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM pg_proc p
     WHERE p.oid IN (
       'public.portal_session_create(bytea,uuid,bytea,integer)'::regprocedure,
       'public.portal_session_validate(bytea)'::regprocedure,
       'public.portal_session_csrf_hash(bytea)'::regprocedure,
       'public.portal_session_revoke(bytea)'::regprocedure
     )
       AND (NOT p.prosecdef OR p.proowner <> (SELECT oid FROM pg_roles WHERE rolname = 'portal_session_executor'))
  ) THEN
    RAISE EXCEPTION 'portal session functions must be SECURITY DEFINER and owned by the restricted executor';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM pg_proc p
     WHERE p.oid IN (
       'public.portal_session_create(bytea,uuid,bytea,integer)'::regprocedure,
       'public.portal_session_validate(bytea)'::regprocedure,
       'public.portal_session_csrf_hash(bytea)'::regprocedure,
       'public.portal_session_revoke(bytea)'::regprocedure
     )
       AND NOT ('search_path=pg_catalog, public' = ANY(p.proconfig))
  ) THEN
    RAISE EXCEPTION 'portal session functions must pin search_path';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM pg_proc p
      CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl_entry
     WHERE p.oid IN (
       'public.portal_session_create(bytea,uuid,bytea,integer)'::regprocedure,
       'public.portal_session_validate(bytea)'::regprocedure,
       'public.portal_session_csrf_hash(bytea)'::regprocedure,
       'public.portal_session_revoke(bytea)'::regprocedure
     )
       AND acl_entry.grantee = 0
       AND acl_entry.privilege_type = 'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'PUBLIC must not execute portal session functions';
  END IF;

  IF to_regprocedure('public.portal_session_revoke_user(uuid)') IS NOT NULL THEN
    RAISE EXCEPTION 'unrestricted account-wide portal session revocation must not be exposed';
  END IF;

  IF position(
       'session_created_at' IN pg_get_functiondef(
         'public.portal_session_create(bytea,uuid,bytea,integer)'::regprocedure
       )
     ) = 0 THEN
    RAISE EXCEPTION 'portal session creation must use one captured timestamp for all lifecycle timestamps';
  END IF;

  IF position(
       'LEAST' IN upper(pg_get_functiondef(
         'public.portal_session_validate(bytea)'::regprocedure
       ))
     ) = 0 THEN
    RAISE EXCEPTION 'portal session validation must clamp last_seen_at below absolute expiry';
  END IF;

  IF NOT has_table_privilege('portal_session_executor', 'public.app_users', 'SELECT')
     OR NOT has_table_privilege('portal_session_executor', 'public.portal_sessions', 'SELECT')
     OR NOT has_table_privilege('portal_session_executor', 'public.portal_sessions', 'INSERT')
     OR NOT has_table_privilege('portal_session_executor', 'public.portal_sessions', 'UPDATE') THEN
    RAISE EXCEPTION 'portal session executor is missing its minimum table privileges';
  END IF;

  IF (SELECT c.relowner FROM pg_class c
       JOIN pg_namespace n ON n.oid = c.relnamespace
      WHERE n.nspname = 'public' AND c.relname = 'portal_sessions')
     <> (SELECT oid FROM pg_roles WHERE rolname = 'portal_session_executor') THEN
    RAISE EXCEPTION 'portal_sessions must be owned by the restricted executor';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM pg_proc p
      CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl_entry
     WHERE p.oid IN (
       'public.portal_session_create(bytea,uuid,bytea,integer)'::regprocedure,
       'public.portal_session_validate(bytea)'::regprocedure,
       'public.portal_session_csrf_hash(bytea)'::regprocedure,
       'public.portal_session_revoke(bytea)'::regprocedure
     )
       AND acl_entry.grantee = 0
       AND acl_entry.privilege_type = 'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'PUBLIC must not execute portal session functions';
  END IF;


  IF NOT EXISTS (
    SELECT 1 FROM pg_roles
     WHERE rolname = 'membership_executor'
       AND NOT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb
       AND NOT rolcreaterole AND NOT rolbypassrls AND NOT rolinherit
  ) THEN
    RAISE EXCEPTION 'membership executor must remain a restricted NOLOGIN role';
  END IF;

  IF NOT has_function_privilege(
       'assessment_api_runtime',
       'membership_private.app_create_tenant_membership(uuid,uuid,text)',
       'EXECUTE'
     ) OR NOT has_function_privilege(
       'assessment_api_runtime',
       'membership_private.app_update_tenant_membership(uuid,uuid,text,text)',
       'EXECUTE'
     ) THEN
    RAISE EXCEPTION 'API runtime must have EXECUTE on both membership lifecycle functions';
  END IF;

  IF has_table_privilege('assessment_api_runtime', 'public.memberships', 'INSERT')
     OR has_table_privilege('assessment_api_runtime', 'public.memberships', 'UPDATE')
     OR has_table_privilege('assessment_api_runtime', 'public.memberships', 'DELETE')
     OR has_table_privilege('assessment_api_runtime', 'public.memberships', 'TRUNCATE') THEN
    RAISE EXCEPTION 'API runtime must not mutate memberships directly';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM pg_proc p
      CROSS JOIN LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) acl_entry
     WHERE p.oid IN (
       'membership_private.app_create_tenant_membership(uuid,uuid,text)'::regprocedure,
       'membership_private.app_update_tenant_membership(uuid,uuid,text,text)'::regprocedure
     )
       AND acl_entry.grantee = 0
       AND acl_entry.privilege_type = 'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'PUBLIC must not execute membership lifecycle functions';
  END IF;

  IF EXISTS (
    SELECT 1
      FROM pg_proc p
     WHERE p.oid IN (
       'membership_private.app_create_tenant_membership(uuid,uuid,text)'::regprocedure,
       'membership_private.app_update_tenant_membership(uuid,uuid,text,text)'::regprocedure
     )
       AND (NOT p.prosecdef
         OR p.proowner <> 'membership_executor'::regrole
         OR NOT ('search_path=pg_catalog, public, membership_private' = ANY(p.proconfig)))
  ) THEN
    RAISE EXCEPTION 'membership lifecycle functions must be SECURITY DEFINER with fixed search_path and restricted owner';
  END IF;


  IF NOT has_table_privilege('assessment_api_runtime', 'public.assessment_reports', 'SELECT')
     OR NOT has_table_privilege('assessment_api_runtime', 'public.engagement_assignments', 'SELECT')
     OR NOT has_column_privilege('assessment_api_runtime', 'public.assessment_reports', 'tenant_id', 'INSERT')
     OR NOT has_column_privilege('assessment_api_runtime', 'public.assessment_reports', 'engagement_id', 'INSERT')
     OR NOT has_column_privilege('assessment_api_runtime', 'public.assessment_reports', 'report_version', 'INSERT')
     OR NOT has_column_privilege('assessment_api_runtime', 'public.assessment_reports', 'status', 'UPDATE')
     OR NOT has_column_privilege('assessment_api_runtime', 'public.assessment_reports', 'approved_by', 'UPDATE')
     OR NOT has_column_privilege('assessment_api_runtime', 'public.assessment_reports', 'rejected_by', 'UPDATE') THEN
    RAISE EXCEPTION 'API runtime is missing least-privilege report workflow access';
  END IF;

  IF has_table_privilege('assessment_api_runtime', 'public.assessment_reports', 'DELETE')
     OR has_table_privilege('assessment_api_runtime', 'public.engagement_assignments', 'INSERT')
     OR has_table_privilege('assessment_api_runtime', 'public.engagement_assignments', 'UPDATE')
     OR has_table_privilege('assessment_api_runtime', 'public.engagement_assignments', 'DELETE')
     OR NOT has_function_privilege(
       'assessment_api_runtime',
       'public.app_can_access_engagement(uuid,uuid)',
       'EXECUTE'
     )
     OR NOT has_function_privilege(
       'assessment_api_runtime',
       'public.app_can_manage_engagement(uuid,uuid)',
       'EXECUTE'
     ) THEN
    RAISE EXCEPTION 'API runtime report/assignment privileges exceed or miss the reviewed policy';
  END IF;

END$$;
