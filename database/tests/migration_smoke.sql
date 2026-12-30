-- Read-only structural smoke assertions after applying all ordered migrations.
-- Run with psql -v ON_ERROR_STOP=1 against a disposable PostgreSQL database.
DO $$
DECLARE
  required_table text;
  required_constraint text;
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

  IF EXISTS (
    SELECT 1 FROM pg_policies
     WHERE schemaname = 'public'
       AND tablename = 'oidc_login_transactions'
  ) THEN
    RAISE EXCEPTION 'OIDC login transaction table must remain deny-by-default until reviewed access functions exist';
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

END
$$;
