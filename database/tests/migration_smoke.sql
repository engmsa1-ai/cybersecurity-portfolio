-- Read-only structural smoke assertions after applying migrations 001–008.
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
    'engagement_assignments','portal_sessions'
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
END
$$;
