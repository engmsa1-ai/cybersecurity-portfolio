-- Serialize reviewer authorization checks with assignment grants and revocations.
-- The API runtime has SELECT-only access to assignments/memberships, so use a
-- transaction-scoped advisory lock rather than SELECT ... FOR UPDATE.
BEGIN;

CREATE OR REPLACE FUNCTION public.lock_engagement_assignment_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $function$
BEGIN
  PERFORM pg_catalog.pg_advisory_xact_lock(
    pg_catalog.hashtextextended(
      'engagement-assignment:' || NEW.tenant_id::text || ':' || NEW.engagement_id::text,
      0
    )
  );
  RETURN NEW;
END
$function$;

REVOKE ALL ON FUNCTION public.lock_engagement_assignment_mutation() FROM PUBLIC;

DROP TRIGGER IF EXISTS engagement_assignment_serialize
  ON public.engagement_assignments;

CREATE TRIGGER engagement_assignment_serialize
  BEFORE INSERT OR UPDATE OF membership_id, assignment_role, status
  ON public.engagement_assignments
  FOR EACH ROW
  EXECUTE FUNCTION public.lock_engagement_assignment_mutation();

COMMIT;
