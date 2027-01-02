-- Extend the original report schema with fields used by the Rust review
-- rejection workflow, then grant the runtime only the columns it mutates.
BEGIN;

ALTER TABLE public.assessment_reports
  ADD COLUMN IF NOT EXISTS rejected_by uuid REFERENCES public.app_users(id),
  ADD COLUMN IF NOT EXISTS rejected_at timestamptz,
  ADD COLUMN IF NOT EXISTS rejection_reason text;

GRANT SELECT ON public.assessment_reports TO assessment_api_runtime;
GRANT INSERT (
  tenant_id, engagement_id, report_version, status, generated_by, generated_at
) ON public.assessment_reports TO assessment_api_runtime;
GRANT UPDATE (
  status, approved_by, approved_at, rejected_by, rejected_at, rejection_reason
) ON public.assessment_reports TO assessment_api_runtime;

GRANT SELECT ON public.engagement_assignments TO assessment_api_runtime;

-- These SECURITY DEFINER predicates are called by the RLS policies on the
-- report and assignment tables. They inspect data under their restricted owner.
GRANT EXECUTE ON FUNCTION public.app_can_access_engagement(uuid, uuid)
  TO assessment_api_runtime;
GRANT EXECUTE ON FUNCTION public.app_can_manage_engagement(uuid, uuid)
  TO assessment_api_runtime;

COMMIT;
