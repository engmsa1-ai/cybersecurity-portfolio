-- Record every trusted evidence scanner lifecycle transition in the append-only audit trail.
-- The trigger is the only write path; the scanner role receives no direct audit_events grant.
BEGIN;

CREATE OR REPLACE FUNCTION record_evidence_lifecycle_transition()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
BEGIN
  INSERT INTO public.audit_events
    (tenant_id, actor_user_id, action, resource_type, resource_id,
     request_id, outcome, metadata)
  VALUES
    (
      NEW.tenant_id,
      NULLIF(current_setting('app.user_id', true), '')::uuid,
      'evidence.lifecycle_updated',
      'evidence_reference',
      NEW.id,
      NULLIF(current_setting('app.request_id', true), ''),
      'success',
      jsonb_build_object(
        'previous_upload_status', OLD.upload_status,
        'upload_status', NEW.upload_status,
        'previous_scan_status', OLD.scan_status,
        'scan_status', NEW.scan_status,
        'uploaded_at', NEW.uploaded_at
      )
    );

  RETURN NEW;
END
$function$;

-- Trigger execution does not require application roles to invoke this function directly.
REVOKE ALL ON FUNCTION record_evidence_lifecycle_transition() FROM PUBLIC;

DROP TRIGGER IF EXISTS evidence_lifecycle_audit ON evidence_references;
CREATE TRIGGER evidence_lifecycle_audit
  AFTER UPDATE OF upload_status, scan_status, uploaded_at
  ON evidence_references
  FOR EACH ROW
  WHEN (
    OLD.upload_status IS DISTINCT FROM NEW.upload_status
    OR OLD.scan_status IS DISTINCT FROM NEW.scan_status
    OR OLD.uploaded_at IS DISTINCT FROM NEW.uploaded_at
  )
  EXECUTE FUNCTION record_evidence_lifecycle_transition();

COMMENT ON FUNCTION record_evidence_lifecycle_transition() IS
  'Writes non-sensitive before/after lifecycle metadata to the append-only audit trail for each scanner transition.';

COMMIT;
