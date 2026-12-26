-- Scope-item write authorization and append-only audit coverage.
-- Scope items are readable by assigned engagement members, but only the tenant
-- administrator or an explicitly assigned engagement manager may mutate them.
BEGIN;

DROP POLICY IF EXISTS engagement_assignment_isolation ON scope_items;
CREATE POLICY scope_items_read_assigned ON scope_items
  FOR SELECT
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, engagement_id)
  );
CREATE POLICY scope_items_insert_manager_only ON scope_items
  FOR INSERT
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_manage_engagement(tenant_id, engagement_id)
  );
CREATE POLICY scope_items_update_manager_only ON scope_items
  FOR UPDATE
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_manage_engagement(tenant_id, engagement_id)
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_manage_engagement(tenant_id, engagement_id)
  );

CREATE OR REPLACE FUNCTION protect_and_audit_scope_item()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $fn$
DECLARE
  event_action text;
BEGIN
  IF TG_OP = 'UPDATE' THEN
    IF NEW.id IS DISTINCT FROM OLD.id
       OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.engagement_id IS DISTINCT FROM OLD.engagement_id
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
      RAISE EXCEPTION 'scope item identity and parent engagement are immutable'
        USING ERRCODE = '23514';
    END IF;
    event_action := CASE
      WHEN OLD.scope_status IS DISTINCT FROM NEW.scope_status
           AND NEW.scope_status = 'excluded'
        THEN 'scope_item.excluded'
      ELSE 'scope_item.updated'
    END;
  ELSE
    event_action := 'scope_item.created';
  END IF;

  INSERT INTO public.audit_events (
    tenant_id, actor_user_id, action, resource_type, resource_id,
    request_id, outcome, metadata
  ) VALUES (
    NEW.tenant_id,
    nullif(current_setting('app.user_id', true), '')::uuid,
    event_action,
    'scope_item',
    NEW.id,
    nullif(current_setting('app.request_id', true), ''),
    'success',
    jsonb_build_object(
      'engagement_id', NEW.engagement_id,
      'asset_type', NEW.asset_type,
      'scope_status', NEW.scope_status,
      'previous_scope_status', CASE WHEN TG_OP = 'UPDATE' THEN OLD.scope_status ELSE NULL END
    )
  );
  RETURN NEW;
END
$fn$;

DROP TRIGGER IF EXISTS scope_items_audit_insert ON scope_items;
DROP TRIGGER IF EXISTS scope_items_audit_update ON scope_items;
CREATE TRIGGER scope_items_audit_insert
  AFTER INSERT ON scope_items
  FOR EACH ROW EXECUTE FUNCTION protect_and_audit_scope_item();
CREATE TRIGGER scope_items_audit_update
  BEFORE UPDATE ON scope_items
  FOR EACH ROW EXECUTE FUNCTION protect_and_audit_scope_item();

COMMENT ON POLICY scope_items_read_assigned ON scope_items IS
  'Scope items are visible only inside the active tenant and an engagement assigned to the caller.';
COMMENT ON POLICY scope_items_insert_manager_only ON scope_items IS
  'Only tenant administrators and explicitly assigned engagement managers may add scope items.';
COMMENT ON POLICY scope_items_update_manager_only ON scope_items IS
  'Only tenant administrators and explicitly assigned engagement managers may update or soft-exclude scope items.';
COMMENT ON FUNCTION protect_and_audit_scope_item() IS
  'Protects scope item identity and writes append-only audit events for creation, update, and exclusion.';

COMMIT;
