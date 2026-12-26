-- Permit active tenant engagement managers to create an engagement before
-- an engagement-level assignment can exist. Existing read/update visibility
-- remains governed by app_can_access_engagement().
BEGIN;

DROP POLICY IF EXISTS engagement_assignment_isolation ON engagements;

CREATE POLICY engagement_assignment_isolation ON engagements
  USING (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND app_can_access_engagement(tenant_id, id)
  )
  WITH CHECK (
    tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
    AND (
      app_can_access_engagement(tenant_id, id)
      OR EXISTS (
        SELECT 1
          FROM memberships m
         WHERE m.tenant_id = engagements.tenant_id
           AND m.user_id = nullif(current_setting('app.user_id', true), '')::uuid
           AND m.status = 'active'
           AND m.role IN ('tenant_administrator', 'engagement_manager')
      )
    )
  );

COMMENT ON POLICY engagement_assignment_isolation ON engagements IS
  'Reads and updates require engagement visibility; inserts additionally permit an active tenant administrator or engagement manager so the initial engagement can be created before assignments exist.';

COMMIT;
