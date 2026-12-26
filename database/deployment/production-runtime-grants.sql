-- Production privilege baseline. Review against the deployed API routes before applying.
-- Run as a dedicated database administrator after migrations.
-- This script creates a NOLOGIN group role. Grant membership only to the
-- dedicated application login role through your approved secret-managed provisioning process.
BEGIN;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'assessment_api_runtime') THEN
    CREATE ROLE assessment_api_runtime
      NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
  END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO assessment_api_runtime;

-- The membership executor is a non-login, non-BYPASSRLS SECURITY DEFINER owner.
-- Expose only its two reviewed lifecycle entry points to the API runtime.
GRANT USAGE ON SCHEMA membership_private TO assessment_api_runtime;
GRANT EXECUTE ON FUNCTION membership_private.app_create_tenant_membership(uuid, uuid, text)
  TO assessment_api_runtime;
GRANT EXECUTE ON FUNCTION membership_private.app_update_tenant_membership(uuid, uuid, text, text)
  TO assessment_api_runtime;

GRANT SELECT, INSERT, UPDATE ON
  tenants, app_users, memberships, engagements, scope_items,
  control_assessments, findings, remediation_actions, assessment_reports,
  engagement_assignments
TO assessment_api_runtime;
GRANT EXECUTE ON FUNCTION app_can_access_engagement(uuid, uuid) TO assessment_api_runtime;
GRANT EXECUTE ON FUNCTION app_can_manage_engagement(uuid, uuid) TO assessment_api_runtime;
GRANT EXECUTE ON FUNCTION app_is_engagement_creator(uuid, uuid) TO assessment_api_runtime;
GRANT SELECT ON control_definitions TO assessment_api_runtime;

GRANT SELECT, INSERT ON evidence_references TO assessment_api_runtime;
GRANT SELECT, INSERT ON audit_events TO assessment_api_runtime;
GRANT USAGE, SELECT ON SEQUENCE audit_events_id_seq TO assessment_api_runtime;

-- Membership lifecycle changes are intentionally unavailable to the API runtime.
-- The current membership RLS policy is tenant-scoped for reads and is not an
-- administrator-only mutation policy; do not grant UPDATE until that workflow
-- has a dedicated authorization policy and route-level tests.
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON memberships FROM assessment_api_runtime;

REVOKE UPDATE, DELETE, TRUNCATE ON audit_events FROM assessment_api_runtime;
REVOKE UPDATE, DELETE, TRUNCATE ON evidence_references FROM assessment_api_runtime;

COMMIT;

-- Do not grant this role to a human account, migration owner, or public client.
-- Do not make the API login role an owner of any application table.
-- Verify with SET ROLE assessment_api_runtime in a disposable staging database.
-- The dedicated evidence_scanner role remains separate and must never be granted to the API.
