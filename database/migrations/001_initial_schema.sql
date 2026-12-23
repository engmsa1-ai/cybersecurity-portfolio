-- DRAFT ONLY: PostgreSQL initial schema for the Enterprise Assessment Platform.
-- Review with a PostgreSQL/security engineer before any deployment.
-- The trusted API must set app.tenant_id transaction-locally after authorization.
-- Never accept tenant context directly from an untrusted client.

BEGIN;

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE tenants (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  slug text NOT NULL UNIQUE,
  display_name text NOT NULL,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','closed')),
  created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE app_users (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  oidc_issuer text NOT NULL,
  oidc_subject text NOT NULL,
  email text,
  display_name text,
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (oidc_issuer, oidc_subject)
);

CREATE TABLE memberships (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  user_id uuid NOT NULL REFERENCES app_users(id),
  role text NOT NULL CHECK (role IN (
    'tenant_administrator','engagement_manager','assessor','reviewer','client_viewer'
  )),
  status text NOT NULL DEFAULT 'active' CHECK (status IN ('invited','active','suspended','revoked')),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, user_id),
  UNIQUE (tenant_id, id)
);

CREATE TABLE engagements (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  name text NOT NULL,
  status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','active','in_review','completed','cancelled')),
  start_date date,
  end_date date,
  created_by uuid NOT NULL REFERENCES app_users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  CHECK (end_date IS NULL OR start_date IS NULL OR end_date >= start_date)
);

CREATE TABLE scope_items (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  engagement_id uuid NOT NULL,
  asset_alias text NOT NULL,
  asset_type text NOT NULL,
  scope_status text NOT NULL DEFAULT 'in_scope' CHECK (scope_status IN ('in_scope','out_of_scope','excluded')),
  notes text,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, engagement_id) REFERENCES engagements(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE control_definitions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  framework text NOT NULL,
  framework_version text NOT NULL,
  control_code text NOT NULL,
  title text NOT NULL,
  description text NOT NULL,
  active boolean NOT NULL DEFAULT true,
  UNIQUE (framework, framework_version, control_code)
);

CREATE TABLE control_assessments (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  engagement_id uuid NOT NULL,
  scope_item_id uuid,
  control_definition_id uuid NOT NULL REFERENCES control_definitions(id),
  maturity_level smallint CHECK (maturity_level BETWEEN 0 AND 5),
  status text NOT NULL DEFAULT 'not_assessed' CHECK (status IN ('not_assessed','in_progress','needs_improvement','meets_expectation','out_of_scope')),
  assessor_user_id uuid REFERENCES app_users(id),
  reviewer_user_id uuid REFERENCES app_users(id),
  assessed_at timestamptz,
  review_status text NOT NULL DEFAULT 'pending' CHECK (review_status IN ('pending','accepted','rejected')),
  notes text,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, engagement_id) REFERENCES engagements(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, scope_item_id) REFERENCES scope_items(tenant_id, id)
);

CREATE TABLE evidence_references (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  engagement_id uuid NOT NULL,
  control_assessment_id uuid,
  evidence_type text NOT NULL,
  storage_object_key text NOT NULL,
  original_filename text,
  media_type text,
  byte_size bigint CHECK (byte_size IS NULL OR byte_size >= 0),
  sha256_hex char(64),
  sensitivity text NOT NULL DEFAULT 'confidential' CHECK (sensitivity IN ('public','internal','confidential','restricted')),
  verification_status text NOT NULL DEFAULT 'unverified' CHECK (verification_status IN ('unverified','verified','rejected')),
  collected_at timestamptz,
  reviewed_by uuid REFERENCES app_users(id),
  reviewed_at timestamptz,
  retention_until timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, engagement_id) REFERENCES engagements(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, control_assessment_id) REFERENCES control_assessments(tenant_id, id),
  CHECK (sha256_hex IS NULL OR sha256_hex ~ '^[0-9a-f]{64}
);

CREATE TABLE findings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  engagement_id uuid NOT NULL,
  control_assessment_id uuid,
  title text NOT NULL,
  description text NOT NULL,
  severity text NOT NULL CHECK (severity IN ('informational','low','moderate','high','critical')),
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','accepted','in_remediation','resolved','closed')),
  likelihood smallint CHECK (likelihood BETWEEN 1 AND 5),
  impact smallint CHECK (impact BETWEEN 1 AND 5),
  owner_user_id uuid REFERENCES app_users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, engagement_id) REFERENCES engagements(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, control_assessment_id) REFERENCES control_assessments(tenant_id, id)
);

CREATE TABLE remediation_actions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  finding_id uuid NOT NULL,
  description text NOT NULL,
  owner_user_id uuid REFERENCES app_users(id),
  due_date date,
  status text NOT NULL DEFAULT 'planned' CHECK (status IN ('planned','in_progress','blocked','completed','cancelled')),
  completed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, finding_id) REFERENCES findings(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE assessment_reports (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  engagement_id uuid NOT NULL,
  report_version integer NOT NULL CHECK (report_version > 0),
  status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','in_review','approved','published','withdrawn')),
  storage_object_key text,
  generated_by uuid REFERENCES app_users(id),
  approved_by uuid REFERENCES app_users(id),
  generated_at timestamptz,
  approved_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, engagement_id, report_version),
  FOREIGN KEY (tenant_id, engagement_id) REFERENCES engagements(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE audit_events (
  id bigserial PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  actor_user_id uuid REFERENCES app_users(id),
  action text NOT NULL,
  resource_type text NOT NULL,
  resource_id uuid,
  occurred_at timestamptz NOT NULL DEFAULT now(),
  request_id text,
  outcome text NOT NULL CHECK (outcome IN ('success','denied','failure')),
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX memberships_user_status_idx ON memberships(user_id, status);
CREATE INDEX engagements_tenant_status_idx ON engagements(tenant_id, status);
CREATE INDEX scope_items_engagement_idx ON scope_items(tenant_id, engagement_id);
CREATE INDEX control_assessments_engagement_idx ON control_assessments(tenant_id, engagement_id);
CREATE INDEX evidence_engagement_idx ON evidence_references(tenant_id, engagement_id);
CREATE INDEX findings_engagement_status_idx ON findings(tenant_id, engagement_id, status);
CREATE INDEX remediation_finding_status_idx ON remediation_actions(tenant_id, finding_id, status);
CREATE INDEX reports_engagement_idx ON assessment_reports(tenant_id, engagement_id);
CREATE INDEX audit_tenant_time_idx ON audit_events(tenant_id, occurred_at DESC);

-- Tenant RLS is defense in depth, not a substitute for API authorization.
-- The API must set this value inside each transaction after resolving membership.
DO $rls$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'engagements','scope_items','control_assessments',
    'evidence_references','findings','remediation_actions','assessment_reports','audit_events'
  ] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON %I USING (tenant_id = nullif(current_setting(''app.tenant_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''app.tenant_id'', true), '''')::uuid)',
      t
    );
  END LOOP;
END
$rls$;

-- Membership bootstrap policy: the API sets app.user_id transaction-locally
-- only after resolving the authenticated OIDC subject to an active app_users row.
ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE memberships FORCE ROW LEVEL SECURITY;
CREATE POLICY membership_self_or_tenant ON memberships
  USING (
    user_id = nullif(current_setting('app.user_id', true), '')::uuid
    OR tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid
  )
  WITH CHECK (tenant_id = nullif(current_setting('app.tenant_id', true), '')::uuid);

COMMIT;

-- Deployment notes:
-- 1. Treat this as a draft until independently reviewed and tested.
-- 2. Apply only using a dedicated migration role and reviewed migration process.
-- 3. Runtime role must not own tables, bypass RLS, or have BYPASSRLS.
-- 4. Do not grant direct public access to storage_object_key or audit metadata.
-- 5. Configure tenant context with SET LOCAL app.tenant_id inside a transaction
--    only after the server verifies the user's active tenant membership.
)
);

CREATE TABLE findings (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  engagement_id uuid NOT NULL,
  control_assessment_id uuid,
  title text NOT NULL,
  description text NOT NULL,
  severity text NOT NULL CHECK (severity IN ('informational','low','moderate','high','critical')),
  status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','accepted','in_remediation','resolved','closed')),
  likelihood smallint CHECK (likelihood BETWEEN 1 AND 5),
  impact smallint CHECK (impact BETWEEN 1 AND 5),
  owner_user_id uuid REFERENCES app_users(id),
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, engagement_id) REFERENCES engagements(tenant_id, id) ON DELETE CASCADE,
  FOREIGN KEY (tenant_id, control_assessment_id) REFERENCES control_assessments(tenant_id, id)
);

CREATE TABLE remediation_actions (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  finding_id uuid NOT NULL,
  description text NOT NULL,
  owner_user_id uuid REFERENCES app_users(id),
  due_date date,
  status text NOT NULL DEFAULT 'planned' CHECK (status IN ('planned','in_progress','blocked','completed','cancelled')),
  completed_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  FOREIGN KEY (tenant_id, finding_id) REFERENCES findings(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE assessment_reports (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id uuid NOT NULL,
  engagement_id uuid NOT NULL,
  report_version integer NOT NULL CHECK (report_version > 0),
  status text NOT NULL DEFAULT 'draft' CHECK (status IN ('draft','in_review','approved','published','withdrawn')),
  storage_object_key text,
  generated_by uuid REFERENCES app_users(id),
  approved_by uuid REFERENCES app_users(id),
  generated_at timestamptz,
  approved_at timestamptz,
  created_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, id),
  UNIQUE (tenant_id, engagement_id, report_version),
  FOREIGN KEY (tenant_id, engagement_id) REFERENCES engagements(tenant_id, id) ON DELETE CASCADE
);

CREATE TABLE audit_events (
  id bigserial PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES tenants(id),
  actor_user_id uuid REFERENCES app_users(id),
  action text NOT NULL,
  resource_type text NOT NULL,
  resource_id uuid,
  occurred_at timestamptz NOT NULL DEFAULT now(),
  request_id text,
  outcome text NOT NULL CHECK (outcome IN ('success','denied','failure')),
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb
);

CREATE INDEX memberships_user_status_idx ON memberships(user_id, status);
CREATE INDEX engagements_tenant_status_idx ON engagements(tenant_id, status);
CREATE INDEX scope_items_engagement_idx ON scope_items(tenant_id, engagement_id);
CREATE INDEX control_assessments_engagement_idx ON control_assessments(tenant_id, engagement_id);
CREATE INDEX evidence_engagement_idx ON evidence_references(tenant_id, engagement_id);
CREATE INDEX findings_engagement_status_idx ON findings(tenant_id, engagement_id, status);
CREATE INDEX remediation_finding_status_idx ON remediation_actions(tenant_id, finding_id, status);
CREATE INDEX reports_engagement_idx ON assessment_reports(tenant_id, engagement_id);
CREATE INDEX audit_tenant_time_idx ON audit_events(tenant_id, occurred_at DESC);

-- Tenant RLS is defense in depth, not a substitute for API authorization.
-- The API must set this value inside each transaction after resolving membership.
DO $rls$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'memberships','engagements','scope_items','control_assessments',
    'evidence_references','findings','remediation_actions','assessment_reports','audit_events'
  ] LOOP
    EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('ALTER TABLE %I FORCE ROW LEVEL SECURITY', t);
    EXECUTE format(
      'CREATE POLICY tenant_isolation ON %I USING (tenant_id = nullif(current_setting(''app.tenant_id'', true), '''')::uuid) WITH CHECK (tenant_id = nullif(current_setting(''app.tenant_id'', true), '''')::uuid)',
      t
    );
  END LOOP;
END
$rls$;

COMMIT;

-- Deployment notes:
-- 1. Treat this as a draft until independently reviewed and tested.
-- 2. Apply only using a dedicated migration role and reviewed migration process.
-- 3. Runtime role must not own tables, bypass RLS, or have BYPASSRLS.
-- 4. Do not grant direct public access to storage_object_key or audit metadata.
-- 5. Configure tenant context with SET LOCAL app.tenant_id inside a transaction
--    only after the server verifies the user's active tenant membership.
