-- Verify the database transaction contract used by the Rust Findings handlers:
-- a finding mutation and its audit event commit together, and a failed audit insert
-- rolls the finding mutation back. Run after all migrations on disposable PostgreSQL.
BEGIN;

DO $$
DECLARE
  fixture_tenant uuid := gen_random_uuid();
  fixture_actor uuid := gen_random_uuid();
  fixture_engagement uuid := gen_random_uuid();
  failed_finding uuid;
  committed_finding uuid;
  committed_audit_count integer;
BEGIN
  INSERT INTO tenants (id, slug, display_name)
  VALUES (fixture_tenant, 'finding-audit-ci-' || fixture_tenant::text, 'Finding audit CI fixture');

  INSERT INTO app_users (id, oidc_issuer, oidc_subject, status)
  VALUES (fixture_actor, 'https://ci.example.invalid/issuer',
          'finding-audit-' || fixture_actor::text, 'active');

  INSERT INTO engagements (id, tenant_id, name, status, created_by)
  VALUES (fixture_engagement, fixture_tenant, 'Finding audit transaction fixture',
          'active', fixture_actor);

  -- The nested PL/pgSQL block is a subtransaction. The invalid audit actor
  -- must roll back the finding INSERT when its FK constraint fails.
  BEGIN
    INSERT INTO findings
      (tenant_id, engagement_id, title, description, severity)
    VALUES
      (fixture_tenant, fixture_engagement, 'Atomicity failure fixture',
       'This finding must roll back when its audit insert fails.', 'high')
    RETURNING id INTO failed_finding;

    INSERT INTO audit_events
      (tenant_id, actor_user_id, action, resource_type, resource_id, outcome)
    VALUES
      (fixture_tenant, gen_random_uuid(), 'finding.created', 'finding',
       failed_finding, 'success');

    RAISE EXCEPTION 'audit insert unexpectedly accepted an unknown actor';
  EXCEPTION
    WHEN foreign_key_violation THEN
      NULL;
  END;

  IF failed_finding IS NULL THEN
    RAISE EXCEPTION 'atomicity fixture did not create a finding before audit failure';
  END IF;

  IF EXISTS (SELECT 1 FROM findings WHERE id = failed_finding) THEN
    RAISE EXCEPTION 'finding survived failed audit insertion; transaction atomicity is broken';
  END IF;

  -- A valid finding and its audit row must both be visible in the same transaction.
  INSERT INTO findings
    (tenant_id, engagement_id, title, description, severity)
  VALUES
    (fixture_tenant, fixture_engagement, 'Atomicity success fixture',
     'The finding and audit event must be committed together.', 'moderate')
  RETURNING id INTO committed_finding;

  INSERT INTO audit_events
    (tenant_id, actor_user_id, action, resource_type, resource_id, outcome)
  VALUES
    (fixture_tenant, fixture_actor, 'finding.created', 'finding',
     committed_finding, 'success');

  SELECT count(*) INTO committed_audit_count
    FROM audit_events
   WHERE tenant_id = fixture_tenant
     AND resource_type = 'finding'
     AND resource_id = committed_finding
     AND action = 'finding.created'
     AND actor_user_id = fixture_actor;

  IF committed_audit_count <> 1 THEN
    RAISE EXCEPTION 'expected exactly one matching finding.created audit event, found %',
      committed_audit_count;
  END IF;

  IF NOT EXISTS (SELECT 1 FROM findings WHERE id = committed_finding) THEN
    RAISE EXCEPTION 'valid finding mutation is missing';
  END IF;

  -- A failed update audit must roll the UPDATE itself back.
  BEGIN
    UPDATE findings SET severity = 'critical'
     WHERE id = committed_finding AND tenant_id = fixture_tenant;

    INSERT INTO audit_events
      (tenant_id, actor_user_id, action, resource_type, resource_id, outcome)
    VALUES
      (fixture_tenant, gen_random_uuid(), 'finding.updated', 'finding',
       committed_finding, 'success');

    RAISE EXCEPTION 'update audit insert unexpectedly accepted an unknown actor';
  EXCEPTION
    WHEN foreign_key_violation THEN
      NULL;
  END;

  IF (SELECT severity FROM findings WHERE id = committed_finding) IS DISTINCT FROM 'moderate' THEN
    RAISE EXCEPTION 'finding UPDATE survived failed audit insertion';
  END IF;

  UPDATE findings SET severity = 'high'
   WHERE id = committed_finding AND tenant_id = fixture_tenant;

  INSERT INTO audit_events
    (tenant_id, actor_user_id, action, resource_type, resource_id, outcome)
  VALUES
    (fixture_tenant, fixture_actor, 'finding.updated', 'finding',
     committed_finding, 'success');

  IF (SELECT count(*) FROM audit_events
       WHERE tenant_id = fixture_tenant
         AND resource_type = 'finding'
         AND resource_id = committed_finding
         AND action IN ('finding.created', 'finding.updated')
         AND actor_user_id = fixture_actor) <> 2 THEN
    RAISE EXCEPTION 'expected one create and one update audit event';
  END IF;

  IF (SELECT severity FROM findings WHERE id = committed_finding) IS DISTINCT FROM 'high' THEN
    RAISE EXCEPTION 'successful finding UPDATE is missing';
  END IF;
END
$$;

ROLLBACK;
