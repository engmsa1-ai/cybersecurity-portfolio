-- Exercise the append-only audit contract against the real audit_events table.
-- Run after all migrations on the disposable PostgreSQL CI database.
BEGIN;

DO $$
DECLARE
  fixture_tenant uuid := gen_random_uuid();
  fixture_user uuid := gen_random_uuid();
  fixture_event bigint;
  observed_action text;
BEGIN
  INSERT INTO tenants (id, slug, display_name)
  VALUES (fixture_tenant, 'audit-append-only-ci-' || fixture_tenant::text, 'Audit append-only CI fixture');

  INSERT INTO app_users (id, oidc_issuer, oidc_subject, status)
  VALUES (fixture_user, 'https://ci.example.invalid/issuer', 'audit-append-only-' || fixture_user::text, 'active');

  INSERT INTO audit_events
    (tenant_id, actor_user_id, action, resource_type, resource_id, outcome, metadata)
  VALUES
    (fixture_tenant, fixture_user, 'ci.audit.fixture', 'ci_fixture', gen_random_uuid(), 'success',
     '{"test":"append-only"}'::jsonb)
  RETURNING id INTO fixture_event;

  -- The trigger must reject UPDATE with SQLSTATE 42501.
  BEGIN
    UPDATE audit_events
       SET action = 'ci.audit.tampered'
     WHERE id = fixture_event;
    RAISE EXCEPTION 'audit_events UPDATE unexpectedly succeeded';
  EXCEPTION
    WHEN insufficient_privilege THEN
      NULL;
  END;

  SELECT action INTO observed_action
    FROM audit_events
   WHERE id = fixture_event;
  IF observed_action IS DISTINCT FROM 'ci.audit.fixture' THEN
    RAISE EXCEPTION 'audit event changed despite append-only UPDATE guard';
  END IF;

  -- The trigger must reject DELETE with SQLSTATE 42501.
  BEGIN
    DELETE FROM audit_events WHERE id = fixture_event;
    RAISE EXCEPTION 'audit_events DELETE unexpectedly succeeded';
  EXCEPTION
    WHEN insufficient_privilege THEN
      NULL;
  END;

  IF NOT EXISTS (SELECT 1 FROM audit_events WHERE id = fixture_event) THEN
    RAISE EXCEPTION 'audit event disappeared despite append-only DELETE guard';
  END IF;
END
$$;

-- Keep the disposable database clean for subsequent integration tests.
ROLLBACK;
