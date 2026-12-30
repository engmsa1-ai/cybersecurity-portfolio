-- Enforce the portal session lifetime policy at the database boundary as well
-- as in Rust. This protects against future writers that bypass session_store.
BEGIN;

ALTER TABLE portal_sessions
  ADD CONSTRAINT portal_session_maximum_lifetime
  CHECK (expires_at <= created_at + interval '12 hours') NOT VALID;

ALTER TABLE portal_sessions
  ADD CONSTRAINT portal_session_last_seen_before_expiry
  CHECK (last_seen_at < expires_at) NOT VALID;

ALTER TABLE portal_sessions
  VALIDATE CONSTRAINT portal_session_maximum_lifetime;

ALTER TABLE portal_sessions
  VALIDATE CONSTRAINT portal_session_last_seen_before_expiry;

COMMENT ON CONSTRAINT portal_session_maximum_lifetime ON portal_sessions IS
  'The database enforces the same 12-hour maximum absolute lifetime as the Rust session issuer.';
COMMENT ON CONSTRAINT portal_session_last_seen_before_expiry ON portal_sessions IS
  'Session activity timestamps must remain strictly earlier than absolute expiry.';

COMMIT;
