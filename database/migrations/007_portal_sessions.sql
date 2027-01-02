-- Server-side browser session persistence for the Rust portal.
-- Store only SHA-256 digests of high-entropy opaque session and CSRF tokens.
-- This migration creates storage only; it does not enable login or grant access
-- to an application role. Deployment must grant narrowly scoped privileges to
-- the dedicated portal runtime database role after that role is provisioned.
BEGIN;

CREATE TABLE portal_sessions (
  session_token_hash bytea PRIMARY KEY,
  user_id uuid NOT NULL REFERENCES app_users(id) ON DELETE CASCADE,
  csrf_token_hash bytea NOT NULL,
  created_at timestamptz NOT NULL DEFAULT now(),
  last_seen_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  revoked_at timestamptz,
  CONSTRAINT portal_session_token_hash_length
    CHECK (octet_length(session_token_hash) = 32),
  CONSTRAINT portal_session_csrf_hash_length
    CHECK (octet_length(csrf_token_hash) = 32),
  CONSTRAINT portal_session_expiry_after_creation
    CHECK (expires_at > created_at),
  CONSTRAINT portal_session_last_seen_after_creation
    CHECK (last_seen_at >= created_at),
  CONSTRAINT portal_session_revocation_after_creation
    CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE INDEX portal_sessions_user_active_idx
  ON portal_sessions (user_id, expires_at)
  WHERE revoked_at IS NULL;

CREATE INDEX portal_sessions_expiry_idx
  ON portal_sessions (expires_at);

REVOKE ALL ON TABLE portal_sessions FROM PUBLIC;

COMMENT ON TABLE portal_sessions IS
  'Server-side portal sessions. Primary key and CSRF values are SHA-256 digests of cryptographically random tokens; raw tokens must never be stored. Access is reserved for a dedicated portal runtime role granted explicitly during deployment.';
COMMENT ON COLUMN portal_sessions.session_token_hash IS
  'SHA-256 digest of a high-entropy opaque cookie token; never store the raw cookie value.';
COMMENT ON COLUMN portal_sessions.csrf_token_hash IS
  'SHA-256 digest of a separately generated CSRF token bound to this session.';
COMMENT ON COLUMN portal_sessions.expires_at IS
  'Absolute session expiry. Expired or revoked rows must never authenticate a request.';

COMMIT;
