-- Narrow, one-time access path for OIDC authorization transactions.
-- Runtime callers receive EXECUTE on two SECURITY DEFINER functions only;
-- direct table access remains unavailable. The function owner is NOLOGIN and
-- NOBYPASSRLS, and FORCE RLS remains enabled with a policy scoped to that owner.
BEGIN;

DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'oidc_transaction_executor') THEN
    CREATE ROLE oidc_transaction_executor NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'oidc_transaction_runtime') THEN
    CREATE ROLE oidc_transaction_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;

  IF EXISTS (
    SELECT 1 FROM pg_roles
     WHERE rolname IN ('oidc_transaction_executor', 'oidc_transaction_runtime')
       AND (rolcanlogin OR rolsuper OR rolcreatedb OR rolcreaterole OR rolbypassrls OR rolinherit OR rolreplication)
  ) THEN
    RAISE EXCEPTION 'OIDC transaction roles must remain NOLOGIN, non-superuser, non-owner-privileged, and NOBYPASSRLS';
  END IF;
  IF EXISTS (
    SELECT 1
      FROM pg_auth_members membership
      JOIN pg_roles granted_role ON granted_role.oid = membership.roleid
      JOIN pg_roles member_role ON member_role.oid = membership.member
     WHERE granted_role.rolname = 'oidc_transaction_executor'
       AND member_role.rolname = 'oidc_transaction_runtime'
  ) THEN
    RAISE EXCEPTION 'OIDC runtime role must not be a member of the executor role';
  END IF;
END
$$;

ALTER TABLE public.oidc_login_transactions OWNER TO oidc_transaction_executor;
GRANT USAGE ON SCHEMA public TO oidc_transaction_executor, oidc_transaction_runtime;
GRANT SELECT, INSERT, UPDATE ON TABLE public.oidc_login_transactions TO oidc_transaction_executor;
REVOKE ALL ON TABLE public.oidc_login_transactions FROM PUBLIC, oidc_transaction_runtime;

DROP POLICY IF EXISTS oidc_transaction_executor_only ON public.oidc_login_transactions;
CREATE POLICY oidc_transaction_executor_only
  ON public.oidc_login_transactions
  FOR ALL
  TO oidc_transaction_executor
  USING (true)
  WITH CHECK (true);

CREATE OR REPLACE FUNCTION public.oidc_create_login_transaction(
  p_state_hash bytea,
  p_nonce_hash bytea,
  p_pkce_verifier_envelope bytea,
  p_encryption_key_id text,
  p_lifetime_seconds integer
)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
BEGIN
  IF octet_length(p_state_hash) IS DISTINCT FROM 32
     OR octet_length(p_nonce_hash) IS DISTINCT FROM 32
     OR octet_length(p_pkce_verifier_envelope) < 71
     OR p_encryption_key_id IS NULL
     OR length(p_encryption_key_id) NOT BETWEEN 1 AND 64
     OR p_lifetime_seconds NOT BETWEEN 1 AND 600 THEN
    RAISE EXCEPTION 'invalid OIDC login transaction input'
      USING ERRCODE = '22023';
  END IF;

  INSERT INTO public.oidc_login_transactions (
    state_hash,
    nonce_hash,
    pkce_verifier_envelope,
    encryption_key_id,
    created_at,
    expires_at
  ) VALUES (
    p_state_hash,
    p_nonce_hash,
    p_pkce_verifier_envelope,
    p_encryption_key_id,
    clock_timestamp(),
    clock_timestamp() + make_interval(secs => p_lifetime_seconds)
  );
END
$function$;

CREATE OR REPLACE FUNCTION public.oidc_consume_login_transaction(
  p_state_hash bytea,
  p_nonce_hash bytea
)
RETURNS TABLE (
  encryption_key_id text,
  pkce_verifier_envelope bytea
)
LANGUAGE sql
SECURITY DEFINER
SET search_path = pg_catalog, public
AS $function$
  UPDATE public.oidc_login_transactions AS transaction_row
     SET consumed_at = clock_timestamp()
   WHERE transaction_row.state_hash = p_state_hash
     AND transaction_row.nonce_hash = p_nonce_hash
     AND transaction_row.consumed_at IS NULL
     AND transaction_row.expires_at > clock_timestamp()
  RETURNING transaction_row.encryption_key_id,
            transaction_row.pkce_verifier_envelope
$function$;

ALTER FUNCTION public.oidc_create_login_transaction(bytea, bytea, bytea, text, integer)
  OWNER TO oidc_transaction_executor;
ALTER FUNCTION public.oidc_consume_login_transaction(bytea, bytea)
  OWNER TO oidc_transaction_executor;

REVOKE ALL ON FUNCTION public.oidc_create_login_transaction(bytea, bytea, bytea, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.oidc_consume_login_transaction(bytea, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.oidc_create_login_transaction(bytea, bytea, bytea, text, integer)
  TO oidc_transaction_runtime;
GRANT EXECUTE ON FUNCTION public.oidc_consume_login_transaction(bytea, bytea)
  TO oidc_transaction_runtime;

COMMENT ON FUNCTION public.oidc_create_login_transaction(bytea, bytea, bytea, text, integer) IS
  'Creates a short-lived OIDC transaction. EXECUTE is granted only to oidc_transaction_runtime; verifier must already be AEAD-encrypted by the application.';
COMMENT ON FUNCTION public.oidc_consume_login_transaction(bytea, bytea) IS
  'Atomically consumes an unexpired OIDC transaction once, matching both state and nonce hashes; concurrent/replayed calls return zero rows.';

COMMIT;
