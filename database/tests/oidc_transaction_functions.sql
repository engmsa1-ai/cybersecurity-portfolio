-- Integration test for the least-privilege OIDC transaction functions.
-- Run after all migrations on a disposable PostgreSQL database.
-- Uses the runtime role, not a superuser, for all transaction operations.
BEGIN;
SET LOCAL ROLE oidc_transaction_runtime;

SELECT public.oidc_create_login_transaction(
  decode(repeat('11', 32), 'hex'),
  decode(repeat('22', 32), 'hex'),
  decode(repeat('ab', 71), 'hex'),
  'ci-test-key-v1',
  60
);

DO $test$
DECLARE
  returned_key_id text;
  returned_envelope bytea;
BEGIN
  SELECT encryption_key_id, pkce_verifier_envelope
    INTO returned_key_id, returned_envelope
    FROM public.oidc_consume_login_transaction(
      decode(repeat('11', 32), 'hex'),
      decode(repeat('23', 32), 'hex')
    );

  IF FOUND THEN
    RAISE EXCEPTION 'OIDC transaction was consumed with an incorrect nonce hash';
  END IF;

  SELECT encryption_key_id, pkce_verifier_envelope
    INTO returned_key_id, returned_envelope
    FROM public.oidc_consume_login_transaction(
      decode(repeat('11', 32), 'hex'),
      decode(repeat('22', 32), 'hex')
    );

  IF NOT FOUND THEN
    RAISE EXCEPTION 'valid OIDC transaction could not be consumed';
  END IF;

  IF returned_key_id <> 'ci-test-key-v1'
     OR octet_length(returned_envelope) <> 71 THEN
    RAISE EXCEPTION 'consumed OIDC transaction returned unexpected payload';
  END IF;

  SELECT encryption_key_id, pkce_verifier_envelope
    INTO returned_key_id, returned_envelope
    FROM public.oidc_consume_login_transaction(
      decode(repeat('11', 32), 'hex'),
      decode(repeat('22', 32), 'hex')
    );

  IF FOUND THEN
    RAISE EXCEPTION 'OIDC transaction replay succeeded; consume must be one-time';
  END IF;
END
$test$;

ROLLBACK;
