use std::{env, sync::Arc};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use global_line_assessment_api::auth::{
    pkce,
    transaction_crypto::{TransactionCipher, TransactionKeyring},
    transaction_repository::OidcTransactionRepository,
};

fn random_token() -> String {
    let mut bytes = [0_u8; 32];
    getrandom::getrandom(&mut bytes).expect("CI operating system CSPRNG");
    URL_SAFE_NO_PAD.encode(bytes)
}

fn test_keyring() -> Arc<TransactionKeyring> {
    let encoded_key = URL_SAFE_NO_PAD.encode([0x33_u8; 32]);
    let cipher = TransactionCipher::from_base64url("ci-key-v1", &encoded_key)
        .expect("valid ephemeral test key");
    Arc::new(TransactionKeyring::new("ci-key-v1", [cipher]).expect("valid ephemeral test keyring"))
}

#[tokio::test]
async fn postgres_repository_enforces_pkce_nonce_single_use_and_concurrency() {
    let database_url = match env::var("OIDC_TEST_DATABASE_URL") {
        Ok(database_url) => database_url,
        Err(_) if env::var_os("CI").is_some() => {
            panic!(
                "OIDC_TEST_DATABASE_URL must be set in CI; database integration tests may not silently skip"
            );
        }
        Err(_) => {
            eprintln!(
                "OIDC_TEST_DATABASE_URL not set; database integration test skipped outside CI"
            );
            return;
        }
    };

    let repository = OidcTransactionRepository::connect_runtime(&database_url, test_keyring())
        .await
        .expect("connect using the restricted OIDC runtime role");

    let state = random_token();
    let nonce = random_token();
    let created = repository
        .create(&state, &nonce)
        .await
        .expect("create OIDC transaction");

    assert_eq!(created.pkce_challenge.len(), 43);

    let wrong_nonce = random_token();
    assert!(
        repository
            .consume(&state, &wrong_nonce)
            .await
            .expect("wrong nonce lookup")
            .is_none()
    );

    let consumed = repository
        .consume(&state, &nonce)
        .await
        .expect("consume valid OIDC transaction")
        .expect("first consume must succeed");
    assert!(pkce::verify(&consumed.verifier, &created.pkce_challenge));

    assert!(
        repository
            .consume(&state, &nonce)
            .await
            .expect("replay lookup")
            .is_none()
    );

    let concurrent_state = random_token();
    let concurrent_nonce = random_token();
    repository
        .create(&concurrent_state, &concurrent_nonce)
        .await
        .expect("create concurrent-consume transaction");

    let (first, second) = tokio::join!(
        repository.consume(&concurrent_state, &concurrent_nonce),
        repository.consume(&concurrent_state, &concurrent_nonce),
    );
    let first = first.expect("first concurrent consume");
    let second = second.expect("second concurrent consume");
    assert_ne!(
        first.is_some(),
        second.is_some(),
        "exactly one concurrent request must consume the transaction"
    );
}
