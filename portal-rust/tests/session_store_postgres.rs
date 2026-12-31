use std::env;

use global_line_assessment_portal::session_store::{
    create_session, revoke_session, validate_session, verify_csrf_token,
};
use sqlx::{Connection, PgConnection, postgres::PgPoolOptions};

const ACTIVE_USER_ID: &str = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

async fn runtime_pool() -> sqlx::PgPool {
    let database_url = env::var("PORTAL_SESSION_TEST_DATABASE_URL")
        .expect("PORTAL_SESSION_TEST_DATABASE_URL must be configured in CI");
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&database_url)
        .await
        .expect("connect using the restricted portal-session runtime login");
    let mut connection = PgConnection::connect(&database_url)
        .await
        .expect("open restricted runtime connection");
    sqlx::query("SET ROLE portal_session_runtime")
        .execute(&mut connection)
        .await
        .expect("assume the portal-session runtime role");
    connection.close().await.expect("close setup connection");
    pool
}

#[tokio::test]
async fn postgres_session_lifecycle_is_fail_closed_and_revocable() {
    let pool = runtime_pool().await;

    let issued = create_session(&pool, ACTIVE_USER_ID, 60)
        .await
        .expect("create a bounded session");
    assert_eq!(issued.max_age_seconds, 60);

    assert_eq!(
        validate_session(&pool, &issued.session_token)
            .await
            .expect("validate newly created session")
            .as_deref(),
        Some(ACTIVE_USER_ID)
    );
    assert!(
        verify_csrf_token(&pool, &issued.session_token, &issued.csrf_token)
            .await
            .expect("verify matching CSRF token")
    );
    assert!(
        !verify_csrf_token(&pool, &issued.session_token, "not-a-valid-token")
            .await
            .expect("reject malformed CSRF token")
    );

    assert!(
        revoke_session(&pool, &issued.session_token)
            .await
            .expect("revoke active session")
    );
    assert!(
        !revoke_session(&pool, &issued.session_token)
            .await
            .expect("repeated revocation is idempotent")
    );
    assert!(
        validate_session(&pool, &issued.session_token)
            .await
            .expect("revoked session validation")
            .is_none()
    );
    assert!(
        !verify_csrf_token(&pool, &issued.session_token, &issued.csrf_token)
            .await
            .expect("revoked session must not expose CSRF digest")
    );
}

#[tokio::test]
async fn postgres_session_expiry_is_enforced_by_the_database() {
    let pool = runtime_pool().await;
    let issued = create_session(&pool, ACTIVE_USER_ID, 1)
        .await
        .expect("create one-second session");

    tokio::time::sleep(std::time::Duration::from_millis(1_100)).await;

    assert!(
        validate_session(&pool, &issued.session_token)
            .await
            .expect("expired session validation")
            .is_none(),
        "database must reject an expired session"
    );
}
