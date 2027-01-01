use std::{env, sync::Arc};

use sqlx::{PgPool, postgres::PgPoolOptions};
use tokio::sync::Barrier;

const TENANT_ID: &str = "77777777-7777-4777-8777-777777777777";
const ADMIN_ONE_ID: &str = "88888888-8888-4888-8888-888888888888";
const ADMIN_TWO_ID: &str = "99999999-9999-4999-8999-999999999999";
const MEMBERSHIP_ONE_ID: &str = "aaaaaaaa-1111-4111-8111-111111111111";
const MEMBERSHIP_TWO_ID: &str = "bbbbbbbb-2222-4222-8222-222222222222";

async fn attempt_demotion(
    pool: PgPool,
    actor_id: &'static str,
    target_membership_id: &'static str,
    barrier: Arc<Barrier>,
) -> Result<(), String> {
    let mut transaction = pool.begin().await.map_err(|error| error.to_string())?;
    // The API relies on READ COMMITTED so the authorization check following
    // the tenant advisory lock observes a transaction that just committed.
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *transaction)
        .await
        .map_err(|error| error.to_string())?;
    sqlx::query("SET LOCAL ROLE assessment_api_runtime")
        .execute(&mut *transaction)
        .await
        .map_err(|error| error.to_string())?;

    sqlx::query(
        "SELECT set_config('app.tenant_id', $1, true),
                set_config('app.user_id', $2, true),
                set_config('app.request_id', $3, true)",
    )
    .bind(TENANT_ID)
    .bind(actor_id)
    .bind(format!("membership-race-{actor_id}"))
    .execute(&mut *transaction)
    .await
    .map_err(|error| error.to_string())?;

    barrier.wait().await;

    // Match the API transaction boundary: acquire the tenant lock in its own
    // statement before invoking the SECURITY DEFINER function. PostgreSQL
    // establishes a fresh READ COMMITTED snapshot for the function statement
    // after a blocked lock acquisition has completed.
    sqlx::query(
        "SELECT pg_catalog.pg_advisory_xact_lock(
             pg_catalog.hashtextextended('tenant-membership:' || $1::uuid::text, 0)
         )",
    )
    .bind(TENANT_ID)
    .execute(&mut *transaction)
    .await
    .map_err(|error| error.to_string())?;

    // Match begin_for_tenant_with_membership_lock: only after the tenant lock
    // is held may this request take a share lock on its own membership row.
    sqlx::query(
        "SELECT id
           FROM memberships
          WHERE tenant_id = $1::uuid AND user_id = $2::uuid
            AND status = 'active'
          FOR SHARE",
    )
    .bind(TENANT_ID)
    .bind(actor_id)
    .fetch_one(&mut *transaction)
    .await
    .map_err(|error| error.to_string())?;

    let result = sqlx::query_scalar::<_, String>(
        "SELECT membership_private.app_update_tenant_membership(
             $1::uuid, $2::uuid, 'assessor', 'active'
         )::text",
    )
    .bind(TENANT_ID)
    .bind(target_membership_id)
    .fetch_one(&mut *transaction)
    .await;

    match result {
        Ok(_) => transaction
            .commit()
            .await
            .map_err(|error| error.to_string()),
        Err(error) => {
            let code = error
                .as_database_error()
                .and_then(|database_error| database_error.code())
                .map(|value| value.to_string())
                .unwrap_or_else(|| "NO_SQLSTATE".to_owned());
            transaction
                .rollback()
                .await
                .map_err(|rollback| rollback.to_string())?;
            Err(code)
        }
    }
}

#[tokio::test]
async fn concurrent_admin_demotions_cannot_remove_both_active_administrators() {
    let Ok(database_url) = env::var("MEMBERSHIP_TEST_DATABASE_URL") else {
        eprintln!("MEMBERSHIP_TEST_DATABASE_URL not set; membership concurrency test skipped");
        return;
    };

    let pool = PgPoolOptions::new()
        .max_connections(2)
        .min_connections(2)
        .connect(&database_url)
        .await
        .expect("connect using the restricted membership runtime login");

    let barrier = Arc::new(Barrier::new(2));
    let first = tokio::spawn(attempt_demotion(
        pool.clone(),
        ADMIN_ONE_ID,
        MEMBERSHIP_TWO_ID,
        barrier.clone(),
    ));
    let second = tokio::spawn(attempt_demotion(
        pool.clone(),
        ADMIN_TWO_ID,
        MEMBERSHIP_ONE_ID,
        barrier,
    ));

    let first = first.await.expect("first concurrent task");
    let second = second.await.expect("second concurrent task");
    let successes = (if first.is_ok() { 1 } else { 0 }) + (if second.is_ok() { 1 } else { 0 });
    assert_eq!(
        successes, 1,
        "exactly one demotion may commit; the tenant must retain one active administrator: {first:?}, {second:?}"
    );

    let denied = [first, second]
        .iter()
        .filter(|result| matches!(result, Err(code) if code == "42501"))
        .count();
    assert_eq!(
        denied, 1,
        "the losing transaction must be rejected by the database administrator guard"
    );

    let mut verification = pool.begin().await.expect("begin final verification");
    sqlx::query("SET LOCAL ROLE assessment_api_runtime")
        .execute(&mut *verification)
        .await
        .expect("assume restricted runtime role for final verification");
    sqlx::query(
        "SELECT set_config('app.tenant_id', $1, true),
                set_config('app.user_id', $2, true),
                set_config('app.request_id', 'membership-race-verification', true)",
    )
    .bind(TENANT_ID)
    .bind(ADMIN_ONE_ID)
    .execute(&mut *verification)
    .await
    .expect("set tenant-scoped RLS identity for final verification");
    let active_administrators = sqlx::query_scalar::<_, i64>(
        "SELECT count(*)
           FROM memberships
          WHERE tenant_id = $1::uuid
            AND role = 'tenant_administrator'
            AND status = 'active'",
    )
    .bind(TENANT_ID)
    .fetch_one(&mut *verification)
    .await
    .expect("read final active administrator count");
    verification
        .commit()
        .await
        .expect("commit final verification");

    assert_eq!(
        active_administrators, 1,
        "concurrent membership changes must leave exactly one active tenant administrator"
    );
}
