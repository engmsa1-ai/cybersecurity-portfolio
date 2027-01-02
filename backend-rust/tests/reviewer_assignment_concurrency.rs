use std::{env, time::Duration};

use sqlx::{PgPool, postgres::PgPoolOptions};
use tokio::time::{sleep, timeout, Instant};

const TENANT_ID: &str = "12121212-1212-4212-8212-121212121212";
const REVIEWER_USER_ID: &str = "14141414-1414-4414-8414-141414141414";
const REPORT_ID: &str = "18181818-1818-4818-8818-181818181818";
const ASSIGNMENT_ID: &str = "19191919-1919-4919-8919-191919191919";

async fn begin_reviewer_transaction(pool: &PgPool) -> sqlx::Transaction<'_, sqlx::Postgres> {
    let mut tx = pool.begin().await.expect("begin reviewer transaction");
    sqlx::query("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
        .execute(&mut *tx)
        .await
        .expect("set READ COMMITTED isolation");
    sqlx::query("SET LOCAL ROLE assessment_api_runtime")
        .execute(&mut *tx)
        .await
        .expect("assume restricted API role");
    sqlx::query(
        "SELECT set_config('app.tenant_id', $1, true), set_config('app.user_id', $2, true), set_config('app.request_id', 'reviewer-race-test', true)",
    )
    .bind(TENANT_ID)
    .bind(REVIEWER_USER_ID)
    .execute(&mut *tx)
    .await
    .expect("set reviewer tenant context");
    tx
}

async fn acquire_reviewer_authorization_locks(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) {
    sqlx::query(
        "SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('tenant-membership:' || $1::uuid::text, 0))",
    )
    .bind(TENANT_ID)
    .execute(&mut **tx)
    .await
    .expect("acquire tenant membership serialization lock");

    sqlx::query(
        r#"SELECT pg_catalog.pg_advisory_xact_lock(
             pg_catalog.hashtextextended(
               'engagement-assignment:' || r.tenant_id::text || ':' || r.engagement_id::text,
               0
             )
           )
           FROM assessment_reports r
          WHERE r.tenant_id=$1::uuid AND r.id=$2::uuid"#,
    )
    .bind(TENANT_ID)
    .bind(REPORT_ID)
    .execute(&mut **tx)
    .await
    .expect("acquire engagement assignment serialization lock");
}

async fn reviewer_assignment_is_active(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> bool {
    sqlx::query_scalar::<_, bool>(
        r#"SELECT EXISTS(
             SELECT 1
               FROM assessment_reports r
               JOIN engagement_assignments ea
                 ON ea.tenant_id=r.tenant_id AND ea.engagement_id=r.engagement_id
               JOIN memberships m
                 ON m.tenant_id=ea.tenant_id AND m.id=ea.membership_id
              WHERE r.tenant_id=$1::uuid AND r.id=$2::uuid
                AND m.user_id=$3::uuid AND m.role='reviewer' AND m.status='active'
                AND ea.assignment_role='reviewer' AND ea.status='active'
           )"#,
    )
    .bind(TENANT_ID)
    .bind(REPORT_ID)
    .bind(REVIEWER_USER_ID)
    .fetch_one(&mut **tx)
    .await
    .expect("check reviewer assignment")
}

#[tokio::test]
async fn reviewer_decision_lock_serializes_concurrent_assignment_revocation() {
    let (Ok(runtime_url), Ok(admin_url)) = (
        env::var("REVIEWER_RACE_RUNTIME_DATABASE_URL"),
        env::var("REVIEWER_RACE_ADMIN_DATABASE_URL"),
    ) else {
        eprintln!("reviewer race database URLs not set; integration test skipped");
        return;
    };

    let runtime_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&runtime_url)
        .await
        .expect("connect as restricted API runtime");
    let admin_pool = PgPoolOptions::new()
        .max_connections(2)
        .connect(&admin_url)
        .await
        .expect("connect as disposable database administrator");

    // First transaction models the report decision endpoint: take the exact
    // tenant and engagement locks, then validate the reviewer assignment.
    let mut reviewer_tx = begin_reviewer_transaction(&runtime_pool).await;
    acquire_reviewer_authorization_locks(&mut reviewer_tx).await;
    assert!(
        reviewer_assignment_is_active(&mut reviewer_tx).await,
        "fixture must begin with an active reviewer assignment"
    );

    // A separate privileged connection simulates the assignment-management
    // transaction. The migration trigger must block it on the same engagement
    // advisory lock until the decision transaction finishes.
    let mutation_pool = admin_pool.clone();
    let mutation = tokio::spawn(async move {
        sqlx::query(
            "UPDATE public.engagement_assignments SET status='revoked', revoked_at=now() WHERE id=$1::uuid AND status='active'",
        )
        .bind(ASSIGNMENT_ID)
        .execute(&mutation_pool)
        .await
        .expect("revoke reviewer assignment after decision releases its lock")
        .rows_affected()
    });

    let wait_deadline = Instant::now() + Duration::from_secs(5);
    let mut observed_advisory_wait = false;
    while Instant::now() < wait_deadline {
        let waiting: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND wait_event='advisory' AND query ILIKE '%UPDATE public.engagement_assignments%')",
        )
        .fetch_one(&admin_pool)
        .await
        .expect("inspect PostgreSQL lock wait");
        if waiting {
            observed_advisory_wait = true;
            break;
        }
        if mutation.is_finished() {
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }

    assert!(
        observed_advisory_wait,
        "assignment revocation must wait on the review transaction's advisory lock"
    );

    reviewer_tx
        .commit()
        .await
        .expect("commit report decision transaction");
    let changed = timeout(Duration::from_secs(5), mutation)
        .await
        .expect("assignment revocation should proceed after decision commit")
        .expect("revocation task should not panic");
    assert_eq!(changed, 1, "exactly one active assignment must be revoked");

    // A later review request must re-check current state and deny the revoked
    // assignment rather than reusing an earlier authorization result.
    let mut next_reviewer_tx = begin_reviewer_transaction(&runtime_pool).await;
    acquire_reviewer_authorization_locks(&mut next_reviewer_tx).await;
    assert!(
        !reviewer_assignment_is_active(&mut next_reviewer_tx).await,
        "a subsequent review request must observe the revoked assignment"
    );
    next_reviewer_tx
        .rollback()
        .await
        .expect("rollback read-only authorization transaction");

    runtime_pool.close().await;
    admin_pool.close().await;
}
