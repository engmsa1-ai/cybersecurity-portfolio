use sqlx::{PgPool, Postgres, Transaction};

use crate::auth::Principal;

#[derive(Debug, thiserror::Error)]
pub enum TenantContextError {
    #[error("caller has no active membership in the requested tenant")]
    Forbidden,
    #[error("tenant authorization database operation failed")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuthorizedTenant {
    pub user_id: String,
    pub tenant_id: String,
    pub membership_id: String,
    pub role: String,
    pub tenant_name: String,
}

/// A transaction whose RLS identity and tenant context were set only after
/// the authenticated principal was matched to an active local membership.
pub struct TenantScopedTransaction {
    pub tx: Transaction<'static, Postgres>,
    pub tenant: AuthorizedTenant,
}

/// Begin a transaction scoped to a tenant explicitly requested by the caller.
/// The tenant ID is treated only as a lookup selector: it grants no access by itself.
/// Both user and tenant settings are transaction-local and cannot leak through the pool.
pub async fn begin_for_tenant(
    pool: &PgPool,
    principal: &Principal,
    requested_tenant_id: &str,
) -> Result<TenantScopedTransaction, TenantContextError> {
    let mut tx = pool.begin().await?;

    let user_id = sqlx::query_scalar::<_, String>(
        "SELECT id::text
           FROM app_users
          WHERE oidc_issuer = $1
            AND oidc_subject = $2
            AND status = 'active'",
    )
    .bind(&principal.issuer)
    .bind(&principal.subject)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(TenantContextError::Forbidden)?;

    sqlx::query("SELECT set_config('app.user_id', $1, true)")
        .bind(&user_id)
        .execute(&mut *tx)
        .await?;

    // This membership query is intentionally performed before app.tenant_id is set.
    // RLS can therefore expose only the caller's own memberships at this point.
    let tenant = sqlx::query_as::<_, AuthorizedTenant>(
        "SELECT m.tenant_id::text AS tenant_id,
                m.id::text AS membership_id,
                m.role,
                t.display_name AS tenant_name,
                m.user_id::text AS user_id
           FROM memberships m
           JOIN tenants t ON t.id = m.tenant_id
          WHERE m.user_id = $1::uuid
            AND m.tenant_id::text = $2
            AND m.status = 'active'
            AND t.status = 'active'
          LIMIT 1",
    )
    .bind(&user_id)
    .bind(requested_tenant_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(TenantContextError::Forbidden)?;

    // Tenant RLS context is installed only after the database confirms membership.
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(&tenant.tenant_id)
        .execute(&mut *tx)
        .await?;

    Ok(TenantScopedTransaction { tx, tenant })
}
