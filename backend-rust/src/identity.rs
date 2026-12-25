use serde::Serialize;
use sqlx::{FromRow, PgPool};

use crate::auth::Principal;

#[derive(Debug, thiserror::Error)]
pub enum IdentityError {
    #[error("no active platform account")]
    AccountNotActive,
    #[error("identity database operation failed")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityUser {
    pub id: String,
    pub email: Option<String>,
    pub display_name: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct IdentityMembership {
    pub tenant_id: String,
    pub tenant_name: String,
    pub role: String,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct IdentityResponse {
    pub user: IdentityUser,
    pub memberships: Vec<IdentityMembership>,
}

#[derive(FromRow)]
struct UserRow {
    id: String,
    email: Option<String>,
    display_name: String,
}

#[derive(FromRow)]
struct MembershipRow {
    tenant_id: String,
    tenant_name: String,
    role: String,
}

/// Resolve OIDC identity to an active local account and its active memberships.
/// The transaction-local user setting is set before reading RLS-protected memberships.
pub async fn load_identity(
    pool: &PgPool,
    principal: &Principal,
) -> Result<IdentityResponse, IdentityError> {
    let mut tx = pool.begin().await?;

    let user = sqlx::query_as::<_, UserRow>(
        "SELECT id::text AS id,
                email,
                COALESCE(NULLIF(display_name, ''), NULLIF($3, ''), email, 'Unnamed user') AS display_name
           FROM app_users
          WHERE oidc_issuer = $1
            AND oidc_subject = $2
            AND status = 'active'",
    )
    .bind(&principal.issuer)
    .bind(&principal.subject)
    .bind(principal.name.as_deref())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(IdentityError::AccountNotActive)?;

    sqlx::query("SELECT set_config('app.user_id', $1, true)")
        .bind(&user.id)
        .execute(&mut *tx)
        .await?;

    let memberships = sqlx::query_as::<_, MembershipRow>(
        "SELECT m.tenant_id::text AS tenant_id,
                t.display_name AS tenant_name,
                m.role
           FROM memberships m
           JOIN tenants t ON t.id = m.tenant_id
                         AND t.status = 'active'
          WHERE m.user_id = $1::uuid
            AND m.status = 'active'
          ORDER BY t.display_name",
    )
    .bind(&user.id)
    .fetch_all(&mut *tx)
    .await?;

    tx.commit().await?;

    Ok(IdentityResponse {
        user: IdentityUser {
            id: user.id,
            email: user.email,
            display_name: user.display_name,
        },
        memberships: memberships
            .into_iter()
            .map(|row| IdentityMembership {
                tenant_id: row.tenant_id,
                tenant_name: row.tenant_name,
                role: row.role,
                status: "active".to_owned(),
            })
            .collect(),
    })
}
