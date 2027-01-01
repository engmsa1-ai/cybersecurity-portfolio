use sqlx::{PgPool, Postgres, Transaction};

use crate::auth::Principal;

#[derive(Debug, thiserror::Error)]
pub enum TenantContextError {
    #[error("caller has no active membership in the requested tenant")]
    Forbidden,
    #[error("tenant authorization database operation failed")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenantRole {
    TenantAdministrator,
    EngagementManager,
    Assessor,
    Reviewer,
    ClientViewer,
}

impl TenantRole {
    /// Map only the role values allowed by the database constraint. Unknown values fail closed.
    pub fn from_database(value: &str) -> Option<Self> {
        match value {
            "tenant_administrator" => Some(Self::TenantAdministrator),
            "engagement_manager" => Some(Self::EngagementManager),
            "assessor" => Some(Self::Assessor),
            "reviewer" => Some(Self::Reviewer),
            "client_viewer" => Some(Self::ClientViewer),
            _ => None,
        }
    }

    pub fn can_manage_engagements(self) -> bool {
        matches!(self, Self::TenantAdministrator | Self::EngagementManager)
    }

    pub fn can_assess(self) -> bool {
        matches!(
            self,
            Self::TenantAdministrator | Self::EngagementManager | Self::Assessor
        )
    }

    pub fn can_review(self) -> bool {
        matches!(self, Self::TenantAdministrator | Self::Reviewer)
    }

    pub fn can_view(self) -> bool {
        true
    }
}

#[derive(Debug, Clone, sqlx::FromRow)]
pub struct AuthorizedTenant {
    pub user_id: String,
    pub tenant_id: String,
    pub membership_id: String,
    pub role: String,
    pub tenant_name: String,
}

impl AuthorizedTenant {
    pub fn checked_role(&self) -> Result<TenantRole, TenantContextError> {
        TenantRole::from_database(&self.role).ok_or(TenantContextError::Forbidden)
    }

    pub fn require_engagement_management(&self) -> Result<(), TenantContextError> {
        self.checked_role()?
            .can_manage_engagements()
            .then_some(())
            .ok_or(TenantContextError::Forbidden)
    }

    pub fn require_assessment(&self) -> Result<(), TenantContextError> {
        self.checked_role()?
            .can_assess()
            .then_some(())
            .ok_or(TenantContextError::Forbidden)
    }

    pub fn require_review(&self) -> Result<(), TenantContextError> {
        self.checked_role()?
            .can_review()
            .then_some(())
            .ok_or(TenantContextError::Forbidden)
    }

    pub fn require_view(&self) -> Result<(), TenantContextError> {
        self.checked_role()?
            .can_view()
            .then_some(())
            .ok_or(TenantContextError::Forbidden)
    }
}

/// A transaction whose RLS identity and tenant context were set only after
/// the authenticated principal was matched to an active local membership.
#[must_use = "tenant authorization and RLS settings remain scoped to this transaction; commit or roll it back explicitly"]
pub struct TenantScopedTransaction {
    pub tx: Transaction<'static, Postgres>,
    pub tenant: AuthorizedTenant,
}

pub(crate) fn is_uuid(value: &str) -> bool {
    value.len() == 36
        && value.chars().enumerate().all(|(index, character)| {
            if [8, 13, 18, 23].contains(&index) {
                character == '-'
            } else {
                character.is_ascii_hexdigit()
            }
        })
}

/// Begin a transaction scoped to a tenant explicitly requested by the caller.
/// The tenant ID is only a lookup selector: it grants no access by itself.
/// Both user and tenant settings are transaction-local and cannot leak through the pool.
pub async fn begin_for_tenant(
    pool: &PgPool,
    principal: &Principal,
    requested_tenant_id: &str,
) -> Result<TenantScopedTransaction, TenantContextError> {
    begin_for_tenant_inner(pool, principal, requested_tenant_id, false).await
}

/// Begin an administrator transaction after serializing membership lifecycle
/// operations. The tenant lock is acquired before the caller's membership row
/// is locked, preventing reciprocal admin updates from deadlocking.
pub async fn begin_for_tenant_with_membership_lock(
    pool: &PgPool,
    principal: &Principal,
    requested_tenant_id: &str,
) -> Result<TenantScopedTransaction, TenantContextError> {
    begin_for_tenant_inner(pool, principal, requested_tenant_id, true).await
}

async fn begin_for_tenant_inner(
    pool: &PgPool,
    principal: &Principal,
    requested_tenant_id: &str,
    serialize_membership_lifecycle: bool,
) -> Result<TenantScopedTransaction, TenantContextError> {
    if !is_uuid(requested_tenant_id) {
        return Err(TenantContextError::Forbidden);
    }

    let mut tx = pool.begin().await?;

    let user_id = sqlx::query_scalar::<_, String>(
        "SELECT id::text
           FROM app_users
          WHERE oidc_issuer = $1
            AND oidc_subject = $2
            AND status = 'active'
          FOR SHARE",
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

    if serialize_membership_lifecycle {
        sqlx::query(
            "SELECT pg_catalog.pg_advisory_xact_lock(
                 pg_catalog.hashtextextended('tenant-membership:' || $1::uuid::text, 0)
             )",
        )
        .bind(requested_tenant_id)
        .execute(&mut *tx)
        .await?;
    }

    // Before app.tenant_id is set, the membership RLS policy exposes only
    // rows belonging to app.user_id.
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
          LIMIT 1
          FOR SHARE OF m, t",
    )
    .bind(&user_id)
    .bind(requested_tenant_id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or(TenantContextError::Forbidden)?;

    // Install tenant context only after the database has verified active membership.
    sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
        .bind(&tenant.tenant_id)
        .execute(&mut *tx)
        .await?;

    // Give every authenticated tenant-scoped transaction a correlation ID.
    // Database lifecycle functions and route-level audit inserts can share it.
    sqlx::query("SELECT set_config('app.request_id', gen_random_uuid()::text, true)")
        .execute(&mut *tx)
        .await?;

    Ok(TenantScopedTransaction { tx, tenant })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn authorized(role: &str) -> AuthorizedTenant {
        AuthorizedTenant {
            user_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa".to_owned(),
            tenant_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            membership_id: "33333333-3333-4333-8333-333333333333".to_owned(),
            role: role.to_owned(),
            tenant_name: "Test tenant".to_owned(),
        }
    }

    fn disconnected_pool() -> PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://test:test@127.0.0.1:1/tenant_authorization_tests")
            .expect("valid lazy PostgreSQL URL")
    }

    fn principal() -> Principal {
        Principal {
            issuer: "https://issuer.example.test/".to_owned(),
            subject: "subject-a".to_owned(),
            tenant_id: "11111111-1111-4111-8111-111111111111".to_owned(),
            email: None,
            name: None,
        }
    }

    #[tokio::test]
    async fn malformed_tenant_selector_is_denied_before_database_access() {
        let result = begin_for_tenant(&disconnected_pool(), &principal(), "not-a-uuid").await;
        assert!(matches!(result, Err(TenantContextError::Forbidden)));
    }

    #[tokio::test]
    async fn database_outage_is_not_misreported_as_missing_membership() {
        let result = begin_for_tenant(
            &disconnected_pool(),
            &principal(),
            "22222222-2222-4222-8222-222222222222",
        )
        .await;
        assert!(matches!(result, Err(TenantContextError::Database(_))));
    }

    #[test]
    fn tenant_identifier_must_be_uuid_shaped() {
        assert!(is_uuid("11111111-2222-4333-8444-555555555555"));
        assert!(!is_uuid("not-a-uuid"));
        assert!(!is_uuid("11111111222243338444555555555555"));
        assert!(!is_uuid("11111111-2222-4333-8444-55555555555g"));
    }

    #[test]
    fn role_mapping_fails_closed_for_unknown_values() {
        assert_eq!(
            TenantRole::from_database("tenant_administrator"),
            Some(TenantRole::TenantAdministrator)
        );
        assert_eq!(
            TenantRole::from_database("client_viewer"),
            Some(TenantRole::ClientViewer)
        );
        assert_eq!(TenantRole::from_database("platform_superuser"), None);
        assert_eq!(TenantRole::from_database("Tenant_Administrator"), None);
        assert_eq!(TenantRole::from_database(""), None);
    }

    #[test]
    fn each_role_has_only_its_declared_capabilities() {
        let cases = [
            ("tenant_administrator", true, true, true, true),
            ("engagement_manager", true, true, false, true),
            ("assessor", false, true, false, true),
            ("reviewer", false, false, true, true),
            ("client_viewer", false, false, false, true),
        ];

        for (role, manage, assess, review, view) in cases {
            let role_value = TenantRole::from_database(role).expect("known role");
            assert_eq!(role_value.can_manage_engagements(), manage, "{role}");
            assert_eq!(role_value.can_assess(), assess, "{role}");
            assert_eq!(role_value.can_review(), review, "{role}");
            assert_eq!(role_value.can_view(), view, "{role}");
        }
    }

    #[test]
    fn authorization_guards_enforce_the_role_matrix() {
        let cases = [
            ("tenant_administrator", true, true, true, true),
            ("engagement_manager", true, true, false, true),
            ("assessor", false, true, false, true),
            ("reviewer", false, false, true, true),
            ("client_viewer", false, false, false, true),
        ];

        for (role, manage, assess, review, view) in cases {
            let tenant = authorized(role);
            assert_eq!(
                tenant.require_engagement_management().is_ok(),
                manage,
                "{role}"
            );
            assert_eq!(tenant.require_assessment().is_ok(), assess, "{role}");
            assert_eq!(tenant.require_review().is_ok(), review, "{role}");
            assert_eq!(tenant.require_view().is_ok(), view, "{role}");
        }
    }

    #[test]
    fn unknown_database_role_is_denied_by_every_guard() {
        let tenant = authorized("platform_superuser");
        assert!(matches!(
            tenant.require_engagement_management(),
            Err(TenantContextError::Forbidden)
        ));
        assert!(matches!(
            tenant.require_assessment(),
            Err(TenantContextError::Forbidden)
        ));
        assert!(matches!(
            tenant.require_review(),
            Err(TenantContextError::Forbidden)
        ));
        assert!(matches!(
            tenant.require_view(),
            Err(TenantContextError::Forbidden)
        ));
    }
}
