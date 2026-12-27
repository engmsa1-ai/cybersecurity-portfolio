use sqlx::PgPool;

use crate::auth::OidcVerifier;

#[derive(Clone)]
pub struct AppState {
    pub db: PgPool,
    pub oidc: OidcVerifier,
}
