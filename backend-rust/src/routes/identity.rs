use axum::{extract::State, http::StatusCode, Json};

use crate::{
    auth::AuthenticatedPrincipal,
    identity::{load_identity, IdentityError, IdentityResponse},
    state::AppState,
};

pub async fn me(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
) -> Result<Json<IdentityResponse>, StatusCode> {
    match load_identity(&state.db, &principal).await {
        Ok(identity) => Ok(Json(identity)),
        Err(IdentityError::AccountNotActive) => Err(StatusCode::FORBIDDEN),
        Err(IdentityError::Database(error)) => {
            tracing::error!(%error, "identity lookup failed");
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}
