use axum::{Json, extract::State};

use crate::{
    auth::AuthenticatedPrincipal,
    error::ApiError,
    identity::{IdentityError, IdentityResponse, load_identity},
    state::AppState,
};

pub async fn me(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
) -> Result<Json<IdentityResponse>, ApiError> {
    match load_identity(&state.db, &principal).await {
        Ok(identity) => Ok(Json(identity)),
        Err(IdentityError::AccountNotActive) => Err(ApiError::AccountNotActive),
        Err(IdentityError::Database(error)) => {
            tracing::error!(%error, "identity lookup failed");
            Err(ApiError::Internal)
        }
    }
}
