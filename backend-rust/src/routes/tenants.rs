use axum::{Json, extract::State, http::StatusCode};

use crate::{
    auth::AuthenticatedPrincipal,
    identity::{IdentityError, IdentityMembership, load_identity},
    state::AppState,
};

/// Return only active tenant memberships belonging to the authenticated account.
/// No tenant identifier is accepted from the request.
pub async fn list(
    State(state): State<AppState>,
    AuthenticatedPrincipal(principal): AuthenticatedPrincipal,
) -> Result<Json<Vec<IdentityMembership>>, StatusCode> {
    match load_identity(&state.db, &principal).await {
        Ok(identity) => Ok(Json(identity.memberships)),
        Err(IdentityError::AccountNotActive) => Err(StatusCode::FORBIDDEN),
        Err(IdentityError::Database(error)) => {
            tracing::error!(%error, "tenant membership lookup failed");
            Err(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}
