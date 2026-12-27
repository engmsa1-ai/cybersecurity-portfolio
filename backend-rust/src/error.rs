use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use serde::Serialize;

#[derive(Debug, thiserror::Error)]
pub enum ApiError {
    #[error("authentication required")]
    Unauthorized,
    #[error("no active platform account")]
    AccountNotActive,
    #[error("internal service error")]
    Internal,
}

#[derive(Serialize)]
struct ErrorEnvelope {
    error: ErrorDetail,
}

#[derive(Serialize)]
struct ErrorDetail {
    code: &'static str,
    message: &'static str,
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code, message) = match self {
            Self::Unauthorized => (
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "Authentication required.",
            ),
            Self::AccountNotActive => (
                StatusCode::FORBIDDEN,
                "ACCOUNT_NOT_ACTIVE",
                "No active platform account.",
            ),
            Self::Internal => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "INTERNAL_ERROR",
                "An internal service error occurred.",
            ),
        };

        (
            status,
            Json(ErrorEnvelope {
                error: ErrorDetail { code, message },
            }),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::to_bytes, http::Request};
    use tower::ServiceExt;

    #[tokio::test]
    async fn identity_errors_keep_legacy_json_envelope() {
        for (error, status, code, message) in [
            (
                ApiError::Unauthorized,
                StatusCode::UNAUTHORIZED,
                "UNAUTHORIZED",
                "Authentication required.",
            ),
            (
                ApiError::AccountNotActive,
                StatusCode::FORBIDDEN,
                "ACCOUNT_NOT_ACTIVE",
                "No active platform account.",
            ),
        ] {
            let response = error.into_response();
            assert_eq!(response.status(), status);
            let body = to_bytes(response.into_body(), 4096)
                .await
                .expect("read API error response");
            let json: serde_json::Value =
                serde_json::from_slice(&body).expect("valid error envelope");
            assert_eq!(json["error"]["code"], code);
            assert_eq!(json["error"]["message"], message);
        }
    }
}
