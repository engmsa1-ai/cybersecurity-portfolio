//! PostgreSQL-backed lifecycle operations for opaque portal sessions.
//!
//! This module stores only SHA-256 digests of random session and CSRF tokens.
//! It does not authenticate users: callers must supply a locally provisioned,
//! active application user ID obtained from a trusted identity flow.

use sqlx::PgPool;
use subtle::ConstantTimeEq;

use crate::session_tokens::{generate_token, token_digest};

pub const MAX_SESSION_AGE_SECONDS: u64 = 12 * 60 * 60;

#[derive(Debug, thiserror::Error)]
pub enum SessionStoreError {
    #[error("session lifetime is outside the permitted range")]
    InvalidLifetime,
    #[error("cryptographically secure token generation failed")]
    RandomGenerationFailed,
    #[error("active local user account was not found")]
    UserNotActive,
    #[error("session database operation failed")]
    Database(#[from] sqlx::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedSession {
    /// Raw token is returned once for delivery in a Secure, HttpOnly cookie.
    pub session_token: String,
    /// Raw CSRF token is returned once for delivery through a separate channel.
    pub csrf_token: String,
    pub max_age_seconds: u64,
}

/// Create a session for an active local account. Raw token values are never
/// written to PostgreSQL; only their 256-bit SHA-256 digests are persisted.
pub async fn create_session(
    pool: &PgPool,
    user_id: &str,
    max_age_seconds: u64,
) -> Result<IssuedSession, SessionStoreError> {
    if max_age_seconds == 0 || max_age_seconds > MAX_SESSION_AGE_SECONDS {
        return Err(SessionStoreError::InvalidLifetime);
    }

    let session_token =
        generate_token().map_err(|_| SessionStoreError::RandomGenerationFailed)?;
    let csrf_token =
        generate_token().map_err(|_| SessionStoreError::RandomGenerationFailed)?;
    let session_hash = token_digest(&session_token)
        .ok_or(SessionStoreError::RandomGenerationFailed)?;
    let csrf_hash =
        token_digest(&csrf_token).ok_or(SessionStoreError::RandomGenerationFailed)?;

    let inserted_user = sqlx::query_scalar::<_, String>(
        "INSERT INTO portal_sessions
             (session_token_hash, user_id, csrf_token_hash, expires_at)
         SELECT $1, id, $3, now() + ($4::bigint * interval '1 second')
           FROM app_users
          WHERE id = $2::uuid
            AND status = 'active'
         RETURNING user_id::text",
    )
    .bind(session_hash.to_vec())
    .bind(user_id)
    .bind(csrf_hash.to_vec())
    .bind(max_age_seconds as i64)
    .fetch_optional(pool)
    .await?;

    if inserted_user.is_none() {
        return Err(SessionStoreError::UserNotActive);
    }

    Ok(IssuedSession {
        session_token,
        csrf_token,
        max_age_seconds,
    })
}

/// Validate a session and atomically update its activity timestamp.
/// Expired, revoked, deleted-user, and inactive-user sessions fail closed.
pub async fn validate_session(
    pool: &PgPool,
    session_token: &str,
) -> Result<Option<String>, SessionStoreError> {
    let Some(session_hash) = token_digest(session_token) else {
        return Ok(None);
    };

    let user_id = sqlx::query_scalar::<_, String>(
        "UPDATE portal_sessions AS s
            SET last_seen_at = GREATEST(s.last_seen_at, now())
           FROM app_users AS u
          WHERE s.session_token_hash = $1
            AND s.user_id = u.id
            AND s.revoked_at IS NULL
            AND s.expires_at > now()
            AND u.status = 'active'
         RETURNING s.user_id::text",
    )
    .bind(session_hash.to_vec())
    .fetch_optional(pool)
    .await?;

    Ok(user_id)
}

/// Verify a separately supplied CSRF token against the active session digest.
/// Comparison is constant-time after the session row has been selected.
pub async fn verify_csrf_token(
    pool: &PgPool,
    session_token: &str,
    csrf_token: &str,
) -> Result<bool, SessionStoreError> {
    let (Some(session_hash), Some(csrf_hash)) =
        (token_digest(session_token), token_digest(csrf_token))
    else {
        return Ok(false);
    };

    let stored_hash = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT s.csrf_token_hash
           FROM portal_sessions AS s
           JOIN app_users AS u ON u.id = s.user_id
          WHERE s.session_token_hash = $1
            AND s.revoked_at IS NULL
            AND s.expires_at > now()
            AND u.status = 'active'",
    )
    .bind(session_hash.to_vec())
    .fetch_optional(pool)
    .await?;

    Ok(stored_hash.is_some_and(|stored| {
        stored.len() == csrf_hash.len()
            && bool::from(stored.as_slice().ct_eq(csrf_hash.as_slice()))
    }))
}

/// Revoke one session. Repeated revocation is harmless and returns false.
pub async fn revoke_session(
    pool: &PgPool,
    session_token: &str,
) -> Result<bool, SessionStoreError> {
    let Some(session_hash) = token_digest(session_token) else {
        return Ok(false);
    };

    let result = sqlx::query(
        "UPDATE portal_sessions
            SET revoked_at = now()
          WHERE session_token_hash = $1
            AND revoked_at IS NULL",
    )
    .bind(session_hash.to_vec())
    .execute(pool)
    .await?;

    Ok(result.rows_affected() == 1)
}

/// Revoke all active sessions belonging to a local user account.
pub async fn revoke_all_user_sessions(
    pool: &PgPool,
    user_id: &str,
) -> Result<u64, SessionStoreError> {
    let result = sqlx::query(
        "UPDATE portal_sessions
            SET revoked_at = now()
          WHERE user_id = $1::uuid
            AND revoked_at IS NULL",
    )
    .bind(user_id)
    .execute(pool)
    .await?;

    Ok(result.rows_affected())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_lifetime_is_bounded_to_twelve_hours() {
        assert_eq!(MAX_SESSION_AGE_SECONDS, 43_200);
        assert!(MAX_SESSION_AGE_SECONDS > 0);
    }

    fn disconnected_pool() -> PgPool {
        sqlx::postgres::PgPoolOptions::new()
            .connect_lazy("postgres://test:test@127.0.0.1:1/session_tests")
            .expect("valid lazy PostgreSQL URL")
    }

    #[tokio::test]
    async fn create_session_rejects_invalid_lifetimes_before_database_access() {
        let pool = disconnected_pool();
        assert!(matches!(
            create_session(&pool, "00000000-0000-0000-0000-000000000001", 0).await,
            Err(SessionStoreError::InvalidLifetime)
        ));
        assert!(matches!(
            create_session(
                &pool,
                "00000000-0000-0000-0000-000000000001",
                MAX_SESSION_AGE_SECONDS + 1
            )
            .await,
            Err(SessionStoreError::InvalidLifetime)
        ));
    }

    #[tokio::test]
    async fn malformed_session_and_csrf_values_fail_without_database_access() {
        let pool = disconnected_pool();
        assert_eq!(validate_session(&pool, "malformed").await.unwrap(), None);
        assert!(!verify_csrf_token(&pool, "malformed", "malformed")
            .await
            .unwrap());
        assert!(!revoke_session(&pool, "malformed").await.unwrap());
    }

    #[test]
    fn csrf_digest_comparison_requires_equal_lengths_and_equal_bytes() {
        let first = [7_u8; 32];
        let same = [7_u8; 32];
        let different = [8_u8; 32];
        assert!(bool::from(first.as_slice().ct_eq(same.as_slice())));
        assert!(!bool::from(first.as_slice().ct_eq(different.as_slice())));
        assert!(!bool::from(first.as_slice().ct_eq(&[7_u8; 31][..])));
    }

    #[test]
    fn invalid_session_and_csrf_tokens_are_rejected_before_database_access() {
        assert!(token_digest("invalid").is_none());
        assert!(token_digest("").is_none());
    }
}
