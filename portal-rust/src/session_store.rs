//! PostgreSQL-backed lifecycle operations for opaque portal sessions.
//!
//! All database access goes through narrowly scoped SECURITY DEFINER functions.
//! Runtime credentials never receive direct table privileges. Only SHA-256
//! digests of random session and CSRF tokens are persisted.

use sqlx::PgPool;
use subtle::ConstantTimeEq;

use crate::session_tokens::{generate_token, token_digest};

pub const MAX_SESSION_AGE_SECONDS: u64 = 12 * 60 * 60;

fn is_canonical_uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(index, byte)| {
            if [8, 13, 18, 23].contains(&index) {
                byte == 45
            } else {
                byte.is_ascii_hexdigit()
            }
        })
}

#[derive(Debug, thiserror::Error)]
pub enum SessionStoreError {
    #[error("session lifetime is outside the permitted range")]
    InvalidLifetime,
    #[error("cryptographically secure token generation failed")]
    RandomGenerationFailed,
    #[error("local user identifier is not a canonical UUID")]
    InvalidUserId,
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
    if !is_canonical_uuid(user_id) {
        return Err(SessionStoreError::InvalidUserId);
    }

    let session_token = generate_token().map_err(|_| SessionStoreError::RandomGenerationFailed)?;
    let csrf_token = generate_token().map_err(|_| SessionStoreError::RandomGenerationFailed)?;
    let session_hash =
        token_digest(&session_token).ok_or(SessionStoreError::RandomGenerationFailed)?;
    let csrf_hash = token_digest(&csrf_token).ok_or(SessionStoreError::RandomGenerationFailed)?;

    let inserted_user = sqlx::query_scalar::<_, Option<String>>(
        "SELECT public.portal_session_create($1, $2::uuid, $3, $4)::text",
    )
    .bind(session_hash.to_vec())
    .bind(user_id)
    .bind(csrf_hash.to_vec())
    .bind(max_age_seconds as i32)
    .fetch_one(pool)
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

    let user_id =
        sqlx::query_scalar::<_, Option<String>>("SELECT public.portal_session_validate($1)::text")
            .bind(session_hash.to_vec())
            .fetch_one(pool)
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

    let stored_hash =
        sqlx::query_scalar::<_, Option<Vec<u8>>>("SELECT public.portal_session_csrf_hash($1)")
            .bind(session_hash.to_vec())
            .fetch_one(pool)
            .await?;

    Ok(stored_hash.is_some_and(|stored| {
        stored.len() == csrf_hash.len() && bool::from(stored.as_slice().ct_eq(csrf_hash.as_slice()))
    }))
}

/// Revoke one session. Repeated revocation is harmless and returns false.
pub async fn revoke_session(pool: &PgPool, session_token: &str) -> Result<bool, SessionStoreError> {
    let Some(session_hash) = token_digest(session_token) else {
        return Ok(false);
    };

    let revoked = sqlx::query_scalar::<_, bool>("SELECT public.portal_session_revoke($1)")
        .bind(session_hash.to_vec())
        .fetch_one(pool)
        .await?;

    Ok(revoked)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_uuid_validation_requires_exact_hyphenated_hex_shape() {
        assert!(is_canonical_uuid("00000000-0000-0000-0000-000000000001"));
        assert!(is_canonical_uuid("ABCDEFAB-CDEF-ABCD-EFAB-CDEFABCDEFAB"));
        for invalid in [
            "",
            "00000000000000000000000000000001",
            "{00000000-0000-0000-0000-000000000001}",
            "00000000_0000-0000-0000-000000000001",
            "00000000-0000-0000-0000-00000000000g",
            "00000000-0000-0000-0000-00000000001",
            "00000000-0000-0000-0000-000000000001 ",
        ] {
            assert!(
                !is_canonical_uuid(invalid),
                "unexpectedly accepted {invalid:?}"
            );
        }
    }

    #[test]
    fn session_lifetime_is_bounded_to_twelve_hours() {
        assert_eq!(MAX_SESSION_AGE_SECONDS, 43_200);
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
    async fn invalid_user_identifiers_fail_before_database_access() {
        let pool = disconnected_pool();
        assert!(matches!(
            create_session(&pool, "not-a-uuid", 3600).await,
            Err(SessionStoreError::InvalidUserId)
        ));
    }

    #[tokio::test]
    async fn malformed_session_and_csrf_values_fail_without_database_access() {
        let pool = disconnected_pool();
        assert_eq!(validate_session(&pool, "malformed").await.unwrap(), None);
        assert!(
            !verify_csrf_token(&pool, "malformed", "malformed")
                .await
                .unwrap()
        );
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
