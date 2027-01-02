//! Shared server-side session primitives consumed by the Rust API.
//!
//! The portal executable and API depend on the same canonical token and
//! PostgreSQL session lifecycle implementation; keep these modules in the
//! library target so both binaries compile against one source of truth.

pub mod bff;
pub mod config;
pub mod evidence_contract;
pub mod session_store;
pub mod session_tokens;
