//! Native RFC 6238 TOTP two-factor authentication for Laravel Rust: encrypted secrets, single-use
//! recovery codes, replay protection and a per-user brute-force limiter, wire-compatible with the
//! PHP package `two-factor-for-laravel` (same columns, stored formats, codes and JSON).
//!
//! The public API comes in three layers that run the same code:
//!
//! - [`two_factor()`]: the facade stand-in, resolving the [`TwoFactorApi`] contract from the
//!   container (a test can swap in [`TwoFactorFake`]);
//! - [`TwoFactorManager`]: the contract's implementation, for dependency injection;
//! - [`actions`]: the use cases themselves.
//!
//! A user model opts in with [`HasTwoFactorAuthentication`]:
//!
//! ```ignore
//! impl HasTwoFactorAuthentication for User {
//!     two_factor_columns!();
//! }
//! impl SoftDeletable for User {} // or `const DELETED_AT: Option<&'static str> = Some("deleted_at");`
//!
//! let setup = user.start_two_factor_enrolment(None, None).await?;
//! user.confirm_two_factor("123456").await?;
//! let result = user.attempt_two_factor_code("654321").await?;
//! ```

use laravel::container::Inject;

mod account;
pub mod actions;
mod config;
mod contract;
pub mod data;
mod error;
pub mod events;
mod fake;
mod guard;
mod limiter;
mod manager;
mod provider;
mod recovery;
pub mod schema;
mod totp;

pub use account::{AccountState, HasTwoFactorAuthentication, StoredRecoveryCodes, TwoFactorAccount, TwoFactorWrite};
pub use config::{Algorithm, RecoveryCodeStorage, ReplayGuardMode, TwoFactorConfig};
pub use contract::{TwoFactorApi, UserRecoveryCodes, UserTwoFactor};
pub use data::{EnrolmentOptions, TwoFactorMethod, TwoFactorSetup, TwoFactorStatus, VerificationResult};
pub use error::{InvalidConfig, TwoFactorError};
pub use fake::TwoFactorFake;
pub use guard::{CacheReplayGuard, ColumnReplayGuard, NullReplayGuard, ReplayGuard};
pub use manager::TwoFactorManager;
pub use provider::TwoFactorServiceProvider;

/// For your own [`ReplayGuard`].
pub use package_toolkit_for_rust_laravel::async_trait;
/// The host-model soft-delete hook every [`HasTwoFactorAuthentication`] user implements.
pub use package_toolkit_for_rust_laravel::database::SoftDeletable;
/// The user in the events.
pub use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};

/// The package's API, as registered in the container: the manager, or a fake in tests.
///
/// # Errors
///
/// When no application is running or the provider isn't registered.
pub async fn two_factor() -> Result<Inject<dyn TwoFactorApi>, TwoFactorError> {
    Ok(package_toolkit_for_rust_laravel::app::resolve::<dyn TwoFactorApi>().await?)
}

#[doc(hidden)]
pub mod __private {
    pub use laravel::crypt::Encrypted;
    pub use laravel::model::Column;
    pub use laravel::time::Timestamp;
}
