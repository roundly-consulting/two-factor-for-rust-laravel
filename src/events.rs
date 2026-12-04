//! The package's events, with the PHP twin's names and fields. The user is a [`ModelRef`]
//! (morph name and key), never the model or a type path. None carries a secret or a code. They
//! are dispatched at once, like the PHP twin's.

use laravel::event::Event;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::data::TwoFactorMethod;

/// A fresh pending secret was stored.
#[derive(Debug, Clone, PartialEq, Eq, Event)]
#[event(at_dispatch)]
pub struct TwoFactorEnrolmentStarted {
    /// The user.
    pub user: ModelRef,
}

/// A pending enrolment was confirmed: two-factor is enabled.
#[derive(Debug, Clone, PartialEq, Eq, Event)]
#[event(at_dispatch)]
pub struct TwoFactorConfirmed {
    /// The user.
    pub user: ModelRef,
}

/// Every two-factor column was cleared.
#[derive(Debug, Clone, PartialEq, Eq, Event)]
#[event(at_dispatch)]
pub struct TwoFactorDisabled {
    /// The user.
    pub user: ModelRef,
}

/// The recovery codes were replaced.
#[derive(Debug, Clone, PartialEq, Eq, Event)]
#[event(at_dispatch)]
pub struct RecoveryCodesRegenerated {
    /// The user.
    pub user: ModelRef,
}

/// An attempt spent a single-use recovery code.
#[derive(Debug, Clone, PartialEq, Eq, Event)]
#[event(at_dispatch)]
pub struct RecoveryCodeConsumed {
    /// The user.
    pub user: ModelRef,
    /// The codes left after this one, for a "recovery code used, N left" notification.
    pub remaining: usize,
}

/// The brute-force limiter locked the user's challenge.
#[derive(Debug, Clone, PartialEq, Eq, Event)]
#[event(at_dispatch)]
pub struct TwoFactorRateLimited {
    /// The user.
    pub user: ModelRef,
    /// Seconds until attempts count again.
    pub seconds_until_available: u64,
}

/// A valid code was refused because its timestep was already used.
#[derive(Debug, Clone, PartialEq, Eq, Event)]
#[event(at_dispatch)]
pub struct TwoFactorReplayDetected {
    /// The user.
    pub user: ModelRef,
    /// The replayed timestep.
    pub timestep: i64,
}

/// An enrolled user failed a challenge: no TOTP and no recovery-code match. Not dispatched for
/// a replay ([`TwoFactorReplayDetected`]) or a user without two-factor.
#[derive(Debug, Clone, PartialEq, Eq, Event)]
#[event(at_dispatch)]
pub struct TwoFactorVerificationFailed {
    /// The user.
    pub user: ModelRef,
}

/// A user passed a challenge.
#[derive(Debug, Clone, PartialEq, Eq, Event)]
#[event(at_dispatch)]
pub struct TwoFactorVerified {
    /// The user.
    pub user: ModelRef,
    /// The factor that passed it.
    pub method: TwoFactorMethod,
}

/// Dispatches `event` when an application is running (a bare unit test has no dispatcher).
pub(crate) async fn emit<E: Send + Sync + 'static>(event: E) -> Result<(), crate::error::TwoFactorError> {
    if laravel::context::Context::current().is_some() {
        laravel::event::dispatch(event).await?;
    }
    Ok(())
}
