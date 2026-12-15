use super::in_transaction;
use crate::account::{TwoFactorAccount, TwoFactorWrite};
use crate::config::TwoFactorConfig;
use crate::contract::TwoFactorApi;
use crate::error::TwoFactorError;
use crate::events::{TwoFactorConfirmed, emit};
use crate::guard::ReplayGuard;
use crate::totp;

/// Confirms a pending enrolment with its first code, stamping `confirmed_at`. Only a pending
/// enrolment can be confirmed, so a clean return always means "this code just enabled
/// two-factor".
///
/// The code is checked against the row read under a lock, never the model's in-memory secret: a
/// concurrent start may have replaced the pending secret, and confirming next to that one would
/// enable a secret the user never scanned.
pub struct ConfirmEnrolment<'a> {
    two_factor: &'a dyn TwoFactorApi,
    replay_guard: &'a dyn ReplayGuard,
    config: TwoFactorConfig,
}

impl<'a> ConfirmEnrolment<'a> {
    /// The action, verifying with `two_factor` and spending the code with `replay_guard`.
    pub fn new(two_factor: &'a dyn TwoFactorApi, replay_guard: &'a dyn ReplayGuard, config: TwoFactorConfig) -> Self {
        Self {
            two_factor,
            replay_guard,
            config,
        }
    }

    /// Confirms `user`'s pending enrolment with `code`.
    ///
    /// # Errors
    ///
    /// [`TwoFactorError::NotPendingAlreadyEnabled`] when two-factor is already enabled,
    /// [`TwoFactorError::NotPending`] when nothing is pending, [`TwoFactorError::InvalidCode`]
    /// when the code doesn't verify, and a framework error when a query fails.
    pub async fn execute(&self, user: &mut dyn TwoFactorAccount, code: &str) -> Result<(), TwoFactorError> {
        let state = user.two_factor_state();
        if state.enabled() {
            return Err(TwoFactorError::NotPendingAlreadyEnabled);
        }
        if !state.pending() {
            return Err(TwoFactorError::NotPending);
        }

        let connection = user.two_factor_connection();
        let timestep = in_transaction(connection, async || {
            // Re-checked on the locked row: another request may have confirmed, disabled or
            // deleted it since the model was loaded.
            let locked = user.fresh_two_factor_state(true).await?;
            let locked = match locked {
                Some(locked) if locked.enabled() => return Err(TwoFactorError::NotPendingAlreadyEnabled),
                Some(locked) if locked.pending() => locked,
                _ => return Err(TwoFactorError::NotPending),
            };

            let code = totp::normalize(code, self.config.digits());
            let timestep = self
                .two_factor
                .verify(locked.secret().unwrap_or_default(), &code, None)
                .await?
                .ok_or(TwoFactorError::InvalidCode)?;

            // The model takes the locked row's columns first, so the write compares against
            // what the database holds.
            user.mirror_two_factor_state(&locked);
            user.write_two_factor(TwoFactorWrite {
                // Whole seconds, as PHP's `datetime` cast stores it.
                confirmed_at: Some(Some(whole_second(laravel::now().timestamp()))),
                ..TwoFactorWrite::default()
            })
            .await?;

            Ok(timestep)
        })
        .await?;

        // Spend the confirming timestep, so the code just typed can't be replayed at the first
        // login.
        self.replay_guard.claim(user, timestep).await?;

        emit(TwoFactorConfirmed {
            user: user.two_factor_reference(),
        })
        .await
    }
}

/// `time` without its fraction of a second.
fn whole_second(time: laravel::time::Timestamp) -> laravel::time::Timestamp {
    laravel::time::Timestamp::from_second(time.as_second()).unwrap_or(time)
}
