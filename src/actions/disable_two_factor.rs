use crate::account::{TwoFactorAccount, TwoFactorWrite};
use crate::error::TwoFactorError;
use crate::events::{TwoFactorDisabled, emit};

/// Clears every two-factor column.
#[derive(Debug, Clone, Copy, Default)]
pub struct DisableTwoFactor;

impl DisableTwoFactor {
    /// The action.
    pub fn new() -> Self {
        Self
    }

    /// Disables two-factor for `user`.
    ///
    /// # Errors
    ///
    /// A framework error when the write fails.
    pub async fn execute(&self, user: &mut dyn TwoFactorAccount) -> Result<(), TwoFactorError> {
        user.write_two_factor(TwoFactorWrite {
            secret: Some(None),
            recovery_codes: Some(None),
            confirmed_at: Some(None),
            last_used_timestep: Some(None),
        })
        .await?;

        emit(TwoFactorDisabled {
            user: user.two_factor_reference(),
        })
        .await
    }
}
