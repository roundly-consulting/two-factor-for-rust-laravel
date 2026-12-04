use crate::account::{TwoFactorAccount, TwoFactorWrite};
use crate::config::TwoFactorConfig;
use crate::contract::TwoFactorApi;
use crate::error::TwoFactorError;
use crate::events::{RecoveryCodesRegenerated, emit};
use crate::recovery;

/// Replaces the user's recovery codes, returning the new set to show once.
pub struct RegenerateRecoveryCodes<'a> {
    two_factor: &'a dyn TwoFactorApi,
    config: TwoFactorConfig,
}

impl<'a> RegenerateRecoveryCodes<'a> {
    /// The action, drawing its codes from `two_factor`.
    pub fn new(two_factor: &'a dyn TwoFactorApi, config: TwoFactorConfig) -> Self {
        Self { two_factor, config }
    }

    /// Regenerates `user`'s recovery codes.
    ///
    /// # Errors
    ///
    /// A framework error when hashing, encrypting or the write fails.
    pub async fn execute(&self, user: &mut dyn TwoFactorAccount) -> Result<Vec<String>, TwoFactorError> {
        let codes = self.two_factor.generate_recovery_codes(None).await?;
        let stored = recovery::for_storage(&codes, self.config.recovery_codes_storage).await?;

        user.write_two_factor(TwoFactorWrite {
            recovery_codes: Some(Some(stored)),
            ..TwoFactorWrite::default()
        })
        .await?;

        emit(RecoveryCodesRegenerated {
            user: user.two_factor_reference(),
        })
        .await?;

        Ok(codes)
    }
}
