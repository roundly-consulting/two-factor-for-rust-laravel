use crate::account::{TwoFactorAccount, TwoFactorWrite};
use crate::config::TwoFactorConfig;
use crate::contract::TwoFactorApi;
use crate::data::{EnrolmentOptions, TwoFactorSetup};
use crate::error::TwoFactorError;
use crate::events::{TwoFactorEnrolmentStarted, emit};
use crate::recovery;

/// Begins (or restarts) a pending enrolment: a fresh secret and recovery codes, stored with
/// `confirmed_at` cleared, and the one-time setup to show the user.
pub struct StartEnrolment<'a> {
    two_factor: &'a dyn TwoFactorApi,
    config: TwoFactorConfig,
}

impl<'a> StartEnrolment<'a> {
    /// The action, drawing its secret, codes and URI from `two_factor`.
    pub fn new(two_factor: &'a dyn TwoFactorApi, config: TwoFactorConfig) -> Self {
        Self { two_factor, config }
    }

    /// Starts `user`'s enrolment.
    ///
    /// # Errors
    ///
    /// [`TwoFactorError::AlreadyEnabled`] when two-factor is already confirmed; a framework
    /// error when the write fails.
    pub async fn execute(
        &self,
        user: &mut dyn TwoFactorAccount,
        options: EnrolmentOptions,
    ) -> Result<TwoFactorSetup, TwoFactorError> {
        if user.two_factor_state().enabled() {
            return Err(TwoFactorError::AlreadyEnabled);
        }

        let secret = self.two_factor.generate_secret(None).await?;
        let codes = self.two_factor.generate_recovery_codes(None).await?;
        let stored = recovery::for_storage(&codes, self.config.recovery_codes_storage).await?;

        user.write_two_factor(TwoFactorWrite {
            secret: Some(Some(secret.clone())),
            recovery_codes: Some(Some(stored)),
            confirmed_at: Some(None),
            last_used_timestep: Some(None),
        })
        .await?;

        emit(TwoFactorEnrolmentStarted {
            user: user.two_factor_reference(),
        })
        .await?;

        // Resolved here and passed explicitly, so the URI and the setup's issuer always agree,
        // whichever API is bound.
        let issuer = self.config.issuer_for(options.issuer.as_deref());
        let label = options.label.unwrap_or_else(|| user.two_factor_account_label());
        let provisioning_uri = self.two_factor.provisioning_uri(&secret, &label, Some(&issuer)).await?;

        Ok(TwoFactorSetup {
            secret,
            provisioning_uri,
            recovery_codes: codes,
            issuer,
        })
    }
}
