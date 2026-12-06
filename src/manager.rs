use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;

use crate::account::TwoFactorAccount;
use crate::actions::{
    AttemptTwoFactorCode, ConfirmEnrolment, DisableTwoFactor, RegenerateRecoveryCodes, StartEnrolment,
};
use crate::data::{EnrolmentOptions, TwoFactorSetup, TwoFactorStatus, VerificationResult};
use crate::error::TwoFactorError;
use crate::guard::ReplayGuard;
use crate::{TwoFactorApi, TwoFactorConfig, recovery, totp};

/// The package's API: the TOTP primitives from the configuration, and one action per user
/// operation.
#[derive(Debug, Clone, Copy, Default)]
pub struct TwoFactorManager;

impl TwoFactorManager {
    fn config() -> TwoFactorConfig {
        TwoFactorConfig::current()
    }

    async fn replay_guard() -> Result<laravel::container::Inject<dyn ReplayGuard>, TwoFactorError> {
        Ok(package_toolkit_for_rust_laravel::app::resolve::<dyn ReplayGuard>().await?)
    }
}

#[async_trait]
impl TwoFactorApi for TwoFactorManager {
    async fn generate_secret(&self, length: Option<usize>) -> Result<String, TwoFactorError> {
        totp::generate_secret(&Self::config(), length)
    }

    async fn current_code(&self, secret: &str, at: Option<Timestamp>) -> Result<String, TwoFactorError> {
        totp::current_code(&Self::config(), secret, at)
    }

    async fn verify(&self, secret: &str, code: &str, window: Option<u32>) -> Result<Option<i64>, TwoFactorError> {
        totp::verify(&Self::config(), secret, code, window)
    }

    async fn provisioning_uri(
        &self,
        secret: &str,
        label: &str,
        issuer: Option<&str>,
    ) -> Result<String, TwoFactorError> {
        totp::provisioning_uri(&Self::config(), secret, label, issuer)
    }

    async fn generate_recovery_codes(&self, count: Option<usize>) -> Result<Vec<String>, TwoFactorError> {
        let count = count.unwrap_or_else(|| usize::try_from(Self::config().recovery_codes_count.get()).unwrap_or(8));
        recovery::generate(count)
    }

    async fn start(
        &self,
        user: &mut dyn TwoFactorAccount,
        options: EnrolmentOptions,
    ) -> Result<TwoFactorSetup, TwoFactorError> {
        StartEnrolment::new(self, Self::config()).execute(user, options).await
    }

    async fn confirm(&self, user: &mut dyn TwoFactorAccount, code: &str) -> Result<(), TwoFactorError> {
        let guard = Self::replay_guard().await?;
        ConfirmEnrolment::new(self, &*guard, Self::config())
            .execute(user, code)
            .await
    }

    async fn attempt(&self, user: &mut dyn TwoFactorAccount, code: &str) -> Result<VerificationResult, TwoFactorError> {
        let guard = Self::replay_guard().await?;
        AttemptTwoFactorCode::new(self, &*guard, Self::config())
            .execute(user, code)
            .await
    }

    async fn status(&self, user: &dyn TwoFactorAccount) -> Result<TwoFactorStatus, TwoFactorError> {
        TwoFactorStatus::of(user, Self::config().recovery_codes_storage)
    }

    async fn regenerate_recovery_codes(&self, user: &mut dyn TwoFactorAccount) -> Result<Vec<String>, TwoFactorError> {
        RegenerateRecoveryCodes::new(self, Self::config()).execute(user).await
    }

    async fn disable(&self, user: &mut dyn TwoFactorAccount) -> Result<(), TwoFactorError> {
        DisableTwoFactor::new().execute(user).await
    }
}
