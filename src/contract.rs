use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;

use crate::account::TwoFactorAccount;
use crate::data::{EnrolmentOptions, TwoFactorSetup, TwoFactorStatus, VerificationResult};
use crate::error::TwoFactorError;

/// Everything the package offers an application: the TOTP primitives and the per-user flow.
/// [`TwoFactorManager`](crate::TwoFactorManager) implements it; [`TwoFactorFake`](crate::TwoFactorFake)
/// stands in for it in tests. Reach the per-user flow through
/// `for_user` (on `dyn TwoFactorApi`).
#[async_trait]
pub trait TwoFactorApi: Send + Sync {
    /// A fresh base32 secret of `length` characters (default `TWO_FACTOR_SECRET_LENGTH`).
    ///
    /// Fails with [`TwoFactorError::InvalidConfig`] for a length under 16 or over 4096.
    async fn generate_secret(&self, length: Option<usize>) -> Result<String, TwoFactorError>;

    /// The code for `secret` at `at` (default now).
    ///
    /// Fails with [`TwoFactorError::InvalidBase32`] or [`TwoFactorError::InvalidSecret`] for an
    /// unusable secret.
    async fn current_code(&self, secret: &str, at: Option<Timestamp>) -> Result<String, TwoFactorError>;

    /// The timestep `code` matches within `window` steps (default `TWO_FACTOR_WINDOW`) of now,
    /// or `None`. A bare check: no replay guard, no limiter, no events.
    ///
    /// Fails for a window over 2 and for an unusable secret.
    async fn verify(&self, secret: &str, code: &str, window: Option<u32>) -> Result<Option<i64>, TwoFactorError>;

    /// The `otpauth://totp/…` URI for `secret`, labelled `label`, for `issuer` (default
    /// `TWO_FACTOR_ISSUER`, else the app name).
    ///
    /// Fails for a secret that isn't base32 or is empty.
    async fn provisioning_uri(&self, secret: &str, label: &str, issuer: Option<&str>)
    -> Result<String, TwoFactorError>;

    /// `count` fresh recovery codes (default `TWO_FACTOR_RECOVERY_CODES_COUNT`), `XXXXX-XXXXX`.
    async fn generate_recovery_codes(&self, count: Option<usize>) -> Result<Vec<String>, TwoFactorError>;

    /// Begins (or restarts) `user`'s pending enrolment.
    async fn start(
        &self,
        user: &mut dyn TwoFactorAccount,
        options: EnrolmentOptions,
    ) -> Result<TwoFactorSetup, TwoFactorError>;

    /// Confirms `user`'s pending enrolment with its first code.
    async fn confirm(&self, user: &mut dyn TwoFactorAccount, code: &str) -> Result<(), TwoFactorError>;

    /// Attempts a login-challenge code for `user`.
    async fn attempt(&self, user: &mut dyn TwoFactorAccount, code: &str) -> Result<VerificationResult, TwoFactorError>;

    /// `user`'s two-factor state in one read.
    async fn status(&self, user: &dyn TwoFactorAccount) -> Result<TwoFactorStatus, TwoFactorError>;

    /// Replaces `user`'s recovery codes, returning the new set to show once.
    async fn regenerate_recovery_codes(&self, user: &mut dyn TwoFactorAccount) -> Result<Vec<String>, TwoFactorError>;

    /// Clears every two-factor column of `user`.
    async fn disable(&self, user: &mut dyn TwoFactorAccount) -> Result<(), TwoFactorError>;
}

impl dyn TwoFactorApi {
    /// The per-user flow for `user` (PHP `TwoFactor::for($user)`).
    pub fn for_user<'a>(&'a self, user: &'a mut dyn TwoFactorAccount) -> UserTwoFactor<'a> {
        UserTwoFactor { api: self, user }
    }
}

/// One user's two-factor flow, from [`for_user`](trait.TwoFactorApi.html#method.for_user).
pub struct UserTwoFactor<'a> {
    api: &'a dyn TwoFactorApi,
    user: &'a mut dyn TwoFactorAccount,
}

impl UserTwoFactor<'_> {
    /// Begins (or restarts) a pending enrolment; `label` and `issuer` default as
    /// [`EnrolmentOptions`] says.
    ///
    /// # Errors
    ///
    /// [`TwoFactorError::AlreadyEnabled`] when two-factor is already confirmed.
    pub async fn start(&mut self, label: Option<&str>, issuer: Option<&str>) -> Result<TwoFactorSetup, TwoFactorError> {
        let options = EnrolmentOptions {
            label: label.map(str::to_owned),
            issuer: issuer.map(str::to_owned),
        };
        self.api.start(self.user, options).await
    }

    /// Confirms the pending enrolment with its first code.
    ///
    /// # Errors
    ///
    /// [`TwoFactorError::NotPending`] / [`TwoFactorError::NotPendingAlreadyEnabled`] when
    /// nothing is pending, [`TwoFactorError::InvalidCode`] when the code doesn't verify.
    pub async fn confirm(&mut self, code: &str) -> Result<(), TwoFactorError> {
        self.api.confirm(self.user, code).await
    }

    /// Attempts a login-challenge code.
    ///
    /// # Errors
    ///
    /// [`TwoFactorError::RateLimited`] when the user's attempts are exhausted.
    pub async fn attempt(&mut self, code: &str) -> Result<VerificationResult, TwoFactorError> {
        self.api.attempt(self.user, code).await
    }

    /// The user's two-factor state.
    ///
    /// # Errors
    ///
    /// When stored encrypted recovery codes can't be decrypted.
    pub async fn status(&self) -> Result<TwoFactorStatus, TwoFactorError> {
        self.api.status(self.user).await
    }

    /// The user's recovery codes.
    pub fn recovery_codes(&mut self) -> UserRecoveryCodes<'_> {
        UserRecoveryCodes {
            api: self.api,
            user: self.user,
        }
    }

    /// Clears every two-factor column.
    ///
    /// # Errors
    ///
    /// When the write fails.
    pub async fn disable(&mut self) -> Result<(), TwoFactorError> {
        self.api.disable(self.user).await
    }
}

/// One user's recovery codes, from [`UserTwoFactor::recovery_codes`].
pub struct UserRecoveryCodes<'a> {
    api: &'a dyn TwoFactorApi,
    user: &'a mut dyn TwoFactorAccount,
}

impl UserRecoveryCodes<'_> {
    /// Replaces the codes, returning the new set to show once.
    ///
    /// # Errors
    ///
    /// When hashing, encrypting or the write fails.
    pub async fn regenerate(&mut self) -> Result<Vec<String>, TwoFactorError> {
        self.api.regenerate_recovery_codes(self.user).await
    }

    /// How many single-use codes remain.
    ///
    /// # Errors
    ///
    /// When stored encrypted codes can't be decrypted.
    pub async fn remaining(&self) -> Result<usize, TwoFactorError> {
        Ok(self.api.status(self.user).await?.recovery_codes_remaining)
    }
}
