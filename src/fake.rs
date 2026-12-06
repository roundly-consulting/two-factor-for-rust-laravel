use std::fmt;
use std::sync::{Mutex, MutexGuard};

use crypto_for_rust_laravel::hash::constant_time_equals;
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::reference::ModelRef;

use crate::account::TwoFactorAccount;
use crate::actions::{ConfirmEnrolment, DisableTwoFactor, RegenerateRecoveryCodes, StartEnrolment};
use crate::data::{EnrolmentOptions, TwoFactorMethod, TwoFactorSetup, TwoFactorStatus, VerificationResult};
use crate::error::TwoFactorError;
use crate::events::{
    RecoveryCodeConsumed, TwoFactorReplayDetected, TwoFactorVerificationFailed, TwoFactorVerified, emit,
};
use crate::guard::ReplayGuard;
use crate::{TwoFactorApi, TwoFactorConfig, recovery, totp};

const CANNED_SECRET: &str = "FAKESECRET234567";
const CANNED_CODE: &str = "123456";

/// A no-crypto test double for [`TwoFactorApi`]: outcomes are programmed
/// ([`accept`](Self::accept), [`accept_recovery_code`](Self::accept_recovery_code),
/// [`reject`](Self::reject), [`replay`](Self::replay), [`accept_code`](Self::accept_code)) and
/// every attempt is recorded, so a host tests its two-factor flow without freezing the clock or
/// threading real secrets.
///
/// Like the real API, an attempt fails a user without confirmed two-factor whatever is
/// programmed, dispatches the same events (a replay carries timestep 0, the step the fake's
/// `verify` reports), and a recovery-code pass spends one stored code (the first). Enrolment
/// writes (`start`, `confirm`, `disable`, regenerating codes) run the real actions with the
/// fake's canned secret, codes and programmable `verify`, and are recorded once they succeed.
/// Assertions panic.
///
/// ```ignore
/// let fake = Arc::new(TwoFactorFake::new());
/// fake.accept();
/// app.swap_as(fake.clone() as Arc<dyn TwoFactorApi>);
/// // … run the code under test …
/// fake.assert_verified_for(&user);
/// ```
#[derive(Default)]
pub struct TwoFactorFake {
    state: Mutex<FakeState>,
}

#[derive(Default)]
struct FakeState {
    rejects: bool,
    only_code: Option<String>,
    method: Option<TwoFactorMethod>,
    replays: bool,
    remaining: Option<usize>,
    secret: Option<String>,
    recovery_codes: Option<Vec<String>>,
    verifications: Vec<Verification>,
    attempted: Vec<String>,
    started: Vec<ModelRef>,
    confirmed: Vec<ModelRef>,
    disabled: Vec<ModelRef>,
    regenerated: Vec<ModelRef>,
}

struct Verification {
    user: ModelRef,
    verified: bool,
    method: Option<TwoFactorMethod>,
}

impl fmt::Debug for TwoFactorFake {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.state();
        formatter
            .debug_struct("TwoFactorFake")
            .field("verifications", &state.verifications.len())
            .field("started", &state.started)
            .field("confirmed", &state.confirmed)
            .field("disabled", &state.disabled)
            .field("regenerated", &state.regenerated)
            .finish_non_exhaustive()
    }
}

impl TwoFactorFake {
    /// A fake that accepts every code as a TOTP code.
    pub fn new() -> Self {
        Self::default()
    }

    fn state(&self) -> MutexGuard<'_, FakeState> {
        self.state.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Accepts every code, via TOTP (the default).
    pub fn accept(&self) -> &Self {
        self.succeed_via(TwoFactorMethod::Totp)
    }

    /// Accepts every code, via a recovery code (spending the first stored one).
    pub fn accept_recovery_code(&self) -> &Self {
        self.succeed_via(TwoFactorMethod::RecoveryCode)
    }

    /// Rejects every code.
    pub fn reject(&self) -> &Self {
        let mut state = self.state();
        state.rejects = true;
        state.only_code = None;
        state.replays = false;
        drop(state);
        self
    }

    /// Reports every code as a replay.
    pub fn replay(&self) -> &Self {
        self.reject();
        self.state().replays = true;
        self
    }

    /// Accepts only `code` (as typed, or as its digits).
    pub fn accept_code(&self, code: impl Into<String>) -> &Self {
        let mut state = self.state();
        state.only_code = Some(code.into());
        state.replays = false;
        drop(state);
        self
    }

    /// Reports `remaining` recovery codes in every result.
    pub fn with_remaining_recovery_codes(&self, remaining: usize) -> &Self {
        self.state().remaining = Some(remaining);
        self
    }

    /// Hands out `secret` from [`generate_secret`](TwoFactorApi::generate_secret).
    pub fn with_secret(&self, secret: impl Into<String>) -> &Self {
        self.state().secret = Some(secret.into());
        self
    }

    /// Hands out `codes` from [`generate_recovery_codes`](TwoFactorApi::generate_recovery_codes).
    pub fn with_recovery_codes(&self, codes: impl IntoIterator<Item = impl Into<String>>) -> &Self {
        self.state().recovery_codes = Some(codes.into_iter().map(Into::into).collect());
        self
    }

    fn succeed_via(&self, method: TwoFactorMethod) -> &Self {
        let mut state = self.state();
        state.rejects = false;
        state.only_code = None;
        state.replays = false;
        state.method = Some(method);
        drop(state);
        self
    }

    fn passes(&self, code: &str) -> bool {
        let state = self.state();
        match &state.only_code {
            Some(only) => constant_time_equals(only, code),
            None => !state.rejects,
        }
    }

    async fn outcome(&self, user: &mut dyn TwoFactorAccount, code: &str) -> Result<VerificationResult, TwoFactorError> {
        let config = TwoFactorConfig::current();
        let stored = crate::actions::remaining(user, &config)?;
        let (replays, method, programmed) = {
            let state = self.state();
            (
                state.replays,
                state.method.unwrap_or(TwoFactorMethod::Totp),
                state.remaining,
            )
        };
        let remaining = programmed.unwrap_or(stored);

        // Like the real action: only a confirmed enrolment passes, whatever is programmed, and
        // no event fires.
        if !user.two_factor_state().enabled() {
            return Ok(VerificationResult::failed(remaining));
        }

        if replays {
            emit(TwoFactorReplayDetected {
                user: user.two_factor_reference(),
                timestep: 0,
            })
            .await?;
            return Ok(VerificationResult::replayed(remaining));
        }

        if !self.passes(code) && !self.passes(&totp::normalize(code, config.digits())) {
            emit(TwoFactorVerificationFailed {
                user: user.two_factor_reference(),
            })
            .await?;
            return Ok(VerificationResult::failed(remaining));
        }

        let result = if method == TwoFactorMethod::RecoveryCode {
            let left = Self::spend_recovery_code(user, &config).await?;
            let result =
                VerificationResult::via(method, programmed.or(left).unwrap_or_else(|| stored.saturating_sub(1)));
            emit(RecoveryCodeConsumed {
                user: user.two_factor_reference(),
                remaining: result.remaining_recovery_codes,
            })
            .await?;
            result
        } else {
            VerificationResult::via(method, remaining)
        };
        emit(TwoFactorVerified {
            user: user.two_factor_reference(),
            method,
        })
        .await?;
        Ok(result)
    }

    /// Spends the first stored recovery code, so the status agrees with the result.
    async fn spend_recovery_code(
        user: &mut dyn TwoFactorAccount,
        config: &TwoFactorConfig,
    ) -> Result<Option<usize>, TwoFactorError> {
        let Some(row) = user.fresh_two_factor_state(false).await? else {
            return Ok(None);
        };
        let codes = recovery::decode(row.recovery_codes.as_ref(), config.recovery_codes_storage)?;
        let Some((_, left)) = codes.split_first() else {
            return Ok(None);
        };
        let stored = recovery::encode(left, config.recovery_codes_storage)?;
        user.write_two_factor_recovery_codes_quietly(Some(stored)).await?;
        Ok(Some(left.len()))
    }

    async fn replay_guard() -> Result<laravel::container::Inject<dyn ReplayGuard>, TwoFactorError> {
        Ok(package_toolkit_for_rust_laravel::app::resolve::<dyn ReplayGuard>().await?)
    }

    /// Asserts an enrolment was started (for `user`, when given).
    ///
    /// # Panics
    ///
    /// When none was.
    #[track_caller]
    pub fn assert_started(&self, user: Option<&dyn TwoFactorAccount>) {
        assert_recorded(&self.state().started, user, "an enrolment start");
    }

    /// Asserts no enrolment was started.
    ///
    /// # Panics
    ///
    /// When one was.
    #[track_caller]
    pub fn assert_nothing_started(&self) {
        assert_none_recorded(&self.state().started, "enrolment start");
    }

    /// Asserts an enrolment was confirmed (for `user`, when given).
    ///
    /// # Panics
    ///
    /// When none was.
    #[track_caller]
    pub fn assert_confirmed(&self, user: Option<&dyn TwoFactorAccount>) {
        assert_recorded(&self.state().confirmed, user, "a confirmed enrolment");
    }

    /// Asserts no enrolment was confirmed.
    ///
    /// # Panics
    ///
    /// When one was.
    #[track_caller]
    pub fn assert_nothing_confirmed(&self) {
        assert_none_recorded(&self.state().confirmed, "confirmation");
    }

    /// Asserts two-factor was disabled (for `user`, when given).
    ///
    /// # Panics
    ///
    /// When it wasn't.
    #[track_caller]
    pub fn assert_disabled(&self, user: Option<&dyn TwoFactorAccount>) {
        assert_recorded(&self.state().disabled, user, "two-factor to be disabled");
    }

    /// Asserts two-factor was never disabled.
    ///
    /// # Panics
    ///
    /// When it was.
    #[track_caller]
    pub fn assert_nothing_disabled(&self) {
        assert_none_recorded(&self.state().disabled, "disable");
    }

    /// Asserts recovery codes were regenerated (for `user`, when given).
    ///
    /// # Panics
    ///
    /// When they weren't.
    #[track_caller]
    pub fn assert_regenerated(&self, user: Option<&dyn TwoFactorAccount>) {
        assert_recorded(&self.state().regenerated, user, "recovery codes to be regenerated");
    }

    /// Asserts recovery codes were never regenerated.
    ///
    /// # Panics
    ///
    /// When they were.
    #[track_caller]
    pub fn assert_nothing_regenerated(&self) {
        assert_none_recorded(&self.state().regenerated, "recovery-code regeneration");
    }

    /// Asserts at least one attempt passed.
    ///
    /// # Panics
    ///
    /// When none did.
    #[track_caller]
    pub fn assert_verified(&self) {
        assert!(
            self.state()
                .verifications
                .iter()
                .any(|verification| verification.verified),
            "Expected at least one successful verification, but none succeeded."
        );
    }

    /// Asserts an attempt passed for `user`.
    ///
    /// # Panics
    ///
    /// When none did.
    #[track_caller]
    pub fn assert_verified_for(&self, user: &dyn TwoFactorAccount) {
        let user = user.two_factor_reference();
        assert!(
            self.state()
                .verifications
                .iter()
                .any(|verification| verification.verified && verification.user == user),
            "Expected a successful verification for the given user, but none was recorded."
        );
    }

    /// Asserts an attempt passed via `method`.
    ///
    /// # Panics
    ///
    /// When none did.
    #[track_caller]
    pub fn assert_verified_via(&self, method: TwoFactorMethod) {
        assert!(
            self.state()
                .verifications
                .iter()
                .any(|verification| verification.verified && verification.method == Some(method)),
            "Expected a successful verification via [{}], but none was recorded.",
            method.as_str()
        );
    }

    /// Asserts at least one attempt failed.
    ///
    /// # Panics
    ///
    /// When none did.
    #[track_caller]
    pub fn assert_verification_failed(&self) {
        assert!(
            self.state()
                .verifications
                .iter()
                .any(|verification| !verification.verified),
            "Expected at least one failed verification, but none failed."
        );
    }

    /// Asserts nothing was attempted.
    ///
    /// # Panics
    ///
    /// When something was.
    #[track_caller]
    pub fn assert_nothing_verified(&self) {
        let count = self.state().verifications.len();
        assert!(count == 0, "Expected no verifications, but {count} were recorded.");
    }

    /// Asserts exactly `count` attempts.
    ///
    /// # Panics
    ///
    /// When the count differs.
    #[track_caller]
    pub fn assert_verify_count(&self, count: usize) {
        let actual = self.state().verifications.len();
        assert!(
            actual == count,
            "Expected {count} verification(s), but {actual} were recorded."
        );
    }

    /// Asserts `code` was attempted or verified.
    ///
    /// # Panics
    ///
    /// When it wasn't.
    #[track_caller]
    pub fn assert_code_attempted(&self, code: &str) {
        assert!(
            self.state().attempted.iter().any(|attempted| attempted == code),
            "Expected the given code to have been attempted, but it was not."
        );
    }
}

#[track_caller]
fn assert_recorded(recorded: &[ModelRef], user: Option<&dyn TwoFactorAccount>, what: &str) {
    let user = user.map(TwoFactorAccount::two_factor_reference);
    let found = recorded
        .iter()
        .any(|candidate| user.as_ref().is_none_or(|user| candidate == user));
    let suffix = if user.is_some() { " for the given user" } else { "" };
    assert!(found, "Expected {what}{suffix}, but none was recorded.");
}

#[track_caller]
fn assert_none_recorded(recorded: &[ModelRef], what: &str) {
    let count = recorded.len();
    assert!(count == 0, "Expected no {what}, but {count} were recorded.");
}

#[async_trait]
impl TwoFactorApi for TwoFactorFake {
    async fn generate_secret(&self, length: Option<usize>) -> Result<String, TwoFactorError> {
        if let Some(secret) = &self.state().secret {
            return Ok(secret.clone());
        }
        // Unset: the configured length, as the real service does.
        let length =
            length.unwrap_or_else(|| usize::try_from(TwoFactorConfig::current().secret_length.get()).unwrap_or(32));
        Ok(CANNED_SECRET.chars().cycle().take(length).collect())
    }

    async fn current_code(&self, _secret: &str, _at: Option<Timestamp>) -> Result<String, TwoFactorError> {
        Ok(CANNED_CODE.to_owned())
    }

    async fn verify(&self, _secret: &str, code: &str, _window: Option<u32>) -> Result<Option<i64>, TwoFactorError> {
        self.state().attempted.push(code.to_owned());
        Ok(self.passes(code).then_some(0))
    }

    async fn provisioning_uri(
        &self,
        secret: &str,
        label: &str,
        issuer: Option<&str>,
    ) -> Result<String, TwoFactorError> {
        let issuer = raw_url_encode(issuer.unwrap_or("Fake"));
        Ok(format!(
            "otpauth://totp/{issuer}:{}?secret={secret}&issuer={issuer}",
            raw_url_encode(label)
        ))
    }

    async fn generate_recovery_codes(&self, count: Option<usize>) -> Result<Vec<String>, TwoFactorError> {
        if let Some(codes) = &self.state().recovery_codes {
            return Ok(codes.clone());
        }
        Ok((1..=count
            .unwrap_or_else(|| usize::try_from(TwoFactorConfig::current().recovery_codes_count.get()).unwrap_or(8)))
            .map(|index| format!("FAKE-{index:04}-{index:04}"))
            .collect())
    }

    async fn start(
        &self,
        user: &mut dyn TwoFactorAccount,
        options: EnrolmentOptions,
    ) -> Result<TwoFactorSetup, TwoFactorError> {
        let setup = StartEnrolment::new(self, TwoFactorConfig::current())
            .execute(user, options)
            .await?;
        self.state().started.push(user.two_factor_reference());
        Ok(setup)
    }

    async fn confirm(&self, user: &mut dyn TwoFactorAccount, code: &str) -> Result<(), TwoFactorError> {
        let guard = Self::replay_guard().await?;
        ConfirmEnrolment::new(self, &*guard, TwoFactorConfig::current())
            .execute(user, code)
            .await?;
        self.state().confirmed.push(user.two_factor_reference());
        Ok(())
    }

    async fn attempt(&self, user: &mut dyn TwoFactorAccount, code: &str) -> Result<VerificationResult, TwoFactorError> {
        self.state().attempted.push(code.to_owned());
        let result = self.outcome(user, code).await?;
        self.state().verifications.push(Verification {
            user: user.two_factor_reference(),
            verified: result.verified,
            method: result.method,
        });
        Ok(result)
    }

    async fn status(&self, user: &dyn TwoFactorAccount) -> Result<TwoFactorStatus, TwoFactorError> {
        TwoFactorStatus::of(user, TwoFactorConfig::current().recovery_codes_storage)
    }

    async fn regenerate_recovery_codes(&self, user: &mut dyn TwoFactorAccount) -> Result<Vec<String>, TwoFactorError> {
        let codes = RegenerateRecoveryCodes::new(self, TwoFactorConfig::current())
            .execute(user)
            .await?;
        self.state().regenerated.push(user.two_factor_reference());
        Ok(codes)
    }

    async fn disable(&self, user: &mut dyn TwoFactorAccount) -> Result<(), TwoFactorError> {
        DisableTwoFactor::new().execute(user).await?;
        self.state().disabled.push(user.two_factor_reference());
        Ok(())
    }
}

/// PHP's `rawurlencode`: everything but `A–Z a–z 0–9 - _ . ~` as `%XX`.
fn raw_url_encode(text: &str) -> String {
    use std::fmt::Write as _;

    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(char::from(byte));
        } else {
            let _ = write!(out, "%{byte:02X}");
        }
    }
    out
}
