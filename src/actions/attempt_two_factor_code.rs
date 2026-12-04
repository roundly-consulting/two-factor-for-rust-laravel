use super::{in_transaction, remaining};
use crate::account::TwoFactorAccount;
use crate::config::TwoFactorConfig;
use crate::contract::TwoFactorApi;
use crate::data::{AttemptLimit, TwoFactorMethod, VerificationResult};
use crate::error::TwoFactorError;
use crate::events::{
    RecoveryCodeConsumed, TwoFactorRateLimited, TwoFactorReplayDetected, TwoFactorVerificationFailed,
    TwoFactorVerified, emit,
};
use crate::guard::ReplayGuard;
use crate::{limiter, recovery, totp};

/// Attempts a login-challenge code: TOTP with replay protection, then a single-use recovery
/// code, all behind the per-user brute-force limiter. Reports which factor passed and how many
/// recovery codes remain, so a caller never has to listen to its own call.
pub struct AttemptTwoFactorCode<'a> {
    two_factor: &'a dyn TwoFactorApi,
    replay_guard: &'a dyn ReplayGuard,
    config: TwoFactorConfig,
}

impl<'a> AttemptTwoFactorCode<'a> {
    /// The action, verifying with `two_factor` and claiming timesteps with `replay_guard`.
    pub fn new(two_factor: &'a dyn TwoFactorApi, replay_guard: &'a dyn ReplayGuard, config: TwoFactorConfig) -> Self {
        Self {
            two_factor,
            replay_guard,
            config,
        }
    }

    /// Attempts `code` for `user`.
    ///
    /// # Errors
    ///
    /// [`TwoFactorError::RateLimited`] when the user's attempts are exhausted, a secret error when
    /// the stored secret is unusable, and a framework error when a query or the cache fails.
    pub async fn execute(
        &self,
        user: &mut dyn TwoFactorAccount,
        code: &str,
    ) -> Result<VerificationResult, TwoFactorError> {
        // Only a confirmed enrolment can satisfy a challenge: a pending secret is no working
        // second factor.
        let state = user.two_factor_state();
        let Some(secret) = state.secret().filter(|_| state.enabled()) else {
            return Ok(VerificationResult::failed(remaining(user, &self.config)?));
        };

        let limit = self.config.attempt_limit();
        let key = limiter::key(user);
        self.count_attempt(user, limit, &key).await?;

        // A code typed as "123 456" or "123-456" is verified as its digits; the recovery
        // fallback still gets it as typed.
        let normalized = totp::normalize(code, self.config.digits());
        if let Some(timestep) = self.two_factor.verify(secret, &normalized, None).await? {
            // A replay stays counted, like any other failure.
            if !self.replay_guard.claim(user, timestep).await? {
                emit(TwoFactorReplayDetected {
                    user: user.two_factor_reference(),
                    timestep,
                })
                .await?;
                return Ok(VerificationResult::replayed(remaining(user, &self.config)?));
            }

            Self::clear_attempts(limit, &key).await?;
            emit(TwoFactorVerified {
                user: user.two_factor_reference(),
                method: TwoFactorMethod::Totp,
            })
            .await?;
            return Ok(VerificationResult::via(
                TwoFactorMethod::Totp,
                remaining(user, &self.config)?,
            ));
        }

        let result = self.consume_recovery_code(user, code).await?;
        if result.verified {
            Self::clear_attempts(limit, &key).await?;
            emit(TwoFactorVerified {
                user: user.two_factor_reference(),
                method: TwoFactorMethod::RecoveryCode,
            })
            .await?;
        } else {
            emit(TwoFactorVerificationFailed {
                user: user.two_factor_reference(),
            })
            .await?;
        }
        Ok(result)
    }

    /// The recovery-code fallback. The match runs on an unlocked fresh read (in hashed storage it
    /// is one bcrypt per stored code, and every mistyped TOTP gets here); the spend is decided
    /// under a lock, re-confirming the matched entry by identity, so two concurrent requests
    /// carrying the same code can't both spend it.
    async fn consume_recovery_code(
        &self,
        user: &mut dyn TwoFactorAccount,
        code: &str,
    ) -> Result<VerificationResult, TwoFactorError> {
        let storage = self.config.recovery_codes_storage;
        let matched = match user.fresh_two_factor_state(false).await? {
            Some(fresh) => {
                let stored = recovery::decode(fresh.recovery_codes.as_ref(), storage)?;
                recovery::matching(&stored, code, storage).await
            }
            None => None,
        };

        let connection = user.two_factor_connection();
        let result = in_transaction(connection, async || {
            let Some(locked) = user.fresh_two_factor_state(true).await? else {
                return Ok(VerificationResult::failed(0));
            };
            let current = recovery::decode(locked.recovery_codes.as_ref(), storage)?;
            let Some(left) = matched.as_deref().and_then(|entry| recovery::without(&current, entry)) else {
                return Ok(VerificationResult::failed(current.len()));
            };

            let stored = recovery::encode(&left, storage)?;
            user.write_two_factor_recovery_codes_quietly(Some(stored)).await?;

            Ok(VerificationResult::via(TwoFactorMethod::RecoveryCode, left.len()))
        })
        .await?;

        if result.verified {
            emit(RecoveryCodeConsumed {
                user: user.two_factor_reference(),
                remaining: result.remaining_recovery_codes,
            })
            .await?;
        }
        Ok(result)
    }

    /// Counts this attempt before any verification work, as one atomic increment, and refuses
    /// it once the count passes the maximum. The count stands unless the code passes.
    async fn count_attempt(
        &self,
        user: &dyn TwoFactorAccount,
        limit: Option<AttemptLimit>,
        key: &str,
    ) -> Result<(), TwoFactorError> {
        let Some(limit) = limit else {
            return Ok(());
        };
        if limiter::hit(key, limit).await? <= limit.max {
            return Ok(());
        }

        let seconds = limiter::available_in(key).await?;
        emit(TwoFactorRateLimited {
            user: user.two_factor_reference(),
            seconds_until_available: seconds,
        })
        .await?;
        Err(TwoFactorError::RateLimited {
            seconds_until_available: seconds,
        })
    }

    async fn clear_attempts(limit: Option<AttemptLimit>, key: &str) -> Result<(), TwoFactorError> {
        if limit.is_some() {
            limiter::clear(key).await?;
        }
        Ok(())
    }
}
