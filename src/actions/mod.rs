//! The package's use cases. The manager calls them; call them directly when you need one
//! without the container. Each takes the [`TwoFactorApi`](crate::TwoFactorApi) whose
//! primitives (secret, codes, verify, URI) it uses, so a [`TwoFactorFake`](crate::TwoFactorFake)
//! drives the real writes with its canned values.

mod attempt_two_factor_code;
mod confirm_enrolment;
mod disable_two_factor;
mod regenerate_recovery_codes;
mod start_enrolment;

pub use attempt_two_factor_code::AttemptTwoFactorCode;
pub use confirm_enrolment::ConfirmEnrolment;
pub use disable_two_factor::DisableTwoFactor;
pub use regenerate_recovery_codes::RegenerateRecoveryCodes;
pub use start_enrolment::StartEnrolment;

use crate::account::TwoFactorAccount;
use crate::error::TwoFactorError;

/// Runs `callback` in a transaction on the user's connection. A framework failure rolls it back;
/// a refusal (nothing written yet) is returned as is.
pub(crate) async fn in_transaction<T, F>(user_connection: Option<String>, callback: F) -> Result<T, TwoFactorError>
where
    F: AsyncFnOnce() -> Result<T, TwoFactorError>,
{
    let connection = match user_connection {
        Some(name) => laravel::db::connection(&name)?,
        None => laravel::db::default_connection()?,
    };
    connection
        .transaction(async |_transaction| match callback().await {
            Err(TwoFactorError::Framework(error)) => Err(error),
            outcome => Ok(outcome),
        })
        .await?
}

/// How many recovery codes the user's model holds.
pub(crate) fn remaining(user: &dyn TwoFactorAccount, config: &crate::TwoFactorConfig) -> Result<usize, TwoFactorError> {
    Ok(crate::recovery::decode(
        user.two_factor_state().recovery_codes.as_ref(),
        config.recovery_codes_storage,
    )?
    .len())
}
