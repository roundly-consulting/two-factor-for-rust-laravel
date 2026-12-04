//! The crate's one error type, a variant per exception class of the PHP twin, with its English
//! message. The lines PHP passes through `__()` go through the toolkit translator, so an
//! application's `<locale>.json` translates them as Laravel's does.

use std::time::Duration;

use crypto_for_rust_laravel::CryptoError;
use package_toolkit_for_rust_laravel::retry_after::RetryAfter;
use package_toolkit_for_rust_laravel::translation;

/// Everything that can go wrong in two-factor authentication.
#[derive(Debug, thiserror::Error, laravel::errors::Status)]
pub enum TwoFactorError {
    /// The confirmation code didn't verify (PHP `InvalidTwoFactorCodeException`).
    #[error("{}", translation::trans("The provided two-factor code is invalid."))]
    #[status(422)]
    InvalidCode,

    /// `start` on an enabled enrolment (PHP `TwoFactorAlreadyEnabledException`).
    #[error("{}", translation::trans("Two-factor authentication is already enabled."))]
    #[status(409)]
    AlreadyEnabled,

    /// `confirm` without a pending enrolment (PHP `TwoFactorNotPendingException`).
    #[error("{}", translation::trans("There is no pending two-factor enrolment to confirm."))]
    #[status(409)]
    NotPending,

    /// `confirm` on an enabled enrolment (PHP `TwoFactorNotPendingException::alreadyEnabled`).
    #[error(
        "{}",
        translation::trans("Two-factor authentication is already enabled; there is no pending enrolment to confirm.")
    )]
    #[status(409)]
    NotPendingAlreadyEnabled,

    /// The brute-force limiter locked the user's challenge (PHP `TwoFactorRateLimitedException`).
    #[error("Too many two-factor attempts; retry in {seconds_until_available} second(s).")]
    #[status(429)]
    RateLimited {
        /// Seconds until the next attempt is counted again.
        seconds_until_available: u64,
    },

    /// A setting or an explicit argument out of bounds (PHP `InvalidTwoFactorConfigException`).
    #[error(transparent)]
    #[status(500)]
    InvalidConfig(#[from] InvalidConfig),

    /// A secret that isn't valid base32 (PHP `InvalidBase32Exception`).
    #[error("The two-factor secret is not valid base32. {0}")]
    #[status(500)]
    InvalidBase32(CryptoError),

    /// A base32 secret that is no usable key: empty, too short or all zero (PHP
    /// `InvalidTwoFactorSecretException`).
    #[error("The two-factor secret is not a usable key. {0}")]
    #[status(500)]
    InvalidSecret(CryptoError),

    /// The CSPRNG or another crypto primitive failed.
    #[error("{0}")]
    #[status(500)]
    Crypto(CryptoError),

    /// A stored recovery-code column that can't be read in the configured storage mode.
    #[error("The stored two-factor recovery codes could not be read.")]
    #[status(500)]
    UnreadableRecoveryCodes,

    /// The database, cache, hasher or encrypter failed.
    #[error("{0}")]
    #[status(500)]
    Framework(laravel::Error),
}

impl TwoFactorError {
    /// The PHP twin's exception class basename (`InvalidTwoFactorCodeException`, …); a
    /// framework failure is `Framework`.
    pub fn kind(&self) -> &'static str {
        match self {
            Self::InvalidCode => "InvalidTwoFactorCodeException",
            Self::AlreadyEnabled => "TwoFactorAlreadyEnabledException",
            Self::NotPending | Self::NotPendingAlreadyEnabled => "TwoFactorNotPendingException",
            Self::RateLimited { .. } => "TwoFactorRateLimitedException",
            Self::InvalidConfig(_) => "InvalidTwoFactorConfigException",
            Self::InvalidBase32(_) => "InvalidBase32Exception",
            Self::InvalidSecret(_) => "InvalidTwoFactorSecretException",
            Self::UnreadableRecoveryCodes => "UnreadableRecoveryCodes",
            Self::Crypto(_) => "Crypto",
            Self::Framework(_) => "Framework",
        }
    }

    /// Re-classifies a crypto failure on a secret: an encoding failure is
    /// [`InvalidBase32`](Self::InvalidBase32), any other is [`InvalidSecret`](Self::InvalidSecret).
    pub(crate) fn from_crypto(error: CryptoError) -> Self {
        Self::Crypto(error)
    }

    /// Re-classifies a crypto failure on a secret (see [`kind`](Self::kind)).
    pub(crate) fn from_secret(error: CryptoError) -> Self {
        match error {
            CryptoError::InvalidEncoding(_) => Self::InvalidBase32(error),
            other => Self::InvalidSecret(other),
        }
    }
}

impl From<laravel::Error> for TwoFactorError {
    fn from(error: laravel::Error) -> Self {
        Self::Framework(error)
    }
}

impl RetryAfter for TwoFactorError {
    fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::RateLimited {
                seconds_until_available,
            } => Some(Duration::from_secs(*seconds_until_available)),
            _ => None,
        }
    }
}

/// A two-factor setting or argument outside its bounds, with the PHP twin's message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum InvalidConfig {
    /// A drift window over two steps.
    #[error("Invalid two-factor \"window\" ({0}); expected an integer between 0 and 2 timesteps.")]
    Window(u32),
    /// A secret length under 16 characters.
    #[error("Invalid two-factor \"secret_length\" ({0}); expected at least 16 base32 characters (80+ bits).")]
    SecretLength(usize),
    /// A secret length over the generator's maximum.
    #[error("Invalid two-factor \"secret_length\" ({value}); expected at most {maximum} base32 characters.")]
    SecretLengthTooLong {
        /// The requested length.
        value: usize,
        /// The longest secret the generator makes.
        maximum: usize,
    },
    /// A cache-guard TTL shorter than a code stays valid.
    #[error(
        "Invalid two-factor \"cache.ttl\" ({value}); expected at least {minimum} seconds, (2 × window + 1) × period, so a claimed code cannot outlive its replay record."
    )]
    CacheTtl {
        /// The configured TTL.
        value: i64,
        /// `(2 × window + 1) × period`.
        minimum: i64,
    },
}
