//! The package's settings, read from the environment with the PHP twin's names and defaults.

use std::fmt;
use std::str::FromStr;

use crypto_for_rust_laravel::otp::OtpAlgorithm;
use laravel::config::Section;
use package_toolkit_for_rust_laravel::config::{ConfigValueError, Ranged};

use crate::error::TwoFactorError;

/// `i64::MAX`, the open upper bound.
const OPEN: i64 = i64::MAX;

/// The package's settings. A blank variable takes its default; a value that doesn't parse or is
/// out of range stops the application at start, rather than silently weakening two-factor.
#[derive(Clone, Debug, Section)]
pub struct TwoFactorConfig {
    /// The TOTP HMAC (`TWO_FACTOR_ALGORITHM`: `sha1`, `sha256` or `sha512`).
    #[env("TWO_FACTOR_ALGORITHM", default = "sha1")]
    pub algorithm: Algorithm,

    /// Code length (`TWO_FACTOR_DIGITS`, 6–8).
    #[env("TWO_FACTOR_DIGITS", default = "6")]
    pub digits: Ranged<6, 8>,

    /// Seconds per timestep (`TWO_FACTOR_PERIOD`, 15–120).
    #[env("TWO_FACTOR_PERIOD", default = "30")]
    pub period: Ranged<15, 120>,

    /// Accepted drift, in timesteps either side (`TWO_FACTOR_WINDOW`, 0–2).
    #[env("TWO_FACTOR_WINDOW", default = "1")]
    pub window: Ranged<0, 2>,

    /// Base32 characters in a new secret (`TWO_FACTOR_SECRET_LENGTH`, 16–4096; 32 is 160 bits).
    /// A length no base32 string can have (8n + 1, 3 or 6) is rounded up by one.
    #[env("TWO_FACTOR_SECRET_LENGTH", default = "32")]
    pub secret_length: Ranged<16, 4096>,

    /// The issuer in the `otpauth://` URI (`TWO_FACTOR_ISSUER`; unset or blank is the app name).
    #[env("TWO_FACTOR_ISSUER")]
    pub issuer: Option<String>,

    /// Recovery codes in a fresh set (`TWO_FACTOR_RECOVERY_CODES_COUNT`, at least 1).
    #[env("TWO_FACTOR_RECOVERY_CODES_COUNT", default = "8")]
    pub recovery_codes_count: Ranged<1, 4096>,

    /// How recovery codes are kept at rest (`TWO_FACTOR_RECOVERY_CODES_STORAGE`: `hashed` or
    /// `encrypted`).
    #[env("TWO_FACTOR_RECOVERY_CODES_STORAGE", default = "hashed")]
    pub recovery_codes_storage: RecoveryCodeStorage,

    /// Whether the built-in brute-force limiter runs (`TWO_FACTOR_ATTEMPTS_ENABLED`; PHP's
    /// `attempts => null`). Off, rely on your own throttle middleware.
    #[env("TWO_FACTOR_ATTEMPTS_ENABLED", default = true)]
    pub attempts_enabled: bool,

    /// Failed attempts before the lockout (`TWO_FACTOR_ATTEMPTS_MAX`, at least 1).
    #[env("TWO_FACTOR_ATTEMPTS_MAX", default = "5")]
    pub attempts_max: Ranged<1, OPEN>,

    /// Seconds the lockout window lasts (`TWO_FACTOR_ATTEMPTS_DECAY`, at least 1).
    #[env("TWO_FACTOR_ATTEMPTS_DECAY", default = "60")]
    pub attempts_decay: Ranged<1, OPEN>,

    /// Replay protection (`TWO_FACTOR_REPLAY_GUARD`: `column`, `cache` or `none`).
    #[env("TWO_FACTOR_REPLAY_GUARD", default = "column")]
    pub replay_guard: ReplayGuardMode,

    /// The cache store of the cache replay guard (`TWO_FACTOR_CACHE_STORE`; unset is the default
    /// store).
    #[env("TWO_FACTOR_CACHE_STORE")]
    pub cache_store: Option<String>,

    /// Seconds the cache replay guard keeps the last used timestep (`TWO_FACTOR_CACHE_TTL`, at
    /// least `(2 × window + 1) × period`).
    #[env("TWO_FACTOR_CACHE_TTL", default = "86400")]
    pub cache_ttl: Ranged<1, OPEN>,

    /// The table the shipped migration adds the columns to (`TWO_FACTOR_TABLE`).
    #[env("TWO_FACTOR_TABLE", default = "users")]
    pub table: String,

    /// Whether the package's migration runs (`TWO_FACTOR_RUN_MIGRATIONS`). Turn it off to add
    /// the columns in your own migration with [`schema`](crate::schema).
    #[env("TWO_FACTOR_RUN_MIGRATIONS", default = true)]
    pub run_migrations: bool,
}

impl TwoFactorConfig {
    /// The running application's settings; the defaults outside one.
    pub fn current() -> Self {
        if laravel::context::Context::current().is_none() {
            return Self::from_env(&laravel::config::Env::default());
        }
        laravel::config().section::<Self>().clone()
    }

    /// The brute-force limiter's budget, or `None` when it is switched off.
    pub fn attempt_limit(&self) -> Option<crate::data::AttemptLimit> {
        self.attempts_enabled.then(|| crate::data::AttemptLimit {
            max: self.attempts_max.get(),
            decay: self.attempts_decay.get(),
        })
    }

    /// The issuer: `issuer` when it isn't blank, else the configured one, else the app name.
    pub fn issuer_for(&self, issuer: Option<&str>) -> String {
        [issuer, self.issuer.as_deref()]
            .into_iter()
            .flatten()
            .find(|candidate| !crate::totp::php_trim(candidate).is_empty())
            .map_or_else(
                || {
                    laravel::context::Context::current()
                        .map_or_else(|| "Laravel".to_owned(), |_| laravel::config().app.name.clone())
                },
                str::to_owned,
            )
    }

    /// Checks the rules that span several settings: the cache guard's TTL must outlive every
    /// code it records.
    pub fn validate(&self) -> Result<(), TwoFactorError> {
        let minimum = (2 * self.window.get() + 1) * self.period.get();
        if self.replay_guard == ReplayGuardMode::Cache && self.cache_ttl.get() < minimum {
            return Err(TwoFactorError::InvalidConfig(crate::error::InvalidConfig::CacheTtl {
                value: self.cache_ttl.get(),
                minimum,
            }));
        }
        Ok(())
    }

    pub(crate) fn digits(&self) -> u32 {
        u32::try_from(self.digits.get()).unwrap_or(6)
    }

    pub(crate) fn period(&self) -> u64 {
        u64::try_from(self.period.get()).unwrap_or(30)
    }

    pub(crate) fn window(&self) -> u32 {
        u32::try_from(self.window.get()).unwrap_or(1)
    }
}

/// The TOTP HMAC, as configured (`sha1`, `sha256`, `sha512`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Algorithm(pub OtpAlgorithm);

impl FromStr for Algorithm {
    type Err = ConfigValueError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "sha1" => Ok(Self(OtpAlgorithm::Sha1)),
            "sha256" => Ok(Self(OtpAlgorithm::Sha256)),
            "sha512" => Ok(Self(OtpAlgorithm::Sha512)),
            other => Err(ConfigValueError(format!(
                "Unsupported two-factor hash algorithm \"{other}\"; expected sha1, sha256 or sha512."
            ))),
        }
    }
}

impl From<&str> for Algorithm {
    fn from(value: &str) -> Self {
        value.parse().unwrap_or_default()
    }
}

impl fmt::Display for Algorithm {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0.as_str())
    }
}

/// How recovery codes are kept at rest.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum RecoveryCodeStorage {
    /// The plaintext codes, encrypted with the application key (PHP's `encrypted:array` cast).
    Encrypted,
    /// One bcrypt hash per code (PHP's `array` cast over `Hash::make`).
    #[default]
    Hashed,
}

impl RecoveryCodeStorage {
    /// The configured value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Encrypted => "encrypted",
            Self::Hashed => "hashed",
        }
    }
}

impl FromStr for RecoveryCodeStorage {
    type Err = ConfigValueError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "encrypted" => Ok(Self::Encrypted),
            "hashed" => Ok(Self::Hashed),
            other => Err(ConfigValueError(format!(
                "Unsupported recovery-code storage \"{other}\"; expected encrypted or hashed."
            ))),
        }
    }
}

impl From<&str> for RecoveryCodeStorage {
    fn from(value: &str) -> Self {
        value.parse().unwrap_or_default()
    }
}

impl fmt::Display for RecoveryCodeStorage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Where the last used timestep is kept, so a code can't be replayed within its window.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum ReplayGuardMode {
    /// A column on the account row, claimed with one conditional update.
    #[default]
    Column,
    /// The cache, claimed under a cache lock.
    Cache,
    /// No replay protection.
    None,
}

impl ReplayGuardMode {
    /// The configured value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Column => "column",
            Self::Cache => "cache",
            Self::None => "none",
        }
    }
}

impl FromStr for ReplayGuardMode {
    type Err = ConfigValueError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "column" => Ok(Self::Column),
            "cache" => Ok(Self::Cache),
            "none" => Ok(Self::None),
            other => Err(ConfigValueError(format!(
                "Unsupported replay guard \"{other}\"; expected column, cache or none."
            ))),
        }
    }
}

impl From<&str> for ReplayGuardMode {
    fn from(value: &str) -> Self {
        value.parse().unwrap_or_default()
    }
}

impl fmt::Display for ReplayGuardMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}
