//! The TOTP primitives, parameterised from the package's settings (PHP `TwoFactorManager`'s
//! secret, code, verify and URI methods, and `TotpInput`). Crypto is zero-config: every knob is
//! passed in here, bounds-checked first.

use crypto_for_rust_laravel::otp::{ProvisioningUri, Totp};
use crypto_for_rust_laravel::random::{self, MAXIMUM_SECRET_CHARS};
use laravel::time::Timestamp;

use crate::config::TwoFactorConfig;
use crate::error::{InvalidConfig, TwoFactorError};

/// The shortest secret the package mints (80 bits).
pub(crate) const MINIMUM_SECRET_CHARS: usize = 16;

/// The largest drift window a caller may ask for.
pub(crate) const MAXIMUM_WINDOW: u32 = 2;

/// The configured TOTP.
fn totp(config: &TwoFactorConfig) -> Result<Totp, TwoFactorError> {
    Totp::new(config.algorithm.0, config.digits(), config.period()).map_err(TwoFactorError::from_secret)
}

/// A fresh base32 secret of `length` characters (or the configured length).
pub(crate) fn generate_secret(config: &TwoFactorConfig, length: Option<usize>) -> Result<String, TwoFactorError> {
    let length = match length {
        Some(length) => assert_secret_length(length)?,
        None => usize::try_from(config.secret_length.get()).unwrap_or(32),
    };
    random::secret(length).map_err(TwoFactorError::from_crypto)
}

/// Bounds an explicit secret length by the rule the configured one follows.
pub(crate) fn assert_secret_length(length: usize) -> Result<usize, TwoFactorError> {
    if length < MINIMUM_SECRET_CHARS {
        return Err(InvalidConfig::SecretLength(length).into());
    }
    if length > MAXIMUM_SECRET_CHARS {
        return Err(InvalidConfig::SecretLengthTooLong {
            value: length,
            maximum: MAXIMUM_SECRET_CHARS,
        }
        .into());
    }
    Ok(length)
}

/// The code for `secret` at `at` (or now).
pub(crate) fn current_code(
    config: &TwoFactorConfig,
    secret: &str,
    at: Option<Timestamp>,
) -> Result<String, TwoFactorError> {
    totp(config)?.code_at(secret, at).map_err(TwoFactorError::from_secret)
}

/// The timestep `code` matches within `window` (or the configured window) of now; `None` when
/// it matches none.
pub(crate) fn verify(
    config: &TwoFactorConfig,
    secret: &str,
    code: &str,
    window: Option<u32>,
) -> Result<Option<i64>, TwoFactorError> {
    let window = match window {
        Some(window) if window > MAXIMUM_WINDOW => return Err(InvalidConfig::Window(window).into()),
        Some(window) => window,
        None => config.window(),
    };
    totp(config)?
        .verify(secret, code, window, None)
        .map_err(TwoFactorError::from_secret)
}

/// The `otpauth://totp/…` URI for `secret`, labelled `label`, for `issuer` (or the configured
/// one, else the app name).
pub(crate) fn provisioning_uri(
    config: &TwoFactorConfig,
    secret: &str,
    label: &str,
    issuer: Option<&str>,
) -> Result<String, TwoFactorError> {
    let issuer = config.issuer_for(issuer);
    ProvisioningUri::totp(secret, label, &issuer, &totp(config)?).map_err(TwoFactorError::from_secret)
}

/// The form a typed TOTP code is verified in: spaces and dashes are stripped only when exactly
/// `digits` digits remain ("123 456", "123-456"); anything else passes through as typed.
pub(crate) fn normalize(code: &str, digits: u32) -> String {
    let compact: String = code
        .chars()
        .filter(|character| *character != ' ' && *character != '-')
        .collect();
    if compact.len() == digits as usize && compact.bytes().all(|byte| byte.is_ascii_digit()) {
        compact
    } else {
        code.to_owned()
    }
}

/// PHP's `trim()` set: space, tab, newline, carriage return, NUL and vertical tab.
pub(crate) fn php_trim(text: &str) -> &str {
    text.trim_matches([' ', '\t', '\n', '\r', '\0', '\u{0B}'])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn typed_codes_normalise_like_php() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/goldens/contract/totp.json");
        let golden: serde_json::Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        for case in golden["normalize"].as_array().unwrap() {
            let digits = u32::try_from(case["digits"].as_u64().unwrap()).unwrap();
            let typed = case["typed"].as_str().unwrap();
            assert_eq!(
                normalize(typed, digits),
                case["normalized"].as_str().unwrap(),
                "{typed:?}"
            );
        }
    }

    #[test]
    fn php_trim_keeps_unicode_whitespace() {
        assert_eq!(php_trim(" \t\n\r\0\u{0B}x\u{0B}"), "x");
        assert_eq!(php_trim("\u{A0}x"), "\u{A0}x");
    }
}
