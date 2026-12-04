//! The package's data: what an enrolment, a status read and an attempt return. Each serializes
//! to the JSON the PHP twin's DTO `json_encode`s to (camelCase keys, `confirmedAt` in Carbon's
//! format), so an API response is the same in both languages.

use std::fmt;

use laravel::time::Timestamp;
use serde::{Serialize, Serializer};

/// Which factor satisfied a challenge. Hosts map it to an `amr` claim, an audit row or a
/// "recovery code used" notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TwoFactorMethod {
    /// An authenticator code (`totp`).
    Totp,
    /// A single-use recovery code (`recovery_code`).
    RecoveryCode,
}

impl TwoFactorMethod {
    /// Every method, in the PHP enum's order.
    pub const ALL: [Self; 2] = [Self::Totp, Self::RecoveryCode];

    /// The PHP backing value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Totp => "totp",
            Self::RecoveryCode => "recovery_code",
        }
    }
}

/// The one-time enrolment payload: the base32 secret, the `otpauth://` URI to render as a QR, the
/// plaintext recovery codes to show once, and the issuer the URI carries.
///
/// Its `Debug` output redacts the secret and the codes.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TwoFactorSetup {
    /// The base32 secret.
    pub secret: String,
    /// The `otpauth://totp/…` URI.
    pub provisioning_uri: String,
    /// The plaintext recovery codes.
    pub recovery_codes: Vec<String>,
    /// The issuer the URI carries, for display next to the QR.
    pub issuer: String,
}

impl fmt::Debug for TwoFactorSetup {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TwoFactorSetup")
            .field("secret", &"[redacted]")
            .field("provisioning_uri", &"[redacted]")
            .field(
                "recovery_codes",
                &format_args!("[{} redacted]", self.recovery_codes.len()),
            )
            .field("issuer", &self.issuer)
            .finish()
    }
}

/// A user's two-factor state in one read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TwoFactorStatus {
    /// Whether a confirmed enrolment is active.
    pub enabled: bool,
    /// Whether an enrolment waits for its first code.
    pub pending: bool,
    /// How many single-use recovery codes remain.
    pub recovery_codes_remaining: usize,
    /// When the current enrolment was confirmed (`None` unless enabled).
    #[serde(serialize_with = "carbon")]
    pub confirmed_at: Option<Timestamp>,
}

/// The outcome of one attempt: whether it passed, which factor passed it, how many recovery
/// codes are left, and whether it was a replay (a valid code whose timestep was already used).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationResult {
    /// Whether the code passed.
    pub verified: bool,
    /// The factor that passed it.
    pub method: Option<TwoFactorMethod>,
    /// Recovery codes left after the attempt.
    pub remaining_recovery_codes: usize,
    /// A valid code whose timestep had already been claimed.
    pub replayed: bool,
}

impl VerificationResult {
    /// A failed attempt.
    pub fn failed(remaining: usize) -> Self {
        Self {
            verified: false,
            method: None,
            remaining_recovery_codes: remaining,
            replayed: false,
        }
    }

    /// A replayed code: failed, flagged apart from a wrong one.
    pub fn replayed(remaining: usize) -> Self {
        Self {
            replayed: true,
            ..Self::failed(remaining)
        }
    }

    /// A pass via `method`.
    pub fn via(method: TwoFactorMethod, remaining: usize) -> Self {
        Self {
            verified: true,
            method: Some(method),
            remaining_recovery_codes: remaining,
            replayed: false,
        }
    }
}

/// The brute-force limiter's budget: at most `max` failed attempts within `decay` seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttemptLimit {
    /// Failed attempts before the lockout.
    pub max: i64,
    /// Seconds the window lasts.
    pub decay: i64,
}

/// Carbon's JSON form, `2023-11-14T22:13:20.000000Z`.
// serde's `serialize_with` hands the field over as `&Option<T>`.
#[allow(clippy::ref_option)]
fn carbon<S: Serializer>(value: &Option<Timestamp>, serializer: S) -> Result<S::Ok, S::Error> {
    match value {
        Some(at) => serializer.serialize_str(&at.strftime("%Y-%m-%dT%H:%M:%S.%6fZ").to_string()),
        None => serializer.serialize_none(),
    }
}

/// Options for starting an enrolment: the provisioning label (default: the model's
/// [`two_factor_label`](crate::HasTwoFactorAuthentication::two_factor_label)) and the issuer
/// (default: `TWO_FACTOR_ISSUER`, else the app name), to brand the authenticator entry per guard
/// or tenant.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EnrolmentOptions {
    /// The label in the URI.
    pub label: Option<String>,
    /// The issuer in the URI.
    pub issuer: Option<String>,
}

impl EnrolmentOptions {
    /// The defaults.
    pub fn new() -> Self {
        Self::default()
    }

    /// Labels the authenticator entry `label`.
    #[must_use]
    pub fn label(mut self, label: impl Into<String>) -> Self {
        self.label = Some(label.into());
        self
    }

    /// Brands the authenticator entry with `issuer`.
    #[must_use]
    pub fn issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }
}

impl TwoFactorStatus {
    /// The status of `user`'s model as it is in memory.
    pub(crate) fn of(
        user: &dyn crate::account::TwoFactorAccount,
        storage: crate::config::RecoveryCodeStorage,
    ) -> Result<Self, crate::error::TwoFactorError> {
        let state = user.two_factor_state();
        let enabled = state.enabled();
        Ok(Self {
            enabled,
            pending: state.pending(),
            recovery_codes_remaining: crate::recovery::decode(state.recovery_codes.as_ref(), storage)?.len(),
            confirmed_at: state.confirmed_at.filter(|_| enabled),
        })
    }
}
