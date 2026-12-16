//! The host user model: the [`HasTwoFactorAuthentication`] trait a host implements, and the
//! object-safe [`TwoFactorAccount`] view of it the API works through.

use std::fmt;

use laravel::crypt::Encrypted;
use laravel::db::{Values, col};
use laravel::model::{Column, ComparableTo, Model, UpdateBuilder};
use laravel::time::Timestamp;
use package_toolkit_for_rust_laravel::async_trait;
use package_toolkit_for_rust_laravel::database::{SoftDeletable, without_trashed};
use package_toolkit_for_rust_laravel::reference::{ModelRef, RefKey};
use serde::Serialize;

use crate::data::{TwoFactorSetup, VerificationResult};
use crate::error::TwoFactorError;
use crate::two_factor;

/// The recovery-code column's stored text: a JSON list of bcrypt hashes (`hashed` storage) or
/// the encrypted JSON list of codes (`encrypted` storage), byte for byte what the PHP twin's
/// `array` / `encrypted:array` casts write.
///
/// It implements neither `Serialize` nor a revealing `Debug`, so a model can't put it in a
/// response or a log line: mark the field `#[serde(skip)]`.
#[derive(Clone, PartialEq, Eq, laravel::Newtype)]
pub struct StoredRecoveryCodes(String);

impl StoredRecoveryCodes {
    /// Wraps stored text, as a migration from another system writes it.
    pub fn new(stored: impl Into<String>) -> Self {
        Self(stored.into())
    }

    /// The stored text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for StoredRecoveryCodes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("StoredRecoveryCodes([redacted])")
    }
}

/// A user model with two-factor authentication: the PHP `TwoFactorAuthenticatable` contract and
/// `HasTwoFactorAuthentication` trait in one.
///
/// The four column constants name the model's two-factor fields, so a host with other column
/// names maps them here; [`two_factor_columns!`](crate::two_factor_columns) fills in the
/// defaults. Every verb goes through [`two_factor()`](crate::two_factor), so a swapped-in
/// [`TwoFactorFake`](crate::TwoFactorFake) sees it.
///
/// It is also [`SoftDeletable`](crate::SoftDeletable) (re-exported from the toolkit): when its
/// `DELETED_AT` names a column, the fresh re-reads and the column replay guard's claim skip a
/// trashed row, as PHP's `newQuery()` does under `SoftDeletes`, so a trashed user fails closed.
///
/// ```ignore
/// #[model]
/// pub struct User {
///     pub id: i64,
///     pub email: String,
///     #[serde(skip)]
///     pub two_factor_secret: Option<Encrypted<String>>,
///     #[serde(skip)]
///     pub two_factor_recovery_codes: Option<StoredRecoveryCodes>,
///     pub two_factor_confirmed_at: Option<Timestamp>,
///     #[serde(skip)]
///     pub two_factor_last_used_timestep: Option<i64>,
/// }
///
/// impl HasTwoFactorAuthentication for User {
///     two_factor_columns!();
/// }
///
/// impl SoftDeletable for User {} // or `const DELETED_AT: Option<&'static str> = Some("deleted_at");`
/// ```
pub trait HasTwoFactorAuthentication: Model + SoftDeletable + Serialize + Send + Sync
where
    Self::Key: Into<RefKey> + ComparableTo<Self::Key>,
{
    /// The encrypted TOTP secret (`two_factor_secret`).
    const SECRET: Column<Self, Option<Encrypted<String>>>;
    /// The recovery codes (`two_factor_recovery_codes`).
    const RECOVERY_CODES: Column<Self, Option<StoredRecoveryCodes>>;
    /// When the enrolment was confirmed (`two_factor_confirmed_at`).
    const CONFIRMED_AT: Column<Self, Option<Timestamp>>;
    /// The last timestep a code was accepted for (`two_factor_last_used_timestep`).
    const LAST_USED_TIMESTEP: Column<Self, Option<i64>>;

    /// The label in the provisioning URI: the model's non-empty `email`, else its key. Override
    /// it to use a username, a phone or any other attribute.
    fn two_factor_label(&self) -> String {
        default_label(self)
    }

    /// Whether a confirmed enrolment is active.
    fn has_two_factor_enabled(&self) -> bool {
        state_of(self).enabled()
    }

    /// Whether an enrolment waits for its first code.
    fn has_pending_two_factor(&self) -> bool {
        state_of(self).pending()
    }

    /// Begins (or restarts) a pending enrolment. `issuer` brands the authenticator entry per
    /// guard or tenant; `None` takes the configured one.
    fn start_two_factor_enrolment(
        &mut self,
        label: Option<&str>,
        issuer: Option<&str>,
    ) -> impl Future<Output = Result<TwoFactorSetup, TwoFactorError>> + Send
    where
        Self: Sized,
    {
        async move { two_factor().await?.for_user(self).start(label, issuer).await }
    }

    /// Confirms the pending enrolment with the first authenticator code.
    fn confirm_two_factor(&mut self, code: &str) -> impl Future<Output = Result<(), TwoFactorError>> + Send
    where
        Self: Sized,
    {
        async move { two_factor().await?.for_user(self).confirm(code).await }
    }

    /// Attempts a login-challenge code: which factor passed it, and how many recovery codes are
    /// left.
    fn attempt_two_factor_code(
        &mut self,
        code: &str,
    ) -> impl Future<Output = Result<VerificationResult, TwoFactorError>> + Send
    where
        Self: Sized,
    {
        async move { two_factor().await?.for_user(self).attempt(code).await }
    }

    /// Whether a login-challenge code passes (a TOTP code, then a single-use recovery code).
    fn verify_two_factor_code(&mut self, code: &str) -> impl Future<Output = Result<bool, TwoFactorError>> + Send
    where
        Self: Sized,
    {
        async move { Ok(two_factor().await?.for_user(self).attempt(code).await?.verified) }
    }

    /// Clears every two-factor column.
    fn disable_two_factor(&mut self) -> impl Future<Output = Result<(), TwoFactorError>> + Send
    where
        Self: Sized,
    {
        async move { two_factor().await?.for_user(self).disable().await }
    }

    /// Replaces the recovery codes, returning the new set to show once.
    fn regenerate_two_factor_recovery_codes(
        &mut self,
    ) -> impl Future<Output = Result<Vec<String>, TwoFactorError>> + Send
    where
        Self: Sized,
    {
        async move { two_factor().await?.for_user(self).recovery_codes().regenerate().await }
    }

    /// How many single-use recovery codes remain.
    fn two_factor_recovery_codes_remaining(&self) -> Result<usize, TwoFactorError> {
        crate::recovery::count(state_of(self).recovery_codes.as_ref())
    }
}

/// Fills in [`HasTwoFactorAuthentication`]'s column constants with the default field names:
/// `two_factor_secret`, `two_factor_recovery_codes`, `two_factor_confirmed_at` and
/// `two_factor_last_used_timestep`.
#[macro_export]
macro_rules! two_factor_columns {
    () => {
        const SECRET: $crate::__private::Column<
            Self,
            ::core::option::Option<$crate::__private::Encrypted<::std::string::String>>,
        > = Self::two_factor_secret;
        const RECOVERY_CODES: $crate::__private::Column<Self, ::core::option::Option<$crate::StoredRecoveryCodes>> =
            Self::two_factor_recovery_codes;
        const CONFIRMED_AT: $crate::__private::Column<Self, ::core::option::Option<$crate::__private::Timestamp>> =
            Self::two_factor_confirmed_at;
        const LAST_USED_TIMESTEP: $crate::__private::Column<Self, ::core::option::Option<i64>> =
            Self::two_factor_last_used_timestep;
    };
}

/// A user's four two-factor columns, as read from the model or the database.
#[derive(Clone, Default)]
pub struct AccountState {
    /// The decrypted secret.
    pub secret: Option<Encrypted<String>>,
    /// The stored recovery codes.
    pub recovery_codes: Option<StoredRecoveryCodes>,
    /// When the enrolment was confirmed.
    pub confirmed_at: Option<Timestamp>,
    /// The last timestep a code was accepted for.
    pub last_used_timestep: Option<i64>,
}

impl AccountState {
    /// The secret's base32 text.
    pub fn secret(&self) -> Option<&str> {
        self.secret.as_ref().map(|secret| secret.as_str())
    }

    /// A confirmed enrolment: a secret and a confirmation time.
    pub fn enabled(&self) -> bool {
        self.secret.is_some() && self.confirmed_at.is_some()
    }

    /// A pending enrolment: a secret without a confirmation time.
    pub fn pending(&self) -> bool {
        self.secret.is_some() && self.confirmed_at.is_none()
    }
}

impl fmt::Debug for AccountState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("AccountState")
            .field("secret", &self.secret.as_ref().map(|_| "[redacted]"))
            .field("recovery_codes", &self.recovery_codes)
            .field("confirmed_at", &self.confirmed_at)
            .field("last_used_timestep", &self.last_used_timestep)
            .finish()
    }
}

/// Columns to write: `None` leaves a column alone, `Some(value)` sets it (`Some(None)` to NULL).
#[derive(Clone, Default)]
pub struct TwoFactorWrite {
    /// The plaintext secret, encrypted on write.
    pub secret: Option<Option<String>>,
    /// The stored recovery codes.
    pub recovery_codes: Option<Option<StoredRecoveryCodes>>,
    /// The confirmation time.
    pub confirmed_at: Option<Option<Timestamp>>,
    /// The last used timestep.
    pub last_used_timestep: Option<Option<i64>>,
}

impl fmt::Debug for TwoFactorWrite {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TwoFactorWrite")
            .field("secret", &self.secret.as_ref().map(|_| "[redacted]"))
            .field("recovery_codes", &self.recovery_codes)
            .field("confirmed_at", &self.confirmed_at)
            .field("last_used_timestep", &self.last_used_timestep)
            .finish()
    }
}

/// The object-safe view of a [`HasTwoFactorAuthentication`] model that the API, the replay
/// guards and the fake work through. Every such model implements it; a host never does.
#[async_trait]
pub trait TwoFactorAccount: Send + Sync {
    /// The model by morph name and key, as events carry it.
    fn two_factor_reference(&self) -> ModelRef;

    /// The provisioning label.
    fn two_factor_account_label(&self) -> String;

    /// The connection the model's writes go to (`None` is the default one).
    fn two_factor_connection(&self) -> Option<String>;

    /// The two-factor columns as the model holds them.
    fn two_factor_state(&self) -> AccountState;

    /// The two-factor columns as the database holds them, read under a row lock for update when
    /// `lock` is set (inside a transaction); `None` when the row is gone.
    async fn fresh_two_factor_state(&self, lock: bool) -> Result<Option<AccountState>, TwoFactorError>;

    /// Puts `state` on the model, without writing anything.
    fn mirror_two_factor_state(&mut self, state: &AccountState);

    /// Writes `write` like an Eloquent `save()`: the model's `updating` hook runs, `updated_at`
    /// is touched and `Updated` is dispatched; the model holds the new values after.
    async fn write_two_factor(&mut self, write: TwoFactorWrite) -> Result<(), TwoFactorError>;

    /// Writes the recovery codes to the row by key without touching `updated_at`, running hooks
    /// or dispatching events, and puts them on the model.
    async fn write_two_factor_recovery_codes_quietly(
        &mut self,
        codes: Option<StoredRecoveryCodes>,
    ) -> Result<(), TwoFactorError>;

    /// Claims `timestep` with one conditional update (`last IS NULL OR last < timestep`): `true`
    /// when this call claimed it, `false` for a replay. Touches nothing else.
    async fn claim_two_factor_timestep(&mut self, timestep: i64) -> Result<bool, TwoFactorError>;
}

#[async_trait]
impl<M> TwoFactorAccount for M
where
    M: HasTwoFactorAuthentication,
    M::Key: Into<RefKey> + ComparableTo<M::Key>,
{
    fn two_factor_reference(&self) -> ModelRef {
        ModelRef::of(self)
    }

    fn two_factor_account_label(&self) -> String {
        self.two_factor_label()
    }

    fn two_factor_connection(&self) -> Option<String> {
        // The connection the model was read from, where its own writes go.
        package_toolkit_for_rust_laravel::database::read_connection(self)
            .or(M::META.connection)
            .map(str::to_owned)
    }

    fn two_factor_state(&self) -> AccountState {
        state_of(self)
    }

    async fn fresh_two_factor_state(&self, lock: bool) -> Result<Option<AccountState>, TwoFactorError> {
        // PHP re-reads through `newQuery()`: a trashed row is gone.
        let mut query = without_trashed(row_query(self));
        if lock {
            query = query.lock_for_update();
        }
        Ok(query.first().await?.as_ref().map(state_of))
    }

    fn mirror_two_factor_state(&mut self, state: &AccountState) {
        // `Column::__get_mut` is the framework's (hidden) field accessor: the only way to set a
        // field a generic model names through a column constant.
        M::SECRET.__get_mut(self).clone_from(&state.secret);
        M::RECOVERY_CODES.__get_mut(self).clone_from(&state.recovery_codes);
        *M::CONFIRMED_AT.__get_mut(self) = state.confirmed_at;
        *M::LAST_USED_TIMESTEP.__get_mut(self) = state.last_used_timestep;
    }

    async fn write_two_factor(&mut self, write: TwoFactorWrite) -> Result<(), TwoFactorError> {
        // `UpdateBuilder` is the builder `update!` expands to: the one way to update columns of a
        // model the crate only knows generically.
        let mut update = UpdateBuilder::new(self);
        if let Some(secret) = write.secret {
            update = match secret {
                Some(secret) => update.set(M::SECRET, secret),
                None => update.set(M::SECRET, None::<Encrypted<String>>),
            };
        }
        if let Some(codes) = write.recovery_codes {
            update = update.set(M::RECOVERY_CODES, codes);
        }
        if let Some(confirmed_at) = write.confirmed_at {
            update = update.set(M::CONFIRMED_AT, confirmed_at);
        }
        if let Some(timestep) = write.last_used_timestep {
            update = update.set(M::LAST_USED_TIMESTEP, timestep);
        }
        update.await?;
        Ok(())
    }

    async fn write_two_factor_recovery_codes_quietly(
        &mut self,
        codes: Option<StoredRecoveryCodes>,
    ) -> Result<(), TwoFactorError> {
        let values = untouched::<M>(Values::new().set(M::RECOVERY_CODES.name(), codes.clone()));
        row_query(self).update_values(values).await?;
        *M::RECOVERY_CODES.__get_mut(self) = codes;
        Ok(())
    }

    async fn claim_two_factor_timestep(&mut self, timestep: i64) -> Result<bool, TwoFactorError> {
        let column = M::LAST_USED_TIMESTEP;
        let affected = without_trashed(row_query(self))
            .filter(column.is_null() | column.lt(timestep))
            .update_values(untouched::<M>(Values::new().set(column.name(), timestep)))
            .await?;
        if affected > 0 {
            *column.__get_mut(self) = Some(timestep);
        }
        Ok(affected > 0)
    }
}

/// The model's two-factor columns.
fn state_of<M: HasTwoFactorAuthentication>(model: &M) -> AccountState
where
    M::Key: Into<RefKey> + ComparableTo<M::Key>,
{
    AccountState {
        secret: M::SECRET.get(model).clone(),
        recovery_codes: M::RECOVERY_CODES.get(model).clone(),
        confirmed_at: *M::CONFIRMED_AT.get(model),
        last_used_timestep: *M::LAST_USED_TIMESTEP.get(model),
    }
}

/// A query of the model's own row, on the connection it was read from (where `update!` writes).
fn row_query<M: HasTwoFactorAuthentication>(model: &M) -> laravel::db::Builder<M>
where
    M::Key: Into<RefKey> + ComparableTo<M::Key>,
{
    package_toolkit_for_rust_laravel::database::query_on_read_connection(model)
        .filter(M::META.key.eq(M::META.key.get(model).clone()))
}

/// `values`, keeping `updated_at` as it is: a mass update sets it unless the values do, and the
/// PHP twin writes these columns with timestamps off.
fn untouched<M: Model>(values: Values) -> Values {
    match &M::META.updated_at {
        Some(stamp) => values.set(stamp.name, col(stamp.name)),
        None => values,
    }
}

/// PHP's default label: a non-empty string `email` attribute, else the key. The column is read
/// through the model's metadata, so an `email` kept out of its JSON still counts (PHP's
/// `getAttribute()` ignores `$hidden`).
fn default_label<M: HasTwoFactorAuthentication>(model: &M) -> String
where
    M::Key: Into<RefKey> + ComparableTo<M::Key>,
{
    if let Some(field) = M::META.columns.iter().find(|field| field.name == "email")
        && let laravel::db::Value::Text(Some(email)) = (field.value)(model)
        && !email.is_empty()
    {
        return email.into_owned();
    }
    ModelRef::of(model).id.to_string()
}
