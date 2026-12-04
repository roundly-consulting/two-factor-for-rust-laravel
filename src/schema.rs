//! The two-factor columns for your own migrations (PHP `TwoFactorColumns` and the
//! `twoFactorColumns()` blueprint macro): for further account tables, or for a table whose
//! columns carry other names (set `TWO_FACTOR_RUN_MIGRATIONS=false` and call these from your own
//! migration).
//!
//! ```ignore
//! pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
//!     two_factor_for_rust_laravel::schema::add_missing_two_factor_columns(tx, "admins", &TwoFactorColumnNames::default()).await
//! }
//! ```

use laravel::db::AnyTransaction;
use laravel::db::schema::Blueprint;

/// The names of the four two-factor columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TwoFactorColumnNames {
    /// The encrypted secret (`text`).
    pub secret: String,
    /// The recovery codes (`text`).
    pub recovery_codes: String,
    /// The confirmation time (`timestamp`).
    pub confirmed_at: String,
    /// The last used timestep (`unsigned big integer`).
    pub last_used_timestep: String,
}

impl Default for TwoFactorColumnNames {
    fn default() -> Self {
        Self {
            secret: "two_factor_secret".to_owned(),
            recovery_codes: "two_factor_recovery_codes".to_owned(),
            confirmed_at: "two_factor_confirmed_at".to_owned(),
            last_used_timestep: "two_factor_last_used_timestep".to_owned(),
        }
    }
}

impl TwoFactorColumnNames {
    /// The names in the PHP twin's order.
    pub fn all(&self) -> [&str; 4] {
        [
            &self.secret,
            &self.recovery_codes,
            &self.confirmed_at,
            &self.last_used_timestep,
        ]
    }
}

/// Adds every two-factor column to `table` (inside `tx.schema().create(..)` or `.alter(..)`).
pub fn define_two_factor_columns(table: &mut Blueprint, names: &TwoFactorColumnNames) {
    define(table, names, [true; 4]);
}

/// Adds the two-factor columns `table` doesn't have yet, so running it again is safe.
///
/// # Errors
///
/// When inspecting or altering the table fails.
pub async fn add_missing_two_factor_columns(
    tx: &mut AnyTransaction<'_>,
    table: &str,
    names: &TwoFactorColumnNames,
) -> laravel::Result<()> {
    let mut wanted = [false; 4];
    for (wanted, column) in wanted.iter_mut().zip(names.all()) {
        *wanted = !tx.schema().has_column(table, column).await?;
    }
    if !wanted.contains(&true) {
        return Ok(());
    }
    tx.schema()
        .alter(table, |blueprint| define(blueprint, names, wanted))
        .await
}

/// Drops every two-factor column from `table`.
///
/// # Errors
///
/// When altering the table fails.
pub async fn drop_two_factor_columns(
    tx: &mut AnyTransaction<'_>,
    table: &str,
    names: &TwoFactorColumnNames,
) -> laravel::Result<()> {
    let columns: Vec<String> = names.all().into_iter().map(str::to_owned).collect();
    tx.schema()
        .alter(table, |blueprint| {
            blueprint.drop_column(columns);
        })
        .await
}

fn define(table: &mut Blueprint, names: &TwoFactorColumnNames, wanted: [bool; 4]) {
    if wanted[0] {
        table.text(&names.secret).nullable();
    }
    if wanted[1] {
        table.text(&names.recovery_codes).nullable();
    }
    if wanted[2] {
        table.timestamp(&names.confirmed_at).nullable();
    }
    if wanted[3] {
        table.big_integer(&names.last_used_timestep).unsigned().nullable();
    }
}
