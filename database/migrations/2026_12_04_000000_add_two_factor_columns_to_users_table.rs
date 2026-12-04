//! Adds the two-factor columns to `TWO_FACTOR_TABLE` (default `users`). Only the missing ones
//! are added, so running it again is safe. For further account tables, or other column names,
//! use `schema::add_missing_two_factor_columns` in your own migration.

use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    let table = laravel::config()
        .section::<crate::TwoFactorConfig>()
        .table
        .clone();
    crate::schema::add_missing_two_factor_columns(
        tx,
        &table,
        &crate::schema::TwoFactorColumnNames::default(),
    )
    .await
}
