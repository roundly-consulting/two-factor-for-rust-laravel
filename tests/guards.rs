//! Replay guards, the settings and the schema helpers.

mod common;

use std::sync::Arc;

use common::{START, timestamp};
use laravel::testing::prelude::*;
use two_factor_for_rust_laravel::schema::{
    TwoFactorColumnNames, add_missing_two_factor_columns, define_two_factor_columns, drop_two_factor_columns,
};
use two_factor_for_rust_laravel::{
    CacheReplayGuard, ColumnReplayGuard, HasTwoFactorAuthentication, NullReplayGuard, ReplayGuard, TwoFactorConfig,
    TwoFactorError,
};

fn create_cache_guard() -> Application {
    common::create_with(&[("TWO_FACTOR_REPLAY_GUARD", "cache"), ("TWO_FACTOR_CACHE_STORE", " ")])
}

fn create_null_guard() -> Application {
    common::create_with(&[("TWO_FACTOR_REPLAY_GUARD", "none")])
}

#[laravel::test(app = common::create)]
async fn the_column_guard_claims_monotonically(app: Application) -> Result<(), TwoFactorError> {
    let _ = &app;
    let guard = laravel::resolve::<dyn ReplayGuard>().await?;
    let mut user = common::user("jane@acme.io").await;
    assert_eq!(guard.latest_timestep(&user).await?, None);
    assert!(guard.claim(&mut user, 10).await?);
    assert!(!guard.claim(&mut user, 10).await?);
    assert!(!guard.claim(&mut user, 9).await?);
    assert!(guard.claim(&mut user, 11).await?);
    assert_eq!(guard.latest_timestep(&user).await?, Some(11));
    assert_eq!(common::fresh(&user).await.two_factor_last_used_timestep, Some(11));

    // Two stale copies race for the same step: one update wins.
    let mut first = common::fresh(&user).await;
    let mut second = common::fresh(&user).await;
    assert!(ColumnReplayGuard.claim(&mut first, 12).await?);
    assert!(!ColumnReplayGuard.claim(&mut second, 12).await?);
    Ok(())
}

#[laravel::test(app = create_cache_guard)]
async fn the_cache_guard_claims_across_instances(app: Application) -> Result<(), TwoFactorError> {
    let (mut user, secret) = common::enabled_user(&app, "jane@acme.io").await;
    // The confirmation claimed its step in the cache, not on the row.
    assert_eq!(user.two_factor_last_used_timestep, None);
    let guard = laravel::resolve::<dyn ReplayGuard>().await?;
    assert_eq!(guard.latest_timestep(&user).await?, Some(START / 30));

    let code = common::code(&secret).await;
    assert!(user.verify_two_factor_code(&code).await?);
    let mut other = common::fresh(&user).await;
    assert!(other.attempt_two_factor_code(&code).await?.replayed);

    let direct = CacheReplayGuard::new(None, 90);
    assert!(!direct.claim(&mut other, (START + 30) / 30).await?);
    assert!(direct.claim(&mut other, (START + 60) / 30).await?);
    Ok(())
}

#[laravel::test(app = create_null_guard)]
async fn the_null_guard_never_refuses(app: Application) -> Result<(), TwoFactorError> {
    let (mut user, secret) = common::enabled_user(&app, "jane@acme.io").await;
    let code = common::code(&secret).await;
    assert!(user.verify_two_factor_code(&code).await?);
    assert!(user.verify_two_factor_code(&code).await?);
    assert_eq!(NullReplayGuard.latest_timestep(&user).await?, None);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_host_guard_can_be_swapped_in(app: Application) -> Result<(), TwoFactorError> {
    app.swap_as(Arc::new(NullReplayGuard) as Arc<dyn ReplayGuard>);
    let (mut user, secret) = common::enabled_user(&app, "jane@acme.io").await;
    let code = common::code(&secret).await;
    assert!(user.verify_two_factor_code(&code).await?);
    assert!(user.verify_two_factor_code(&code).await?);
    Ok(())
}

#[laravel::test]
#[should_panic(expected = "cache.ttl")]
async fn a_cache_ttl_a_code_can_outlive_stops_the_boot() {
    let app = common::create_with(&[("TWO_FACTOR_REPLAY_GUARD", "cache"), ("TWO_FACTOR_CACHE_TTL", "60")]);
    app.scope(async || ()).await;
}

#[test]
#[should_panic(expected = "TWO_FACTOR_REPLAY_GUARD")]
fn an_unknown_guard_stops_the_app() {
    let _ = common::create_with(&[("TWO_FACTOR_REPLAY_GUARD", "redis")]);
}

#[test]
#[should_panic(expected = "TWO_FACTOR_WINDOW")]
fn an_out_of_range_window_stops_the_app() {
    let _ = common::create_with(&[("TWO_FACTOR_WINDOW", "3")]);
}

#[laravel::test(app = common::create)]
fn the_settings_default_like_php() {
    let config = TwoFactorConfig::current();
    assert_eq!(config.algorithm.to_string(), "sha1");
    assert_eq!(config.digits.get(), 6);
    assert_eq!(config.period.get(), 30);
    assert_eq!(config.window.get(), 1);
    assert_eq!(config.secret_length.get(), 32);
    assert_eq!(config.recovery_codes_count.get(), 8);
    assert_eq!(config.recovery_codes_storage.to_string(), "hashed");
    assert_eq!(config.replay_guard.to_string(), "column");
    assert_eq!(config.cache_ttl.get(), 86_400);
    assert_eq!(config.table, "users");
    let limit = config.attempt_limit().unwrap();
    assert_eq!((limit.max, limit.decay), (5, 60));
    assert!(config.validate().is_ok());
}

/// MySQL commits the test's transaction (and drops its savepoints) at the first DDL statement, so
/// there the schema helpers run on a database of their own, without one.
fn schema_app() -> Application {
    if !common::on_mysql() {
        return common::create();
    }
    common::configure_without_refresh(&[("DATABASE_URL", &common::own_database("schema_helpers"))]).create()
}

#[laravel::test(app = schema_app)]
async fn the_schema_helpers_add_and_drop_the_columns(app: Application) -> laravel::Result<()> {
    if common::on_mysql() {
        // Nothing rolls the tables back here: start from an empty database.
        app.command("migrate:fresh --force").await.assert_successful();
        let connection = laravel::db::default_connection()?;
        connection.schema().drop_if_exists("guests").await?;
        connection.schema().drop_if_exists("staff").await?;
    }
    let names = TwoFactorColumnNames {
        secret: "otp_secret".to_owned(),
        ..TwoFactorColumnNames::default()
    };
    laravel::db::transaction(async |tx| {
        tx.schema()
            .create("guests", |table| {
                table.id();
                define_two_factor_columns(table, &TwoFactorColumnNames::default());
            })
            .await?;
        tx.schema()
            .create("staff", |table| {
                table.id();
            })
            .await?;
        add_missing_two_factor_columns(tx, "staff", &names).await?;
        // Running it again adds nothing.
        add_missing_two_factor_columns(tx, "staff", &names).await?;
        for column in names.all() {
            assert!(tx.schema().has_column("staff", column).await?, "{column}");
        }
        for column in TwoFactorColumnNames::default().all() {
            assert!(tx.schema().has_column("guests", column).await?, "{column}");
        }
        drop_two_factor_columns(tx, "staff", &names).await?;
        for column in names.all() {
            assert!(!tx.schema().has_column("staff", column).await?, "{column}");
        }
        Ok(())
    })
    .await
}

#[laravel::test(app = common::create)]
async fn the_migration_added_the_default_columns(app: Application) -> laravel::Result<()> {
    let _ = &app;
    let schema = laravel::db::default_connection()?;
    for column in TwoFactorColumnNames::default().all() {
        assert!(schema.schema().has_column("users", column).await?, "{column}");
    }
    let _ = timestamp(START);
    Ok(())
}
