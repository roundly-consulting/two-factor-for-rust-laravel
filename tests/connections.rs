//! A user read from a non-default connection keeps every two-factor read, lock and claim on that
//! connection, where its own writes go.

mod common;

use common::{START, User, timestamp};
use laravel::config::database::ConnectionConfig;
use laravel::db::{self, col, values};
use laravel::testing::prelude::*;
use two_factor_for_rust_laravel::{HasTwoFactorAuthentication, TwoFactorError, TwoFactorMethod, VerificationResult};

/// A second database with every table: in memory on SQLite, a database of its own on PostgreSQL and MySQL.
async fn tenant(app: &Application) -> laravel::Result<()> {
    let url = match std::env::var("DATABASE_URL") {
        Ok(base) if !common::on_sqlite() => {
            // Outside the test's transaction: CREATE DATABASE can't run inside one.
            let admin = laravel::db::manager().connect(ConnectionConfig::new(base.clone()))?;
            // PostgreSQL drops a database other sessions still hold only with `force`; MySQL has no such clause.
            let drop = if common::on_mysql() {
                "drop database if exists two_factor_tenant"
            } else {
                "drop database if exists two_factor_tenant with (force)"
            };
            admin.query(drop).statement().await?;
            admin.query("create database two_factor_tenant").statement().await?;
            let (server, _) = base.rsplit_once('/').expect("a database URL");
            format!("{server}/two_factor_tenant")
        }
        _ => "sqlite::memory:".to_owned(),
    };
    laravel::db::manager().add_connection("tenant", ConnectionConfig::new(url));
    app.command("migrate --database=tenant --force")
        .await
        .assert_successful();
    Ok(())
}

/// MySQL commits the test's transaction at the first DDL statement (the tenant's migrations), so
/// there the test runs on a database of its own, without one.
fn create() -> Application {
    if !common::on_mysql() {
        return common::create();
    }
    common::configure_without_refresh(&[("DATABASE_URL", &common::own_database("connections"))]).create()
}

#[laravel::test(app = create)]
async fn a_user_on_another_connection_enrols_and_signs_in_there(app: Application) -> Result<(), TwoFactorError> {
    if common::on_mysql() {
        app.command("migrate:fresh --force").await.assert_successful();
    }
    tenant(&app).await?;
    app.travel_to(timestamp(START));
    // The default database holds a different user under the same id, enrolled with its own codes.
    let mut other = common::user("other@acme.io").await;
    let other_setup = other.start_two_factor_enrolment(None, None).await?;
    other
        .confirm_two_factor(&common::code(&other_setup.secret).await)
        .await?;
    db::table("users")
        .connection("tenant")
        .insert(values! { id: other.id, email: "jane@tenant.io" })
        .await?;
    let mut user = User::query()
        .connection("tenant")
        .find(other.id)
        .await?
        .expect("the tenant's user");

    let setup = user.start_two_factor_enrolment(None, None).await?;
    user.confirm_two_factor(&common::code(&setup.secret).await).await?;
    let confirmed: Option<Option<laravel::time::Timestamp>> = db::table("users")
        .connection("tenant")
        .filter(col("id").eq(user.id))
        .value("two_factor_confirmed_at")
        .await?;
    assert!(confirmed.flatten().is_some());

    // The next step's code passes once (no false replay against the default row).
    app.travel_to(timestamp(START + 30));
    let code = common::code(&setup.secret).await;
    assert_eq!(
        user.attempt_two_factor_code(&code).await?,
        VerificationResult::via(TwoFactorMethod::Totp, 8)
    );
    assert!(!user.attempt_two_factor_code(&code).await?.verified);

    // The tenant's recovery code is spent on the tenant's row; the default row's codes don't pass.
    assert!(
        !user
            .attempt_two_factor_code(&other_setup.recovery_codes[0])
            .await?
            .verified
    );
    assert_eq!(
        user.attempt_two_factor_code(&setup.recovery_codes[0]).await?,
        VerificationResult::via(TwoFactorMethod::RecoveryCode, 7)
    );
    assert_eq!(common::fresh(&other).await.two_factor_recovery_codes_remaining()?, 8);
    Ok(())
}
