//! Host fixtures: a `users` model with the default columns, an `admins` model with its own
//! column names, and the test application.

#![allow(dead_code)]

use laravel::crypt::Encrypted;
use laravel::foundation::ApplicationBuilder;
use laravel::model::{Column, model};
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use two_factor_for_rust_laravel::{
    HasTwoFactorAuthentication, SoftDeletable, StoredRecoveryCodes, TwoFactorServiceProvider, two_factor_columns,
};

laravel::db::migrations!(fn fixture_migrations = "tests/migrations");

pub const DIR: &str = env!("CARGO_MANIFEST_DIR");

/// The PHP phpunit.xml.dist key, so rows the PHP twin encrypted decrypt here.
pub const APP_KEY: &str = "base64:2fl+Ktvkfl+Fuz4Qp/A75G2RTiWVA/ZoKZvp6fiiM10=";

#[model(table = "users", morph = "user")]
pub struct User {
    pub id: i64,
    #[default]
    pub name: String,
    pub email: Option<String>,
    #[serde(skip)]
    pub two_factor_secret: Option<Encrypted<String>>,
    #[serde(skip)]
    pub two_factor_recovery_codes: Option<StoredRecoveryCodes>,
    pub two_factor_confirmed_at: Option<Timestamp>,
    #[serde(skip)]
    pub two_factor_last_used_timestep: Option<i64>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl HasTwoFactorAuthentication for User {
    two_factor_columns!();
}

/// Soft-deleted, as a PHP model with `SoftDeletes`; the model doesn't map the column.
impl SoftDeletable for User {
    const DELETED_AT: Option<&'static str> = Some("deleted_at");
}

#[model(table = "admins", morph = "admin")]
pub struct Admin {
    pub id: i64,
    #[default]
    pub username: String,
    #[serde(skip)]
    pub mfa_secret: Option<Encrypted<String>>,
    #[serde(skip)]
    pub mfa_codes: Option<StoredRecoveryCodes>,
    pub mfa_confirmed_at: Option<Timestamp>,
    #[serde(skip)]
    pub mfa_last_step: Option<i64>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl SoftDeletable for Admin {}

impl HasTwoFactorAuthentication for Admin {
    const SECRET: Column<Self, Option<Encrypted<String>>> = Self::mfa_secret;
    const RECOVERY_CODES: Column<Self, Option<StoredRecoveryCodes>> = Self::mfa_codes;
    const CONFIRMED_AT: Column<Self, Option<Timestamp>> = Self::mfa_confirmed_at;
    const LAST_USED_TIMESTEP: Column<Self, Option<i64>> = Self::mfa_last_step;

    fn two_factor_label(&self) -> String {
        self.username.clone()
    }
}

/// The test application with extra environment.
pub fn configure_with(envs: &[(&str, &str)]) -> ApplicationBuilder {
    configure_without_refresh(envs).refresh_database()
}

/// The test application with extra environment, without a per-test database or transaction.
pub fn configure_without_refresh(envs: &[(&str, &str)]) -> ApplicationBuilder {
    let mut all = vec![
        (
            "DB_CONNECTION".to_owned(),
            std::env::var("DB_CONNECTION").unwrap_or_else(|_| "sqlite".to_owned()),
        ),
        (
            "DATABASE_URL".to_owned(),
            std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite::memory:".to_owned()),
        ),
        ("APP_KEY".to_owned(), APP_KEY.to_owned()),
        ("APP_NAME".to_owned(), "Laravel".to_owned()),
        ("CACHE_STORE".to_owned(), "memory".to_owned()),
        ("BCRYPT_ROUNDS".to_owned(), "4".to_owned()),
    ];
    all.extend(envs.iter().map(|(key, value)| ((*key).to_owned(), (*value).to_owned())));
    testing_for_rust_laravel::app::configure(DIR, TwoFactorServiceProvider)
        .with_envs(all)
        .with_migrations(fixture_migrations())
}

pub fn configure() -> ApplicationBuilder {
    configure_with(&[])
}

pub fn create() -> Application {
    configure().create()
}

pub fn create_encrypted() -> Application {
    configure_with(&[("TWO_FACTOR_RECOVERY_CODES_STORAGE", "encrypted")]).create()
}

pub fn create_with(envs: &[(&str, &str)]) -> Application {
    configure_with(envs).create()
}

/// Whether the suite runs on SQLite (byte-level goldens) or a server database.
/// Whether the tests run on MySQL.
pub fn on_mysql() -> bool {
    std::env::var("DB_CONNECTION").is_ok_and(|connection| connection == "mysql")
}

/// `name`, a database of its own next to the one in `DATABASE_URL` (PostgreSQL and MySQL).
pub fn own_database(name: &str) -> String {
    let url = std::env::var("DATABASE_URL").unwrap_or_default();
    let (base, database) = url.rsplit_once('/').unwrap_or((url.as_str(), "testing"));
    format!("{base}/{database}_two_factor_{name}")
}

pub fn on_sqlite() -> bool {
    std::env::var("DB_CONNECTION").map_or(true, |connection| connection == "sqlite")
}

/// A fresh user row.
pub async fn user(email: &str) -> User {
    laravel::model::create!(User {
        email: Some(email.to_owned())
    })
    .await
    .unwrap()
}

/// Reads a golden as JSON.
pub fn golden(name: &str) -> serde_json::Value {
    testing_for_rust_laravel::goldens::json(DIR, &format!("contract/{name}"))
}

pub fn timestamp(seconds: i64) -> Timestamp {
    Timestamp::from_second(seconds).unwrap()
}

pub const START: i64 = 1_700_000_000;

/// A user with a confirmed enrolment, the clock frozen at [`START`] + 30 s so the confirming
/// code's step is past.
pub async fn enabled_user(app: &Application, email: &str) -> (User, String) {
    use two_factor_for_rust_laravel::two_factor;

    app.travel_to(timestamp(START));
    let mut user = user(email).await;
    let setup = user.start_two_factor_enrolment(None, None).await.unwrap();
    let code = two_factor()
        .await
        .unwrap()
        .current_code(&setup.secret, None)
        .await
        .unwrap();
    user.confirm_two_factor(&code).await.unwrap();
    app.travel_to(timestamp(START + 30));
    (user, setup.secret)
}

/// The code for `secret` now.
pub async fn code(secret: &str) -> String {
    two_factor_for_rust_laravel::two_factor()
        .await
        .unwrap()
        .current_code(secret, None)
        .await
        .unwrap()
}

/// The user's row as stored.
pub async fn fresh(user: &User) -> User {
    User::find(user.id).await.unwrap().unwrap()
}

/// Soft-deletes the user's row (the model doesn't map `deleted_at`).
pub async fn trash(user: &User) {
    laravel::db::table("users")
        .filter(laravel::db::col("id").eq(user.id))
        .update(laravel::db::Values::new().set("deleted_at", laravel::now().timestamp()))
        .await
        .unwrap();
}
