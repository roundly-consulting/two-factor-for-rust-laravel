//! How the package's errors behave inside the application.

mod common;

use std::sync::{Arc, Mutex};

use laravel::testing::prelude::*;
use two_factor_for_rust_laravel::{HasTwoFactorAuthentication, TwoFactorError};

/// A server-side failure (unreadable recovery codes after an `APP_KEY` rotation, a database
/// down) is reported like any other 5xx, as the PHP twin leaves its exceptions reportable.
#[laravel::test]
async fn a_server_error_is_reported() -> laravel::Result<()> {
    let seen = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&seen);
    let app = common::configure()
        .with_errors(move |errors, _| {
            let sink = Arc::clone(&sink);
            errors.report_all(move |error| sink.lock().unwrap().push(error.to_string()));
        })
        .create();
    app.scope(async || {
        laravel::report(TwoFactorError::UnreadableRecoveryCodes);
        laravel::report(TwoFactorError::InvalidCode);
        Ok::<(), laravel::Error>(())
    })
    .await?;
    let seen = seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "only the 5xx is reported: {seen:?}");
    assert!(seen[0].contains("recovery codes"), "{seen:?}");
    Ok(())
}

/// A lockout window as long as `i64` allows neither panics nor wraps to a past timer.
#[laravel::test(app = huge_decay)]
async fn a_huge_decay_saturates(app: Application) -> Result<(), TwoFactorError> {
    let (mut user, _) = common::enabled_user(&app, "jane@acme.io").await;
    let first = user.attempt_two_factor_code("000000").await?;
    assert!(!first.verified);
    let second = user.attempt_two_factor_code("000000").await;
    assert!(
        matches!(second, Err(TwoFactorError::RateLimited { seconds_until_available }) if seconds_until_available > 1_000_000),
        "{second:?}"
    );
    Ok(())
}

fn huge_decay() -> Application {
    common::create_with(&[
        ("TWO_FACTOR_ATTEMPTS_MAX", "1"),
        ("TWO_FACTOR_ATTEMPTS_DECAY", "9223372036854775807"),
    ])
}
