//! Fleet sweep pins: no panic outside an application; the fake sizes defaults from the config.

mod common;

use std::sync::Arc;

use laravel::testing::prelude::*;
use package_toolkit_for_rust_laravel::app::NoApplication;
use two_factor_for_rust_laravel::{TwoFactorApi, TwoFactorError, TwoFactorFake, two_factor};

#[tokio::test]
async fn the_helper_is_an_error_outside_an_application() {
    let error = two_factor().await.err().unwrap_or_else(|| panic!("resolved"));
    let TwoFactorError::Framework(error) = error else {
        panic!("{error:?}");
    };
    assert!(error.downcast_ref::<NoApplication>().is_some());
}

fn configured() -> Application {
    common::create_with(&[
        ("TWO_FACTOR_SECRET_LENGTH", "40"),
        ("TWO_FACTOR_RECOVERY_CODES_COUNT", "5"),
    ])
}

#[laravel::test(app = configured)]
async fn the_fake_sizes_defaults_like_the_real_service(app: Application) -> laravel::Result<()> {
    let fake = Arc::new(TwoFactorFake::new());
    app.swap_as(fake.clone() as Arc<dyn TwoFactorApi>);
    let api = two_factor().await?;
    assert_eq!(api.generate_secret(None).await?.len(), 40);
    assert_eq!(api.generate_secret(Some(20)).await?.len(), 20);
    assert_eq!(api.generate_recovery_codes(None).await?.len(), 5);
    assert_eq!(api.generate_recovery_codes(Some(2)).await?.len(), 2);
    Ok(())
}

#[tokio::test]
async fn outside_an_application_the_fake_uses_the_defaults() {
    let fake = TwoFactorFake::new();
    assert_eq!(
        fake.generate_secret(None).await.map(|secret| secret.len()).ok(),
        Some(32)
    );
    assert_eq!(
        fake.generate_recovery_codes(None).await.map(|codes| codes.len()).ok(),
        Some(8)
    );
}
