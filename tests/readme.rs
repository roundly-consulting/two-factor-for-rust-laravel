//! The README's usage example, run as written.

mod common;

use common::User;
use laravel::testing::prelude::*;
use two_factor_for_rust_laravel::{HasTwoFactorAuthentication, TwoFactorError, TwoFactorMethod, two_factor};

#[laravel::test(app = common::create)]
async fn the_readme_example_works(app: Application) -> Result<(), TwoFactorError> {
    app.travel_to(common::timestamp(common::START));
    let mut user: User = common::user("jane@acme.io").await;
    let code_from_app = |secret: String| async move { common::code(&secret).await };

    // --- README example ---
    // Enrol: show `setup.provisioning_uri` as a QR code and the recovery codes once.
    let setup = user.start_two_factor_enrolment(None, None).await?;

    // Confirm with the first code from the authenticator app.
    user.confirm_two_factor(&code_from_app(setup.secret.clone()).await)
        .await?;
    assert!(user.has_two_factor_enabled());

    // At login: a TOTP code or a single-use recovery code.
    let result = user.attempt_two_factor_code(&setup.recovery_codes[0]).await?;
    assert_eq!(result.method, Some(TwoFactorMethod::RecoveryCode));
    assert_eq!(result.remaining_recovery_codes, 7);

    // The same API, through the helper.
    let status = two_factor().await?.for_user(&mut user).status().await?;
    assert!(status.enabled);
    // --- end ---
    Ok(())
}
