//! The fake: programmed outcomes, recorded calls, the real events and writes, panicking asserts.

mod common;

use std::sync::Arc;

use common::{START, timestamp};
use laravel::event;
use laravel::testing::prelude::*;
use two_factor_for_rust_laravel::events::{
    RecoveryCodeConsumed, TwoFactorReplayDetected, TwoFactorVerificationFailed, TwoFactorVerified,
};
use two_factor_for_rust_laravel::{
    HasTwoFactorAuthentication, TwoFactorApi, TwoFactorError, TwoFactorFake, TwoFactorMethod, VerificationResult,
    two_factor,
};

fn install(app: &Application) -> Arc<TwoFactorFake> {
    let fake = Arc::new(TwoFactorFake::new());
    app.swap_as(fake.clone() as Arc<dyn TwoFactorApi>);
    fake
}

/// A user enrolled through the fake: canned secret, `FAKE-0001-0001` … codes.
async fn enrolled(fake: &TwoFactorFake) -> common::User {
    let mut user = common::user("jane@acme.io").await;
    user.start_two_factor_enrolment(None, None).await.unwrap();
    user.confirm_two_factor("123456").await.unwrap();
    fake.assert_started(Some(&user));
    fake.assert_confirmed(Some(&user));
    user
}

#[laravel::test(app = common::create)]
async fn nothing_is_recorded_until_something_runs(app: Application) {
    let fake = install(&app);
    let _user = common::user("jane@acme.io").await;
    fake.assert_nothing_started();
    fake.assert_nothing_confirmed();
    fake.assert_nothing_disabled();
    fake.assert_nothing_regenerated();
    fake.assert_nothing_verified();
    fake.assert_verify_count(0);
}

#[laravel::test(app = common::create)]
async fn enrolment_runs_the_real_writes_with_canned_values(app: Application) -> Result<(), TwoFactorError> {
    app.travel_to(timestamp(START));
    let fake = install(&app);
    fake.with_secret("FAKESECRET234567");
    let mut user = common::user("jane@acme.io").await;
    let setup = user.start_two_factor_enrolment(None, None).await?;
    assert_eq!(setup.secret, "FAKESECRET234567");
    assert_eq!(setup.recovery_codes[0], "FAKE-0001-0001");
    assert_eq!(setup.issuer, "Laravel");
    assert_eq!(
        setup.provisioning_uri,
        "otpauth://totp/Laravel:jane%40acme.io?secret=FAKESECRET234567&issuer=Laravel"
    );
    assert_eq!(
        common::fresh(&user).await.two_factor_secret.unwrap().as_str(),
        "FAKESECRET234567"
    );

    // A failed confirmation isn't recorded.
    fake.reject();
    assert!(matches!(
        user.confirm_two_factor("000000").await,
        Err(TwoFactorError::InvalidCode)
    ));
    fake.assert_nothing_confirmed();
    fake.accept();
    user.confirm_two_factor("000000").await?;
    fake.assert_confirmed(None);
    fake.assert_code_attempted("000000");

    assert_eq!(user.regenerate_two_factor_recovery_codes().await?.len(), 8);
    fake.assert_regenerated(Some(&user));
    two_factor().await?.for_user(&mut user).disable().await?;
    fake.assert_disabled(Some(&user));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn attempts_follow_the_programmed_outcome(app: Application) -> Result<(), TwoFactorError> {
    let fake = install(&app);
    let mut user = enrolled(&fake).await;
    let events = event::fake();

    assert_eq!(
        user.attempt_two_factor_code("999999").await?,
        VerificationResult::via(TwoFactorMethod::Totp, 8)
    );
    events.assert_dispatched_where::<TwoFactorVerified>(|event| event.method == TwoFactorMethod::Totp);
    fake.assert_verified();
    fake.assert_verified_for(&user);
    fake.assert_verified_via(TwoFactorMethod::Totp);

    fake.reject();
    assert_eq!(
        user.attempt_two_factor_code("999999").await?,
        VerificationResult::failed(8)
    );
    events.assert_dispatched_times::<TwoFactorVerificationFailed>(1);
    fake.assert_verification_failed();

    fake.replay();
    assert_eq!(
        user.attempt_two_factor_code("999999").await?,
        VerificationResult::replayed(8)
    );
    events.assert_dispatched_where::<TwoFactorReplayDetected>(|event| event.timestep == 0);

    fake.accept_code("246810");
    assert!(!user.verify_two_factor_code("135790").await?);
    assert!(user.verify_two_factor_code("246 810").await?);
    assert!(user.verify_two_factor_code("246-810").await?);

    fake.with_remaining_recovery_codes(3).accept();
    assert_eq!(user.attempt_two_factor_code("1").await?.remaining_recovery_codes, 3);
    fake.assert_verify_count(7);
    fake.assert_code_attempted("135790");
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_recovery_pass_spends_the_first_stored_code(app: Application) -> Result<(), TwoFactorError> {
    let fake = install(&app);
    let mut user = enrolled(&fake).await;
    let events = event::fake();
    fake.accept_recovery_code();

    let result = user.attempt_two_factor_code("anything").await?;
    assert_eq!(result, VerificationResult::via(TwoFactorMethod::RecoveryCode, 7));
    assert_eq!(user.two_factor_recovery_codes_remaining()?, 7);
    assert_eq!(
        two_factor()
            .await?
            .for_user(&mut user)
            .status()
            .await?
            .recovery_codes_remaining,
        7
    );
    events.assert_dispatched_where::<RecoveryCodeConsumed>(|event| event.remaining == 7);
    fake.assert_verified_via(TwoFactorMethod::RecoveryCode);

    // None stored: nothing to spend, zero reported.
    fake.with_recovery_codes(Vec::<String>::new());
    user.regenerate_two_factor_recovery_codes().await?;
    let result = user.attempt_two_factor_code("anything").await?;
    assert_eq!(result, VerificationResult::via(TwoFactorMethod::RecoveryCode, 0));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_user_without_two_factor_fails_whatever_is_programmed(app: Application) -> Result<(), TwoFactorError> {
    let fake = install(&app);
    let mut user = common::user("jane@acme.io").await;
    let events = event::fake();
    assert_eq!(
        user.attempt_two_factor_code("123456").await?,
        VerificationResult::failed(0)
    );
    events.assert_nothing_dispatched();
    fake.assert_verification_failed();
    Ok(())
}

#[laravel::test(app = common::create)]
async fn custom_secrets_and_codes_are_handed_out(app: Application) -> Result<(), TwoFactorError> {
    let fake = install(&app);
    fake.with_secret("JBSWY3DPEHPK3PXP").with_recovery_codes(["ONE", "TWO"]);
    let mut user = common::user("jane@acme.io").await;
    let setup = user.start_two_factor_enrolment(Some("Jane"), Some("Acme")).await?;
    assert_eq!(setup.secret, "JBSWY3DPEHPK3PXP");
    assert_eq!(setup.recovery_codes, ["ONE", "TWO"]);
    assert_eq!(
        setup.provisioning_uri,
        "otpauth://totp/Acme:Jane?secret=JBSWY3DPEHPK3PXP&issuer=Acme"
    );
    assert_eq!(fake.generate_secret(Some(0)).await?, "JBSWY3DPEHPK3PXP");
    assert!(format!("{fake:?}").contains("TwoFactorFake"));
    Ok(())
}

#[test]
#[should_panic(expected = "Expected an enrolment start, but none was recorded.")]
fn an_assert_fails_when_nothing_was_recorded() {
    TwoFactorFake::new().assert_started(None);
}

#[test]
#[should_panic(expected = "Expected at least one successful verification, but none succeeded.")]
fn assert_verified_fails_without_a_pass() {
    TwoFactorFake::new().assert_verified();
}

#[test]
#[should_panic(expected = "Expected 1 verification(s), but 0 were recorded.")]
fn assert_verify_count_fails_on_a_mismatch() {
    TwoFactorFake::new().assert_verify_count(1);
}

#[test]
#[should_panic(expected = "Expected the given code to have been attempted, but it was not.")]
fn assert_code_attempted_fails_for_an_unseen_code() {
    TwoFactorFake::new().assert_code_attempted("123456");
}

#[test]
#[should_panic(expected = "Expected a successful verification via [recovery_code], but none was recorded.")]
fn assert_verified_via_names_the_method() {
    TwoFactorFake::new().assert_verified_via(TwoFactorMethod::RecoveryCode);
}

#[test]
#[should_panic(expected = "Expected at least one failed verification, but none failed.")]
fn assert_verification_failed_fails_without_a_failure() {
    TwoFactorFake::new().assert_verification_failed();
}

#[laravel::test(app = common::create)]
#[should_panic(expected = "for the given user, but none was recorded.")]
async fn an_assert_for_another_user_fails(app: Application) {
    let fake = install(&app);
    let _jane = enrolled(&fake).await;
    let john = common::user("john@acme.io").await;
    fake.assert_started(Some(&john));
}

#[laravel::test(app = common::create)]
#[should_panic(expected = "Expected no enrolment start, but 1 were recorded.")]
async fn an_assert_nothing_fails_once_recorded(app: Application) {
    let fake = install(&app);
    let _user = enrolled(&fake).await;
    fake.assert_nothing_started();
}

#[laravel::test(app = common::create)]
#[should_panic(expected = "Expected a successful verification for the given user, but none was recorded.")]
async fn assert_verified_for_checks_the_user(app: Application) {
    let fake = install(&app);
    let mut jane = enrolled(&fake).await;
    jane.attempt_two_factor_code("123456").await.unwrap();
    let john = common::user("john@acme.io").await;
    fake.assert_verified_for(&john);
}

#[laravel::test(app = common::create)]
#[should_panic(expected = "Expected no verifications, but 1 were recorded.")]
async fn assert_nothing_verified_fails_after_an_attempt(app: Application) {
    let fake = install(&app);
    let mut user = common::user("jane@acme.io").await;
    user.attempt_two_factor_code("123456").await.unwrap();
    fake.assert_nothing_verified();
}
