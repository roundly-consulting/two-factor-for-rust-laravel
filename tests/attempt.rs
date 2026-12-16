//! Login challenges: TOTP with replay protection, the recovery-code fallback, the events, and the
//! brute-force limiter.

mod common;

use common::{START, timestamp};
use laravel::event;
use laravel::testing::prelude::*;
use two_factor_for_rust_laravel::events::{
    RecoveryCodeConsumed, TwoFactorRateLimited, TwoFactorReplayDetected, TwoFactorVerificationFailed, TwoFactorVerified,
};
use two_factor_for_rust_laravel::{
    HasTwoFactorAuthentication, TwoFactorError, TwoFactorMethod, VerificationResult, two_factor,
};

fn create_unlimited() -> Application {
    common::create_with(&[("TWO_FACTOR_ATTEMPTS_ENABLED", "false")])
}

fn create_strict() -> Application {
    common::create_with(&[("TWO_FACTOR_ATTEMPTS_MAX", "2"), ("TWO_FACTOR_ATTEMPTS_DECAY", "60")])
}

fn wrong(code: &str) -> &'static str {
    if code == "000000" { "111111" } else { "000000" }
}

#[laravel::test(app = common::create)]
async fn a_user_without_confirmed_two_factor_never_passes(app: Application) -> Result<(), TwoFactorError> {
    app.travel_to(timestamp(START));
    let events = event::fake();
    let mut user = common::user("jane@acme.io").await;
    assert_eq!(
        user.attempt_two_factor_code("123456").await?,
        VerificationResult::failed(0)
    );

    let setup = user.start_two_factor_enrolment(None, None).await?;
    let code = common::code(&setup.secret).await;
    assert!(!user.verify_two_factor_code(&code).await?);
    assert_eq!(
        user.attempt_two_factor_code(&code).await?,
        VerificationResult::failed(8)
    );
    events.assert_not_dispatched::<TwoFactorVerificationFailed>();
    events.assert_not_dispatched::<TwoFactorVerified>();
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_code_passes_once_and_never_again(app: Application) -> Result<(), TwoFactorError> {
    let (mut user, secret) = common::enabled_user(&app, "jane@acme.io").await;
    let events = event::fake();
    let code = common::code(&secret).await;

    let first = user.attempt_two_factor_code(&code).await?;
    assert_eq!(first, VerificationResult::via(TwoFactorMethod::Totp, 8));
    events.assert_dispatched_where::<TwoFactorVerified>(|event| event.method == TwoFactorMethod::Totp);

    let replay = user.attempt_two_factor_code(&code).await?;
    assert_eq!(replay, VerificationResult::replayed(8));
    events.assert_dispatched_where::<TwoFactorReplayDetected>(|event| event.timestep == (START + 30) / 30);
    events.assert_not_dispatched::<TwoFactorVerificationFailed>();
    events.assert_dispatched_times::<TwoFactorVerified>(1);

    // A stale copy of the row can't replay it either: the claim is one conditional update.
    let mut stale = common::fresh(&user).await;
    stale.two_factor_last_used_timestep = None;
    assert!(stale.attempt_two_factor_code(&code).await?.replayed);

    // An earlier step's code is refused after a later success.
    app.travel_to(timestamp(START + 60));
    let later = common::code(&secret).await;
    assert!(user.attempt_two_factor_code(&later).await?.verified);
    assert!(user.attempt_two_factor_code(&code).await?.replayed);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_code_typed_with_spaces_or_dashes_passes(app: Application) -> Result<(), TwoFactorError> {
    let (mut user, secret) = common::enabled_user(&app, "jane@acme.io").await;
    let code = common::code(&secret).await;
    assert!(
        user.verify_two_factor_code(&format!("{}-{}", &code[..3], &code[3..]))
            .await?
    );

    app.travel_to(timestamp(START + 60));
    let code = common::code(&secret).await;
    assert!(!user.verify_two_factor_code(&format!("{code}1")).await?);
    assert!(
        !user
            .verify_two_factor_code(&format!("{}.{}", &code[..3], &code[3..]))
            .await?
    );
    assert!(
        user.verify_two_factor_code(&format!("{} {}", &code[..3], &code[3..]))
            .await?
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn recovery_codes_are_single_use(app: Application) -> Result<(), TwoFactorError> {
    app.travel_to(timestamp(START));
    let events = event::fake();
    let mut user = common::user("jane@acme.io").await;
    let setup = user.start_two_factor_enrolment(None, None).await?;
    user.confirm_two_factor(&common::code(&setup.secret).await).await?;

    // Lowercase, without the dash: still the code.
    let typed = setup.recovery_codes[0].replace('-', "").to_lowercase();
    let result = user.attempt_two_factor_code(&typed).await?;
    assert_eq!(result, VerificationResult::via(TwoFactorMethod::RecoveryCode, 7));
    events.assert_dispatched_where::<RecoveryCodeConsumed>(|event| event.remaining == 7);
    events.assert_dispatched_where::<TwoFactorVerified>(|event| event.method == TwoFactorMethod::RecoveryCode);
    assert_eq!(user.two_factor_recovery_codes_remaining()?, 7);

    let again = user.attempt_two_factor_code(&setup.recovery_codes[0]).await?;
    assert_eq!(again, VerificationResult::failed(7));
    events.assert_dispatched_times::<TwoFactorVerificationFailed>(1);

    // A stale copy of the row can't spend it a second time.
    let mut stale = common::fresh(&user).await;
    let second = &setup.recovery_codes[1];
    assert!(user.attempt_two_factor_code(second).await?.verified);
    assert_eq!(
        stale.attempt_two_factor_code(second).await?,
        VerificationResult::failed(6)
    );

    // Down to zero.
    for code in &setup.recovery_codes[2..] {
        assert!(user.attempt_two_factor_code(code).await?.verified);
    }
    assert_eq!(user.two_factor_recovery_codes_remaining()?, 0);
    events.assert_dispatched_where::<RecoveryCodeConsumed>(|event| event.remaining == 0);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn spending_a_recovery_code_leaves_the_row_timestamps_alone(app: Application) -> Result<(), TwoFactorError> {
    let (mut user, _) = common::enabled_user(&app, "jane@acme.io").await;
    let setup_codes = user.regenerate_two_factor_recovery_codes().await?;
    let before = common::fresh(&user).await.updated_at;
    app.travel_to(timestamp(START + 3600));
    assert!(user.attempt_two_factor_code(&setup_codes[0]).await?.verified);
    assert_eq!(common::fresh(&user).await.updated_at, before);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_recovery_code_passes_whatever_the_replay_guard_holds(app: Application) -> Result<(), TwoFactorError> {
    let (mut user, secret) = common::enabled_user(&app, "jane@acme.io").await;
    let code = common::code(&secret).await;
    assert!(user.attempt_two_factor_code(&code).await?.verified);
    let codes = user.regenerate_two_factor_recovery_codes().await?;
    assert!(user.attempt_two_factor_code(&codes[3]).await?.verified);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_vanished_row_fails_closed(app: Application) -> Result<(), TwoFactorError> {
    let (mut user, _) = common::enabled_user(&app, "jane@acme.io").await;
    laravel::db::table("users")
        .filter(laravel::db::col("id").eq(user.id))
        .delete()
        .await?;
    assert_eq!(
        user.attempt_two_factor_code("ABCDE-12345").await?,
        VerificationResult::failed(0)
    );
    Ok(())
}

#[laravel::test(app = create_strict)]
async fn the_limiter_locks_the_challenge_and_lets_go_after_the_window(app: Application) -> Result<(), TwoFactorError> {
    let (mut user, secret) = common::enabled_user(&app, "jane@acme.io").await;
    let events = event::fake();
    let code = common::code(&secret).await;
    let bad = wrong(&code);

    assert!(!user.verify_two_factor_code(bad).await?);
    assert!(!user.verify_two_factor_code(bad).await?);
    let error = user.attempt_two_factor_code(&code).await.unwrap_err();
    assert!(matches!(
        error,
        TwoFactorError::RateLimited {
            seconds_until_available: 60
        }
    ));
    assert_eq!(
        package_toolkit_for_rust_laravel::retry_after::RetryAfter::retry_after(&error),
        Some(std::time::Duration::from_secs(60))
    );
    assert_eq!(laravel::Error::from(error).status().as_u16(), 429);
    events.assert_dispatched_where::<TwoFactorRateLimited>(|event| event.seconds_until_available == 60);

    app.travel_to(timestamp(START + 30 + 61));
    let code = common::code(&secret).await;
    assert!(user.verify_two_factor_code(&code).await?);
    Ok(())
}

#[laravel::test(app = create_strict)]
async fn a_pass_clears_the_count(app: Application) -> Result<(), TwoFactorError> {
    let (mut user, secret) = common::enabled_user(&app, "jane@acme.io").await;
    let code = common::code(&secret).await;
    assert!(!user.verify_two_factor_code(wrong(&code)).await?);
    assert!(user.verify_two_factor_code(&code).await?);
    app.travel_to(timestamp(START + 60));
    let code = common::code(&secret).await;
    assert!(!user.verify_two_factor_code(wrong(&code)).await?);
    assert!(user.verify_two_factor_code(&code).await?);
    Ok(())
}

#[laravel::test(app = create_unlimited)]
async fn no_lockout_when_the_limiter_is_off(app: Application) -> Result<(), TwoFactorError> {
    let (mut user, secret) = common::enabled_user(&app, "jane@acme.io").await;
    let code = common::code(&secret).await;
    for _ in 0..12 {
        assert!(!user.verify_two_factor_code(wrong(&code)).await?);
    }
    assert!(user.verify_two_factor_code(&code).await?);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn every_user_has_their_own_budget(app: Application) -> Result<(), TwoFactorError> {
    let (mut jane, secret) = common::enabled_user(&app, "jane@acme.io").await;
    let (mut john, john_secret) = common::enabled_user(&app, "john@acme.io").await;
    let code = common::code(&secret).await;
    for _ in 0..5 {
        assert!(!jane.verify_two_factor_code(wrong(&code)).await?);
    }
    assert!(matches!(
        jane.attempt_two_factor_code(&code).await,
        Err(TwoFactorError::RateLimited { .. })
    ));
    assert!(john.verify_two_factor_code(&common::code(&john_secret).await).await?);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_handle_and_the_verbs_agree(app: Application) -> Result<(), TwoFactorError> {
    let (mut user, secret) = common::enabled_user(&app, "jane@acme.io").await;
    let code = common::code(&secret).await;
    let result = two_factor().await?.for_user(&mut user).attempt(&code).await?;
    assert_eq!(result.method, Some(TwoFactorMethod::Totp));
    let action = two_factor_for_rust_laravel::actions::AttemptTwoFactorCode::new(
        &two_factor_for_rust_laravel::TwoFactorManager,
        &two_factor_for_rust_laravel::NullReplayGuard,
        two_factor_for_rust_laravel::TwoFactorConfig::current(),
    );
    // The null guard never refuses a replay.
    assert!(action.execute(&mut user, &code).await?.verified);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_recovery_code_column_stored_as_a_json_object_reads_its_values(
    app: Application,
) -> Result<(), TwoFactorError> {
    app.travel_to(timestamp(START));
    let mut user = common::user("jane@acme.io").await;
    let setup = user.start_two_factor_enrolment(None, None).await?;
    user.confirm_two_factor(&common::code(&setup.secret).await).await?;
    let stored: Option<Option<String>> = laravel::db::table("users")
        .filter(laravel::db::col("id").eq(user.id))
        .value("two_factor_recovery_codes")
        .await?;
    let hashes: Vec<String> = serde_json::from_str(&stored.flatten().expect("codes")).expect("a list");
    // PHP's `array` cast reads an object as an array and takes its values.
    let object = serde_json::json!({ "0": hashes[0], "2": hashes[1] }).to_string();
    laravel::db::table("users")
        .filter(laravel::db::col("id").eq(user.id))
        .update(laravel::db::values! { two_factor_recovery_codes: object })
        .await?;
    let mut user = common::fresh(&user).await;
    assert_eq!(user.two_factor_recovery_codes_remaining()?, 2);
    assert_eq!(
        user.attempt_two_factor_code(&setup.recovery_codes[1]).await?,
        VerificationResult::via(TwoFactorMethod::RecoveryCode, 1)
    );
    let stored: Option<Option<String>> = laravel::db::table("users")
        .filter(laravel::db::col("id").eq(user.id))
        .value("two_factor_recovery_codes")
        .await?;
    let rewritten: serde_json::Value = serde_json::from_str(&stored.flatten().expect("codes")).expect("json");
    assert_eq!(rewritten, serde_json::json!([hashes[0]]));
    Ok(())
}

/// Q25: a trashed user fails closed, as PHP's `newQuery()` (with the `SoftDeletes` scope) misses
/// the row: a recovery code finds no row to spend, a TOTP code no row to claim its step on.
#[laravel::test(app = common::create)]
async fn a_trashed_user_fails_closed(app: Application) -> Result<(), TwoFactorError> {
    let (mut user, secret) = common::enabled_user(&app, "jane@acme.io").await;
    let codes = user.regenerate_two_factor_recovery_codes().await?;
    common::trash(&user).await;
    assert_eq!(
        user.attempt_two_factor_code(&codes[0]).await?,
        VerificationResult::failed(0)
    );
    let code = common::code(&secret).await;
    assert!(!user.attempt_two_factor_code(&code).await?.verified);
    Ok(())
}
