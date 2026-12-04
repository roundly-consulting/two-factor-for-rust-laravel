//! The PHP twin's scenario fixture, replayed step by step with the clock travelling as it did:
//! confirmation, replays, the drift window, recovery codes, the brute-force lockout and its
//! expiry, regeneration and disabling, with the events and the status after every step.

mod common;

use laravel::event;
use laravel::testing::prelude::*;
use serde_json::{Value, json};
use two_factor_for_rust_laravel::events::{
    RecoveryCodeConsumed, RecoveryCodesRegenerated, TwoFactorConfirmed, TwoFactorDisabled, TwoFactorEnrolmentStarted,
    TwoFactorRateLimited, TwoFactorReplayDetected, TwoFactorVerificationFailed, TwoFactorVerified,
};
use two_factor_for_rust_laravel::{TwoFactorError, two_factor};

fn create() -> Application {
    common::create_with(&[
        ("TWO_FACTOR_RECOVERY_CODES_STORAGE", "encrypted"),
        ("TWO_FACTOR_ATTEMPTS_MAX", "3"),
        ("TWO_FACTOR_ATTEMPTS_DECAY", "60"),
    ])
}

/// The events of one step, in the order the actions dispatch them, as the PHP listener records
/// them.
fn events_since(fake: &event::EventFake, seen: &mut [usize; 9]) -> Vec<Value> {
    let lists: [Vec<Value>; 9] = [
        fake.dispatched::<TwoFactorEnrolmentStarted>().iter().map(|_| json!({"event": "TwoFactorEnrolmentStarted"})).collect(),
        fake.dispatched::<TwoFactorConfirmed>().iter().map(|_| json!({"event": "TwoFactorConfirmed"})).collect(),
        fake.dispatched::<TwoFactorDisabled>().iter().map(|_| json!({"event": "TwoFactorDisabled"})).collect(),
        fake.dispatched::<RecoveryCodesRegenerated>().iter().map(|_| json!({"event": "RecoveryCodesRegenerated"})).collect(),
        fake.dispatched::<TwoFactorRateLimited>()
            .iter()
            .map(|event| json!({"event": "TwoFactorRateLimited", "secondsUntilAvailable": event.seconds_until_available}))
            .collect(),
        fake.dispatched::<TwoFactorReplayDetected>()
            .iter()
            .map(|event| json!({"event": "TwoFactorReplayDetected", "timestep": event.timestep}))
            .collect(),
        fake.dispatched::<RecoveryCodeConsumed>()
            .iter()
            .map(|event| json!({"event": "RecoveryCodeConsumed", "remaining": event.remaining}))
            .collect(),
        fake.dispatched::<TwoFactorVerificationFailed>().iter().map(|_| json!({"event": "TwoFactorVerificationFailed"})).collect(),
        fake.dispatched::<TwoFactorVerified>()
            .iter()
            .map(|event| json!({"event": "TwoFactorVerified", "method": event.method.as_str()}))
            .collect(),
    ];
    let mut step = Vec::new();
    for (index, list) in lists.into_iter().enumerate() {
        step.extend(list.iter().skip(seen[index]).cloned());
        seen[index] = list.len();
    }
    step
}

fn outcome<T: serde::Serialize>(result: Result<T, TwoFactorError>) -> Value {
    match result {
        Ok(value) => serde_json::to_value(value).unwrap(),
        Err(error) => json!({ "error": error.kind(), "message": error.to_string() }),
    }
}

#[laravel::test(app = create)]
async fn the_scenario_matches_php(app: Application) -> Result<(), TwoFactorError> {
    let golden = common::golden("scenario.json");
    let start = golden["start"].as_i64().unwrap();
    let secret = golden["secret"].as_str().unwrap();
    app.travel_to(common::timestamp(start));

    // A pending enrolment on a known secret and recovery codes, written as PHP's casts write them.
    let mut user = common::user("jane@acme.io").await;
    two_factor()
        .await?
        .for_user(&mut user)
        .start(Some("jane@acme.io"), Some("Acme"))
        .await?;
    let codes = laravel::crypt::encrypt_string(r#"["AAAAA-11111","BBBBB-22222","CCCCC-33333"]"#)?;
    laravel::db::table("users")
        .filter(laravel::db::col("id").eq(user.id))
        .update(
            laravel::db::Values::new()
                .set("two_factor_secret", laravel::crypt::encrypt_string(secret)?)
                .set("two_factor_recovery_codes", codes),
        )
        .await?;
    let mut user = common::User::find(user.id).await?.unwrap();

    let fake = event::fake();
    let mut seen = [0usize; 9];
    let api = two_factor().await?;
    let steps = golden["steps"].as_array().unwrap();
    assert_eq!(steps.len(), 21);
    for step in steps {
        let elapsed = step["elapsed"].as_i64().unwrap();
        app.travel_to(common::timestamp(start + elapsed));
        let code = step["code"].as_str().unwrap_or_default();
        let actual = match step["action"].as_str().unwrap() {
            "confirm" => outcome(api.for_user(&mut user).confirm(code).await),
            "attempt" => outcome(api.for_user(&mut user).attempt(code).await),
            "regenerate" => outcome(
                api.for_user(&mut user)
                    .recovery_codes()
                    .regenerate()
                    .await
                    .map(|codes| codes.len()),
            ),
            "start" => outcome(api.for_user(&mut user).start(None, None).await.map(|_| ())),
            "disable" => outcome(api.for_user(&mut user).disable().await),
            other => panic!("unknown action {other}"),
        };
        assert_eq!(actual, step["outcome"], "{step}");
        assert_eq!(json!(events_since(&fake, &mut seen)), step["events"], "{step}");

        let fresh = common::User::find(user.id).await?.unwrap();
        assert_eq!(json!(api.status(&fresh).await?), step["status"], "{step}");
    }

    // The codes the golden typed are the ones this side computes at those moments.
    let confirm = api.current_code(secret, Some(common::timestamp(start))).await?;
    assert_eq!(golden["steps"][1]["code"], confirm);
    Ok(())
}
