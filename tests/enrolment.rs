//! Enrolment: start, confirm, regenerate and disable, through the handle and the model verbs.

mod common;

use common::{START, timestamp};
use laravel::event;
use laravel::testing::prelude::*;
use two_factor_for_rust_laravel::events::{
    RecoveryCodesRegenerated, TwoFactorConfirmed, TwoFactorDisabled, TwoFactorEnrolmentStarted,
};
use two_factor_for_rust_laravel::{
    HasTwoFactorAuthentication, TwoFactorAccount, TwoFactorError, TwoFactorMethod, two_factor,
};

#[laravel::test(app = common::create)]
async fn the_whole_lifecycle_runs_through_the_handle(app: Application) -> Result<(), TwoFactorError> {
    app.travel_to(timestamp(START));
    let events = event::fake();
    let mut user = common::user("jane@acme.io").await;
    let api = two_factor().await?;

    let off = api.for_user(&mut user).status().await?;
    assert!(!off.enabled && !off.pending && off.recovery_codes_remaining == 0 && off.confirmed_at.is_none());

    let setup = api.for_user(&mut user).start(None, Some("Acme")).await?;
    assert_eq!(setup.secret.len(), 32);
    assert_eq!(setup.recovery_codes.len(), 8);
    assert_eq!(setup.issuer, "Acme");
    assert_eq!(
        setup.provisioning_uri,
        format!(
            "otpauth://totp/Acme:jane%40acme.io?secret={}&issuer=Acme&algorithm=SHA1&digits=6&period=30",
            setup.secret
        )
    );
    let pending = api.for_user(&mut user).status().await?;
    assert!(pending.pending && !pending.enabled && pending.confirmed_at.is_none());
    assert_eq!(pending.recovery_codes_remaining, 8);
    events.assert_dispatched_times::<TwoFactorEnrolmentStarted>(1);

    let code = common::code(&setup.secret).await;
    api.for_user(&mut user).confirm(&code).await?;
    let enabled = api.for_user(&mut user).status().await?;
    assert!(enabled.enabled && !enabled.pending);
    assert_eq!(enabled.confirmed_at, Some(timestamp(START)));
    events.assert_dispatched_times::<TwoFactorConfirmed>(1);

    let codes = api.for_user(&mut user).recovery_codes().regenerate().await?;
    assert_eq!(codes.len(), 8);
    assert_ne!(codes, setup.recovery_codes);
    assert_eq!(api.for_user(&mut user).recovery_codes().remaining().await?, 8);
    events.assert_dispatched_times::<RecoveryCodesRegenerated>(1);

    api.for_user(&mut user).disable().await?;
    let fresh = common::fresh(&user).await;
    assert!(fresh.two_factor_secret.is_none());
    assert!(fresh.two_factor_recovery_codes.is_none());
    assert!(fresh.two_factor_confirmed_at.is_none());
    assert!(fresh.two_factor_last_used_timestep.is_none());
    assert!(!api.status(&fresh).await?.enabled);
    events.assert_dispatched_times::<TwoFactorDisabled>(1);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_secret_is_encrypted_at_rest(app: Application) -> Result<(), TwoFactorError> {
    let _ = &app;
    let mut user = common::user("jane@acme.io").await;
    let setup = user.start_two_factor_enrolment(None, None).await?;

    let row: Option<String> = laravel::db::table("users")
        .filter(laravel::db::col("id").eq(user.id))
        .value("two_factor_secret")
        .await?;
    let raw = row.unwrap();
    assert!(!raw.contains(&setup.secret));
    assert_eq!(laravel::crypt::decrypt_string(&raw)?, setup.secret);

    // Hashed storage: one bcrypt hash per code, never the code itself.
    let stored: Option<String> = laravel::db::table("users")
        .filter(laravel::db::col("id").eq(user.id))
        .value("two_factor_recovery_codes")
        .await?;
    let hashes: Vec<String> = serde_json::from_str(&stored.unwrap().replace("\\/", "/")).unwrap();
    assert_eq!(hashes.len(), 8);
    for (hash, code) in hashes.iter().zip(&setup.recovery_codes) {
        assert!(hash.starts_with("$2y$"));
        assert!(laravel::hash::check(code, hash).await);
    }
    Ok(())
}

#[laravel::test(app = common::create)]
async fn starting_over_an_enabled_enrolment_is_refused(app: Application) -> Result<(), TwoFactorError> {
    let (mut user, _) = common::enabled_user(&app, "jane@acme.io").await;
    let error = user.start_two_factor_enrolment(None, None).await.unwrap_err();
    assert!(matches!(error, TwoFactorError::AlreadyEnabled));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn restarting_a_pending_enrolment_replaces_secret_and_codes(app: Application) -> Result<(), TwoFactorError> {
    let _ = &app;
    let mut user = common::user("jane@acme.io").await;
    let first = user.start_two_factor_enrolment(None, None).await?;
    let second = user.start_two_factor_enrolment(None, None).await?;
    assert_ne!(first.secret, second.secret);
    assert_ne!(first.recovery_codes, second.recovery_codes);
    assert_eq!(
        common::fresh(&user).await.two_factor_secret.unwrap().as_str(),
        second.secret
    );
    Ok(())
}

#[laravel::test(app = common::create)]
async fn confirming_needs_a_pending_enrolment_and_the_right_code(app: Application) -> Result<(), TwoFactorError> {
    app.travel_to(timestamp(START));
    let mut user = common::user("jane@acme.io").await;
    assert!(matches!(
        user.confirm_two_factor("123456").await.unwrap_err(),
        TwoFactorError::NotPending
    ));

    let setup = user.start_two_factor_enrolment(None, None).await?;
    let wrong = if common::code(&setup.secret).await == "000000" {
        "111111"
    } else {
        "000000"
    };
    let error = user.confirm_two_factor(wrong).await.unwrap_err();
    assert!(matches!(error, TwoFactorError::InvalidCode));
    assert_eq!(error.to_string(), "The provided two-factor code is invalid.");
    assert!(user.has_pending_two_factor());

    // Typed with a space or a dash, the code still confirms.
    let code = common::code(&setup.secret).await;
    user.confirm_two_factor(&format!("{} {}", &code[..3], &code[3..]))
        .await?;
    assert!(user.has_two_factor_enabled());

    // Already enabled: refused whatever the code, through the handle and the verb.
    let error = user.confirm_two_factor(&code).await.unwrap_err();
    assert!(matches!(error, TwoFactorError::NotPendingAlreadyEnabled));
    let error = two_factor()
        .await?
        .for_user(&mut user)
        .confirm("garbage")
        .await
        .unwrap_err();
    assert!(matches!(error, TwoFactorError::NotPendingAlreadyEnabled));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_typed_code_that_isnt_a_code_once_stripped_doesnt_confirm(app: Application) -> Result<(), TwoFactorError> {
    app.travel_to(timestamp(START));
    let mut user = common::user("jane@acme.io").await;
    let setup = user.start_two_factor_enrolment(None, None).await?;
    let code = common::code(&setup.secret).await;
    let error = user.confirm_two_factor(&format!("{code}0")).await.unwrap_err();
    assert!(matches!(error, TwoFactorError::InvalidCode));
    let error = user
        .confirm_two_factor(&format!("{} _{}", &code[..3], &code[3..]))
        .await
        .unwrap_err();
    assert!(matches!(error, TwoFactorError::InvalidCode));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_confirmation_code_cant_be_replayed_at_first_login(app: Application) -> Result<(), TwoFactorError> {
    app.travel_to(timestamp(START));
    let mut user = common::user("jane@acme.io").await;
    let setup = user.start_two_factor_enrolment(None, None).await?;
    let code = common::code(&setup.secret).await;
    user.confirm_two_factor(&code).await?;
    assert_eq!(user.two_factor_last_used_timestep, Some(START / 30));

    let replay = user.attempt_two_factor_code(&code).await?;
    assert!(!replay.verified && replay.replayed);

    app.travel_to(timestamp(START + 30));
    let later = common::code(&setup.secret).await;
    let result = user.attempt_two_factor_code(&later).await?;
    assert!(result.verified);
    assert_eq!(result.method, Some(TwoFactorMethod::Totp));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_secret_replaced_by_a_concurrent_start_is_never_enabled(app: Application) -> Result<(), TwoFactorError> {
    app.travel_to(timestamp(START));
    let mut stale = common::user("jane@acme.io").await;
    let first = stale.start_two_factor_enrolment(None, None).await?;
    let first_code = common::code(&first.secret).await;

    // Another request restarts the enrolment: the secret the user scanned is gone.
    let mut rival = common::fresh(&stale).await;
    let second = rival.start_two_factor_enrolment(None, None).await?;
    assert_ne!(first.secret, second.secret);

    if first_code != common::code(&second.secret).await {
        let error = stale.confirm_two_factor(&first_code).await.unwrap_err();
        assert!(matches!(error, TwoFactorError::InvalidCode));
        assert!(!common::fresh(&stale).await.has_two_factor_enabled());
    }

    // The code of the stored secret confirms, and the stale model takes the locked row.
    stale.confirm_two_factor(&common::code(&second.secret).await).await?;
    assert!(stale.has_two_factor_enabled());
    assert_eq!(stale.two_factor_secret.as_ref().unwrap().as_str(), second.secret);
    assert_eq!(stale.updated_at, common::fresh(&stale).await.updated_at);
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_concurrent_confirm_or_disable_wins(app: Application) -> Result<(), TwoFactorError> {
    app.travel_to(timestamp(START));
    let mut stale = common::user("jane@acme.io").await;
    let setup = stale.start_two_factor_enrolment(None, None).await?;
    let code = common::code(&setup.secret).await;

    let mut rival = common::fresh(&stale).await;
    rival.confirm_two_factor(&code).await?;
    let error = stale.confirm_two_factor(&code).await.unwrap_err();
    assert!(matches!(error, TwoFactorError::NotPendingAlreadyEnabled));

    let mut stale = common::user("john@acme.io").await;
    stale.start_two_factor_enrolment(None, None).await?;
    let mut rival = common::fresh(&stale).await;
    rival.disable_two_factor().await?;
    let error = stale.confirm_two_factor("123456").await.unwrap_err();
    assert!(matches!(error, TwoFactorError::NotPending));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn the_label_and_issuer_default_like_php(app: Application) -> Result<(), TwoFactorError> {
    let _ = &app;
    let mut user = common::user("jane@acme.io").await;
    let setup = user.start_two_factor_enrolment(None, None).await?;
    assert_eq!(setup.issuer, "Laravel");
    assert!(
        setup
            .provisioning_uri
            .starts_with("otpauth://totp/Laravel:jane%40acme.io?")
    );

    let mut user = common::user("john@acme.io").await;
    let setup = user.start_two_factor_enrolment(Some("Johnny"), Some("   ")).await?;
    assert_eq!(setup.issuer, "Laravel");
    assert!(setup.provisioning_uri.starts_with("otpauth://totp/Laravel:Johnny?"));

    // No email: the key.
    let mut nameless = laravel::model::create!(common::User {}).await?;
    let setup = nameless.start_two_factor_enrolment(None, None).await?;
    assert!(
        setup
            .provisioning_uri
            .starts_with(&format!("otpauth://totp/Laravel:{}?", nameless.id))
    );
    Ok(())
}

#[laravel::test(app = create_branded)]
async fn the_configured_issuer_brands_the_uri(app: Application) -> Result<(), TwoFactorError> {
    let _ = &app;
    let mut user = common::user("jane@acme.io").await;
    let setup = user.start_two_factor_enrolment(None, None).await?;
    assert_eq!(setup.issuer, "Acme Corp");
    let setup = two_factor()
        .await?
        .for_user(&mut user)
        .start(None, Some("Tenant"))
        .await?;
    assert_eq!(setup.issuer, "Tenant");
    assert!(setup.provisioning_uri.contains("issuer=Tenant&"));
    Ok(())
}

#[laravel::test(app = common::create)]
async fn a_host_with_its_own_column_names_works_end_to_end(app: Application) -> Result<(), TwoFactorError> {
    app.travel_to(timestamp(START));
    let mut admin = laravel::model::create!(common::Admin {
        username: "root".to_owned()
    })
    .await?;
    let setup = admin.start_two_factor_enrolment(None, None).await?;
    assert!(setup.provisioning_uri.starts_with("otpauth://totp/Laravel:root?"));
    admin.confirm_two_factor(&common::code(&setup.secret).await).await?;
    assert!(admin.mfa_confirmed_at.is_some());

    app.travel_to(timestamp(START + 30));
    let result = admin
        .attempt_two_factor_code(&common::code(&setup.secret).await)
        .await?;
    assert!(result.verified);
    let result = admin.attempt_two_factor_code(&setup.recovery_codes[0]).await?;
    assert_eq!(result.method, Some(TwoFactorMethod::RecoveryCode));
    assert_eq!(admin.two_factor_recovery_codes_remaining()?, 7);
    assert_eq!(admin.regenerate_two_factor_recovery_codes().await?.len(), 8);

    admin.disable_two_factor().await?;
    let fresh = common::Admin::find(admin.id).await?.unwrap();
    assert!(fresh.mfa_secret.is_none() && fresh.mfa_codes.is_none() && fresh.mfa_last_step.is_none());
    Ok(())
}

#[laravel::test(app = common::create)]
async fn secrets_and_codes_stay_out_of_debug_and_json(app: Application) -> Result<(), TwoFactorError> {
    let _ = &app;
    let mut user = common::user("jane@acme.io").await;
    let setup = user.start_two_factor_enrolment(None, None).await?;

    let debug = format!("{setup:?} {user:?} {:?}", user.two_factor_state());
    assert!(!debug.contains(&setup.secret), "{debug}");
    for code in &setup.recovery_codes {
        assert!(!debug.contains(code.as_str()), "{debug}");
    }
    let json = serde_json::to_string(&user).unwrap();
    assert!(
        !json.contains("two_factor_secret") && !json.contains("two_factor_recovery_codes"),
        "{json}"
    );
    Ok(())
}

fn create_branded() -> Application {
    common::create_with(&[("TWO_FACTOR_ISSUER", "Acme Corp")])
}

#[laravel::test(app = common::create)]
async fn confirmed_at_is_stored_in_whole_seconds_like_php(app: Application) -> Result<(), TwoFactorError> {
    app.travel_to(laravel::time::Timestamp::from_nanosecond(1_700_000_000_123_456_789).unwrap());
    let mut user = common::user("jane@acme.io").await;
    let setup = user.start_two_factor_enrolment(None, None).await?;
    user.confirm_two_factor(&common::code(&setup.secret).await).await?;
    assert_eq!(user.two_factor_confirmed_at, Some(timestamp(1_700_000_000)));
    assert_eq!(
        common::fresh(&user).await.two_factor_confirmed_at,
        Some(timestamp(1_700_000_000))
    );
    Ok(())
}

/// A host whose `email` stays out of its JSON: PHP's `getAttribute('email')` ignores `$hidden`.
#[allow(missing_docs)]
#[laravel::model::model(table = "users", morph = "hidden_email_user")]
pub struct HiddenEmailUser {
    pub id: i64,
    #[serde(skip)]
    pub email: Option<String>,
    #[serde(skip)]
    pub two_factor_secret: Option<laravel::crypt::Encrypted<String>>,
    #[serde(skip)]
    pub two_factor_recovery_codes: Option<two_factor_for_rust_laravel::StoredRecoveryCodes>,
    pub two_factor_confirmed_at: Option<laravel::time::Timestamp>,
    #[serde(skip)]
    pub two_factor_last_used_timestep: Option<i64>,
    pub created_at: Option<laravel::time::Timestamp>,
    pub updated_at: Option<laravel::time::Timestamp>,
}

impl two_factor_for_rust_laravel::SoftDeletable for HiddenEmailUser {}

impl HasTwoFactorAuthentication for HiddenEmailUser {
    two_factor_for_rust_laravel::two_factor_columns!();
}

#[laravel::test(app = common::create)]
async fn the_default_label_reads_a_hidden_email(app: Application) -> Result<(), TwoFactorError> {
    let _ = &app;
    let mut user = laravel::model::create!(HiddenEmailUser {
        email: Some("jane@acme.io".to_owned())
    })
    .await?;
    assert_eq!(user.two_factor_label(), "jane@acme.io");
    let setup = user.start_two_factor_enrolment(None, None).await?;
    assert!(
        setup
            .provisioning_uri
            .starts_with("otpauth://totp/Laravel:jane%40acme.io?")
    );
    Ok(())
}

/// Q25: a trashed user has no pending enrolment to confirm, as PHP's locked `newQuery()` re-read
/// (with the `SoftDeletes` scope) misses the row.
#[laravel::test(app = common::create)]
async fn a_trashed_user_cannot_confirm(app: Application) -> Result<(), TwoFactorError> {
    app.travel_to(timestamp(START));
    let mut user = common::user("jane@acme.io").await;
    let setup = user.start_two_factor_enrolment(None, None).await?;
    common::trash(&user).await;
    let error = user
        .confirm_two_factor(&common::code(&setup.secret).await)
        .await
        .unwrap_err();
    assert!(matches!(error, TwoFactorError::NotPending), "{error:?}");
    Ok(())
}
