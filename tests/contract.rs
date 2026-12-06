//! The PHP twin's contract fixtures: TOTP codes, verification, URIs, secrets, errors, recovery
//! codes, stored rows, the JSON of every result and the schema.

mod common;

use laravel::testing::prelude::*;
use serde_json::{Value, json};
use two_factor_for_rust_laravel::{
    HasTwoFactorAuthentication, TwoFactorApi, TwoFactorError, TwoFactorMethod, TwoFactorSetup, TwoFactorStatus,
    VerificationResult, two_factor,
};

fn outcome<T: serde::Serialize>(result: Result<T, TwoFactorError>) -> Value {
    match result {
        Ok(value) => serde_json::to_value(value).unwrap(),
        Err(error) => json!({ "error": error.kind(), "message": error.to_string() }),
    }
}

fn app_for(case: &Value) -> Application {
    common::create_with(&[
        ("TWO_FACTOR_ALGORITHM", case["algorithm"].as_str().unwrap()),
        ("TWO_FACTOR_DIGITS", &case["digits"].to_string()),
        ("TWO_FACTOR_PERIOD", &case["period"].to_string()),
    ])
}

#[laravel::test]
async fn codes_match_php() {
    let golden = common::golden("totp.json");
    for case in golden["codes"].as_array().unwrap() {
        let code = app_for(case)
            .scope(async || {
                let at = common::timestamp(case["at"].as_i64().unwrap());
                two_factor()
                    .await?
                    .current_code(case["secret"].as_str().unwrap(), Some(at))
                    .await
            })
            .await
            .unwrap();
        assert_eq!(code, case["code"].as_str().unwrap(), "{case}");
    }
}

#[laravel::test(app = common::create)]
async fn verification_matches_php(app: Application) -> Result<(), TwoFactorError> {
    let golden = common::golden("totp.json");
    for case in golden["verify"].as_array().unwrap() {
        app.travel_to(common::timestamp(case["now"].as_i64().unwrap()));
        let window = case["window"].as_u64().map(|window| u32::try_from(window).unwrap());
        // The RFC 6238 SHA-1 key, as the PHP fixture verified against.
        let secret = crypto_for_rust_laravel::codec::base32::encode(b"12345678901234567890");
        let matched = two_factor()
            .await?
            .verify(&secret, case["code"].as_str().unwrap(), window)
            .await?;
        assert_eq!(json!(matched), case["timestep"], "{case}");
    }
    Ok(())
}

#[laravel::test]
async fn provisioning_uris_match_php() {
    let golden = common::golden("totp.json");
    for case in golden["provisioning_uris"].as_array().unwrap() {
        let digits = case["digits"].to_string();
        let period = case["period"].to_string();
        let mut envs = vec![
            ("TWO_FACTOR_ALGORITHM", case["algorithm"].as_str().unwrap()),
            ("TWO_FACTOR_DIGITS", digits.as_str()),
            ("TWO_FACTOR_PERIOD", period.as_str()),
            ("APP_NAME", case["app_name"].as_str().unwrap()),
        ];
        if let Some(issuer) = case["config_issuer"].as_str() {
            envs.push(("TWO_FACTOR_ISSUER", issuer));
        }
        let uri = common::create_with(&envs)
            .scope(async || {
                two_factor()
                    .await?
                    .provisioning_uri(
                        case["secret"].as_str().unwrap(),
                        case["label"].as_str().unwrap(),
                        case["issuer"].as_str(),
                    )
                    .await
            })
            .await
            .unwrap();
        assert_eq!(uri, case["uri"].as_str().unwrap(), "{case}");
    }
}

#[laravel::test(app = common::create)]
async fn secret_lengths_match_php(app: Application) -> Result<(), TwoFactorError> {
    let _ = &app;
    let golden = common::golden("totp.json");
    for case in golden["secret_lengths"].as_array().unwrap() {
        let requested = usize::try_from(case["requested"].as_u64().unwrap()).unwrap();
        let secret = two_factor().await?.generate_secret(Some(requested)).await?;
        assert_eq!(json!(secret.len()), case["length"], "{case}");
        let decoded = crypto_for_rust_laravel::codec::base32::decode(&secret).unwrap();
        assert_eq!(json!(decoded.len()), case["decodes"], "{case}");
    }
    assert_eq!(two_factor().await?.generate_secret(None).await?.len(), 32);
    Ok(())
}

#[laravel::test]
async fn errors_match_php() {
    let golden = common::golden("totp.json");
    let app = common::create_with(&[("TWO_FACTOR_ISSUER", "Acme")]);
    for case in golden["errors"].as_array().unwrap() {
        let argument = &case["argument"];
        let actual = app
            .scope(async || {
                let api = two_factor().await.unwrap();
                let at = Some(common::timestamp(1_700_000_000));
                match case["call"].as_str().unwrap() {
                    "generate_secret" => outcome(
                        api.generate_secret(Some(usize::try_from(argument.as_u64().unwrap()).unwrap()))
                            .await,
                    ),
                    "verify_window" => outcome(
                        api.verify(
                            "JBSWY3DPEHPK3PXP",
                            "123456",
                            Some(u32::try_from(argument.as_u64().unwrap()).unwrap()),
                        )
                        .await,
                    ),
                    "current_code" => outcome(api.current_code(argument.as_str().unwrap(), at).await),
                    "provisioning_uri" => outcome(
                        api.provisioning_uri(argument.as_str().unwrap(), "jane@acme.io", None)
                            .await,
                    ),
                    other => panic!("unknown call {other}"),
                }
            })
            .await;
        assert_eq!(actual, case["outcome"], "{case}");
    }
}

#[laravel::test(app = common::create)]
async fn php_hashes_verify_here(app: Application) -> Result<(), TwoFactorError> {
    let _ = &app;
    let golden = common::golden("recovery-codes.json");
    for case in golden["hashes"].as_array().unwrap() {
        let hash = case["hash"].as_str().unwrap();
        assert!(
            laravel::hash::check(case["code"].as_str().unwrap(), hash).await,
            "{case}"
        );
        assert!(!laravel::hash::check("WRONG-00000", hash).await);
    }
    Ok(())
}

#[laravel::test(app = common::create)]
async fn hashed_rows_written_by_php_are_spent_here(app: Application) -> Result<(), TwoFactorError> {
    let _ = &app;
    let golden = common::golden("storage.json");
    assert_eq!(golden["app_key"], common::APP_KEY);
    let row = golden["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["storage"] == "hashed")
        .unwrap();
    let mut user = enabled_user_with_row(row).await;
    assert_eq!(
        user.two_factor_secret.as_ref().unwrap().as_str(),
        golden["secret"].as_str().unwrap()
    );
    assert_eq!(user.two_factor_recovery_codes_remaining()?, 3);

    let result = user
        .attempt_two_factor_code(golden["recovery_codes"][1].as_str().unwrap())
        .await?;
    assert_eq!(result, VerificationResult::via(TwoFactorMethod::RecoveryCode, 2));
    // The column PHP's `array` cast would write for the two hashes left: `/` escaped as `\/`.
    let mut hashes: Vec<String> = serde_json::from_str(row["two_factor_recovery_codes"].as_str().unwrap()).unwrap();
    hashes.remove(1);
    let expected = serde_json::to_string(&hashes).unwrap().replace('/', "\\/");
    assert_eq!(user.two_factor_recovery_codes.as_ref().unwrap().as_str(), expected);
    let fresh = common::User::find(user.id).await?.unwrap();
    assert_eq!(fresh.two_factor_recovery_codes.as_ref().unwrap().as_str(), expected);
    Ok(())
}

#[laravel::test(app = common::create_encrypted)]
async fn encrypted_rows_written_by_php_are_read_here(app: Application) -> Result<(), TwoFactorError> {
    let _ = &app;
    let golden = common::golden("storage.json");
    let row = golden["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["storage"] == "encrypted")
        .unwrap();
    let mut user = enabled_user_with_row(row).await;
    assert_eq!(
        user.two_factor_secret.as_ref().unwrap().as_str(),
        golden["secret"].as_str().unwrap()
    );
    assert_eq!(user.two_factor_recovery_codes_remaining()?, 3);

    let result = user.attempt_two_factor_code("klmnp24680").await?;
    assert_eq!(result, VerificationResult::via(TwoFactorMethod::RecoveryCode, 2));
    // What this side writes back, PHP's `encrypted:array` cast reads: the same JSON, encrypted.
    let json = laravel::crypt::decrypt_string(user.two_factor_recovery_codes.as_ref().unwrap().as_str()).unwrap();
    assert_eq!(json, r#"["ABCDE-12345","FGHJK-67890"]"#);
    Ok(())
}

/// A confirmed user whose two-factor columns hold `row`, byte for byte.
async fn enabled_user_with_row(row: &Value) -> common::User {
    let user = common::user("jane@acme.io").await;
    laravel::db::table("users")
        .filter(laravel::db::col("id").eq(user.id))
        .update(
            laravel::db::Values::new()
                .set("two_factor_secret", row["two_factor_secret"].as_str().unwrap())
                .set(
                    "two_factor_recovery_codes",
                    row["two_factor_recovery_codes"].as_str().unwrap(),
                )
                .set("two_factor_confirmed_at", common::timestamp(1_700_000_000)),
        )
        .await
        .unwrap();
    common::User::find(user.id).await.unwrap().unwrap()
}

#[laravel::test(app = common::create)]
fn the_json_of_every_result_matches_php() {
    let golden = common::golden("wire.json");
    let methods: Vec<&str> = TwoFactorMethod::ALL.iter().map(|method| method.as_str()).collect();
    assert_eq!(json!(methods), golden["methods"]);
    assert_eq!(json!(TwoFactorMethod::ALL), golden["methods"]);

    let results = [
        VerificationResult::via(TwoFactorMethod::Totp, 7),
        VerificationResult::via(TwoFactorMethod::RecoveryCode, 0),
        VerificationResult::failed(3),
        VerificationResult::replayed(5),
    ];
    assert_eq!(json!(results), golden["verification_results"]);

    let statuses = [
        TwoFactorStatus {
            enabled: true,
            pending: false,
            recovery_codes_remaining: 8,
            confirmed_at: Some(common::timestamp(1_700_000_000)),
        },
        TwoFactorStatus {
            enabled: false,
            pending: true,
            recovery_codes_remaining: 8,
            confirmed_at: None,
        },
        TwoFactorStatus {
            enabled: false,
            pending: false,
            recovery_codes_remaining: 0,
            confirmed_at: None,
        },
    ];
    assert_eq!(json!(statuses), golden["statuses"]);

    let setup = &golden["setup"];
    let ours = TwoFactorSetup {
        secret: setup["secret"].as_str().unwrap().to_owned(),
        provisioning_uri: setup["provisioningUri"].as_str().unwrap().to_owned(),
        recovery_codes: serde_json::from_value(setup["recoveryCodes"].clone()).unwrap(),
        issuer: setup["issuer"].as_str().unwrap().to_owned(),
    };
    assert_eq!(
        serde_json::to_string(&ours).unwrap(),
        serde_json::to_string(setup).unwrap()
    );
    testing_for_rust_laravel::json::assert_no_class_names(&json!([results, statuses, ours]));
}

#[test]
fn the_messages_match_php() {
    use two_factor_for_rust_laravel::InvalidConfig;

    let golden = common::golden("wire.json");
    let errors = [
        TwoFactorError::InvalidCode,
        TwoFactorError::AlreadyEnabled,
        TwoFactorError::NotPending,
        TwoFactorError::NotPendingAlreadyEnabled,
        TwoFactorError::RateLimited {
            seconds_until_available: 42,
        },
        TwoFactorError::RateLimited {
            seconds_until_available: 1,
        },
        InvalidConfig::Window(3).into(),
        InvalidConfig::SecretLength(15).into(),
        InvalidConfig::SecretLengthTooLong {
            value: 4097,
            maximum: 4096,
        }
        .into(),
        InvalidConfig::CacheTtl { value: 60, minimum: 90 }.into(),
    ];
    let actual: Vec<Value> = errors
        .iter()
        .map(|error| json!({ "error": error.kind(), "message": error.to_string() }))
        .collect();
    assert_eq!(json!(actual), golden["messages"]);
}

#[laravel::test(app = common::create)]
async fn the_fake_hands_out_phps_canned_values(app: Application) -> Result<(), TwoFactorError> {
    let _ = &app;
    let golden = &common::golden("wire.json")["fake"];
    let fake = two_factor_for_rust_laravel::TwoFactorFake::new();
    assert_eq!(fake.generate_secret(None).await?, golden["secret"].as_str().unwrap());
    assert_eq!(
        fake.generate_secret(Some(20)).await?,
        golden["secret_20"].as_str().unwrap()
    );
    assert_eq!(
        fake.generate_secret(Some(40)).await?,
        golden["secret_40"].as_str().unwrap()
    );
    assert_eq!(
        json!(fake.generate_recovery_codes(Some(3)).await?),
        golden["recovery_codes"]
    );
    assert_eq!(
        json!(fake.generate_recovery_codes(None).await?),
        golden["recovery_codes_default"]
    );
    assert_eq!(
        fake.current_code("ANY", None).await?,
        golden["current_code"].as_str().unwrap()
    );
    // PHP builds the URIs from the canned 16-character secret, not the configured length.
    let secret = "FAKESECRET234567";
    assert_eq!(
        fake.provisioning_uri(secret, "jane@acme.io", None).await?,
        golden["uri"].as_str().unwrap()
    );
    assert_eq!(
        fake.provisioning_uri(secret, "jane+1@acme.io", Some("Acme Corp"))
            .await?,
        golden["uri_with_issuer"].as_str().unwrap()
    );
    Ok(())
}

#[laravel::test(app = create_contract_table)]
async fn the_schema_matches_php(app: Application) -> laravel::Result<()> {
    let _ = &app;
    if !common::on_sqlite() {
        return Ok(());
    }
    testing_for_rust_laravel::schema::assert_matches_golden(
        common::DIR,
        "contract/schema.sqlite.json",
        &["contract_users"],
    )
    .await
}

fn create_contract_table() -> Application {
    common::create_with(&[("TWO_FACTOR_TABLE", "contract_users")])
}
