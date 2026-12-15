//! Recovery codes: generation, the stored column format, normalisation and single-use matching.
//!
//! In encrypted storage the column holds the plaintext codes, encrypted with the application key,
//! matched in constant time. In hashed storage it holds one bcrypt hash per code. Either way the
//! typed code is normalised first, so case, stray whitespace and the dash never cost an attempt.

use std::fmt::Write as _;

use crypto_for_rust_laravel::hash::constant_time_equals;
use crypto_for_rust_laravel::random;
use serde_json::Value;

use crate::account::StoredRecoveryCodes;
use crate::config::RecoveryCodeStorage;
use crate::error::TwoFactorError;

/// The code alphabet: no `O`, so a code read aloud or typed from paper is unambiguous.
pub(crate) const ALPHABET: &str = "ABCDEFGHIJKLMNPQRSTUVWXYZ0123456789";

/// Characters per segment; a code is two segments joined by a dash.
const SEGMENT: usize = 5;

/// `count` fresh codes, `XXXXX-XXXXX`, drawn uniformly from [`ALPHABET`].
pub(crate) fn generate(count: usize) -> Result<Vec<String>, TwoFactorError> {
    (0..count)
        .map(|_| {
            let first = random::from_alphabet(ALPHABET, SEGMENT).map_err(TwoFactorError::from_crypto)?;
            let second = random::from_alphabet(ALPHABET, SEGMENT).map_err(TwoFactorError::from_crypto)?;
            Ok(format!("{first}-{second}"))
        })
        .collect()
}

/// The stored column for fresh `codes`: hashed (bcrypt each, then PHP's `json_encode`) or
/// encrypted (PHP's `json_encode`, then the application's encrypter).
pub(crate) async fn for_storage(
    codes: &[String],
    storage: RecoveryCodeStorage,
) -> Result<StoredRecoveryCodes, TwoFactorError> {
    match storage {
        RecoveryCodeStorage::Hashed => {
            let mut hashes = Vec::with_capacity(codes.len());
            for code in codes {
                hashes.push(laravel::hash::make(code).await?.into_string());
            }
            encode(&hashes, storage)
        }
        RecoveryCodeStorage::Encrypted => encode(codes, storage),
    }
}

/// The stored column for a list already in its stored form (hashes, or plaintext codes), as
/// the PHP twin's `array` / `encrypted:array` casts write it.
pub(crate) fn encode(list: &[String], storage: RecoveryCodeStorage) -> Result<StoredRecoveryCodes, TwoFactorError> {
    let json = php_json_encode(list);
    Ok(StoredRecoveryCodes::new(match storage {
        RecoveryCodeStorage::Hashed => json,
        RecoveryCodeStorage::Encrypted => laravel::crypt::encrypt_string(&json)?,
    }))
}

/// The stored list a column holds: hashes or plaintext codes, by `storage`. A JSON object reads
/// as its values, as PHP's `array` cast decodes it; NULL and any other value read as no codes (PHP's cast returns a non-array, read as `[]`); an
/// encrypted column that doesn't decrypt fails, as PHP's `encrypted:array` cast does.
pub(crate) fn decode(
    stored: Option<&StoredRecoveryCodes>,
    storage: RecoveryCodeStorage,
) -> Result<Vec<String>, TwoFactorError> {
    let Some(stored) = stored else {
        return Ok(Vec::new());
    };
    let json = match storage {
        RecoveryCodeStorage::Hashed => stored.as_str().to_owned(),
        RecoveryCodeStorage::Encrypted => {
            laravel::crypt::decrypt_string(stored.as_str()).map_err(|_| TwoFactorError::UnreadableRecoveryCodes)?
        }
    };
    // PHP's `array` cast decodes an object as an array too; the codes are its values, in order.
    let items = match serde_json::from_str::<Value>(&json) {
        Ok(Value::Array(items)) => items,
        Ok(Value::Object(object)) => object.into_iter().map(|(_, value)| value).collect(),
        _ => return Ok(Vec::new()),
    };
    Ok(items.iter().map(php_strval).collect())
}

/// How many codes a column holds, in the configured storage.
pub(crate) fn count(stored: Option<&StoredRecoveryCodes>) -> Result<usize, TwoFactorError> {
    Ok(decode(stored, crate::config::TwoFactorConfig::current().recovery_codes_storage)?.len())
}

/// The stored entry `candidate` matches, or `None`. In hashed storage this is one bcrypt check per
/// entry, so run it outside any row lock and re-confirm the entry under the lock with
/// [`without`].
pub(crate) async fn matching(stored: &[String], candidate: &str, storage: RecoveryCodeStorage) -> Option<String> {
    let candidate = normalize(candidate);
    for entry in stored {
        let matches = match storage {
            // Hashed codes were hashed from their canonical form at generation.
            RecoveryCodeStorage::Hashed => laravel::hash::check(&candidate, entry).await,
            // Plaintext is normalised too, so an imported code of this shape stored in lowercase
            // still matches.
            RecoveryCodeStorage::Encrypted => constant_time_equals(normalize(entry), &candidate),
        };
        if matches {
            return Some(entry.clone());
        }
    }
    None
}

/// `stored` without one occurrence of `entry` (compared by identity, no hashing), or `None` when
/// the entry is no longer there (spent or replaced since it matched).
pub(crate) fn without(stored: &[String], entry: &str) -> Option<Vec<String>> {
    let index = stored.iter().position(|candidate| candidate == entry)?;
    let mut remaining = stored.to_vec();
    remaining.remove(index);
    Some(remaining)
}

/// The form a code is compared in. A code of this package's shape (ten alphanumerics, split by
/// a dash and/or spaces or not) becomes the canonical `XXXXX-XXXXX`, upper-cased, with a typed
/// letter `O` (never issued) read as the zero it was mistaken for. Anything else (an imported
/// code of another shape) is only trimmed.
pub(crate) fn normalize(code: &str) -> String {
    let trimmed = crate::totp::php_trim(code);
    let compact: String = trimmed
        .chars()
        .filter(|character| *character != '-' && *character != ' ')
        .map(|character| character.to_ascii_uppercase())
        .collect();
    if compact.len() != SEGMENT * 2 || !compact.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return trimmed.to_owned();
    }
    let compact = compact.replace('O', "0");
    format!("{}-{}", &compact[..SEGMENT], &compact[SEGMENT..])
}

/// PHP's `strval()` of a decoded JSON list item.
fn php_strval(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(true) => "1".to_owned(),
        Value::Null | Value::Bool(false) => String::new(),
        other => other.to_string(),
    }
}

/// PHP's `json_encode` of a list of strings with no flags: `/` escaped, non-ASCII as `\uXXXX`
/// (UTF-16), so the column holds the bytes the PHP twin's cast writes.
pub(crate) fn php_json_encode(items: &[String]) -> String {
    let mut out = String::from("[");
    for (index, item) in items.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        out.push('"');
        for character in item.chars() {
            match character {
                '"' => out.push_str("\\\""),
                '\\' => out.push_str("\\\\"),
                '/' => out.push_str("\\/"),
                '\u{08}' => out.push_str("\\b"),
                '\u{0C}' => out.push_str("\\f"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                ' '..='~' => out.push(character),
                other => {
                    let mut units = [0u16; 2];
                    for unit in other.encode_utf16(&mut units) {
                        let _ = write!(out, "\\u{unit:04x}");
                    }
                }
            }
        }
        out.push('"');
    }
    out.push(']');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn golden() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/goldens/contract/recovery-codes.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    fn strings(value: &Value) -> Vec<String> {
        value
            .as_array()
            .unwrap()
            .iter()
            .map(|item| item.as_str().unwrap().to_owned())
            .collect()
    }

    #[test]
    fn normalisation_matches_php() {
        let golden = golden();
        assert_eq!(golden["alphabet"], ALPHABET);
        for case in golden["normalize"].as_array().unwrap() {
            let typed = case["typed"].as_str().unwrap();
            assert_eq!(normalize(typed), case["normalized"].as_str().unwrap(), "{typed:?}");
        }
    }

    #[tokio::test]
    async fn matching_and_spending_match_php_in_encrypted_storage() {
        let golden = golden();
        let stored = strings(&golden["stored"]);
        for case in golden["matches"].as_array().unwrap() {
            let typed = case["typed"].as_str().unwrap();
            let matched = matching(&stored, typed, RecoveryCodeStorage::Encrypted).await;
            assert_eq!(matched.as_deref(), case["matched"].as_str(), "{typed:?}");
            let remaining = matched.and_then(|entry| without(&stored, &entry));
            let expected = (!case["remaining"].is_null()).then(|| strings(&case["remaining"]));
            assert_eq!(remaining, expected, "{typed:?}");
        }
    }

    #[test]
    fn the_hashed_column_is_php_json_encode() {
        let golden = golden();
        let column = &golden["json_column"];
        assert_eq!(
            php_json_encode(&strings(&column["list"])),
            column["stored"].as_str().unwrap()
        );
        assert_eq!(php_json_encode(&[]), "[]");
    }

    #[test]
    fn decoded_items_read_like_php_strval() {
        let stored = StoredRecoveryCodes::new(r#"["A", 7, true, false, null, 1.5]"#);
        assert_eq!(
            decode(Some(&stored), RecoveryCodeStorage::Hashed).unwrap(),
            ["A", "7", "1", "", "", "1.5"]
        );
        // PHP's `array` cast reads an object as an array: its values, in order.
        let object = StoredRecoveryCodes::new(r#"{"0": "AAAAA-BBBBB", "2": "CCCCC-DDDDD"}"#);
        assert_eq!(
            decode(Some(&object), RecoveryCodeStorage::Hashed).unwrap(),
            ["AAAAA-BBBBB", "CCCCC-DDDDD"]
        );
        let scalar = StoredRecoveryCodes::new(r#""AAAAA-BBBBB""#);
        assert_eq!(
            decode(Some(&scalar), RecoveryCodeStorage::Hashed).unwrap(),
            Vec::<String>::new()
        );
        assert_eq!(
            decode(None, RecoveryCodeStorage::Encrypted).unwrap(),
            Vec::<String>::new()
        );
    }

    #[test]
    fn codes_keep_the_shape_and_alphabet() {
        let codes = generate(200).unwrap();
        assert_eq!(codes.len(), 200);
        let mut seen = std::collections::BTreeSet::new();
        for code in &codes {
            assert_eq!(code.len(), 11);
            assert_eq!(&code[5..6], "-");
            for character in code.chars().filter(|character| *character != '-') {
                assert!(ALPHABET.contains(character), "{code}");
                seen.insert(character);
            }
        }
        assert!(!seen.contains(&'O'));
        // 2000 draws over 35 characters: every one appears.
        assert_eq!(seen.len(), 35);
        assert_eq!(generate(0).unwrap(), Vec::<String>::new());
    }

    #[test]
    fn without_removes_one_occurrence() {
        let stored = vec!["A".to_owned(), "B".to_owned(), "A".to_owned()];
        assert_eq!(without(&stored, "A"), Some(vec!["B".to_owned(), "A".to_owned()]));
        assert_eq!(without(&stored, "C"), None);
    }
}
