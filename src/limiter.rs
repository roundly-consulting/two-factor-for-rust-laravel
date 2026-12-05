//! The per-user brute-force limiter: Laravel's fixed-window `RateLimiter` (`hit`, `availableIn`,
//! `clear`) on the default cache store, rebuilt because Laravel Rust's own limiter is GCRA and
//! would lock at different moments than the PHP twin.

use std::time::Duration;

use laravel::cache::Repository;

use crate::account::TwoFactorAccount;
use crate::data::AttemptLimit;
use crate::error::TwoFactorError;

/// The limiter key of a user: `two-factor:<morph>:<key>`.
pub(crate) fn key(user: &dyn TwoFactorAccount) -> String {
    let reference = user.two_factor_reference();
    format!("two-factor:{}:{}", reference.kind, reference.id)
}

fn store() -> Result<Repository, TwoFactorError> {
    Ok(laravel::cache::manager().default_store()?)
}

fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

/// Counts one attempt (PHP `RateLimiter::hit`) and returns the hits in the window.
pub(crate) async fn hit(key: &str, limit: AttemptLimit) -> Result<i64, TwoFactorError> {
    let store = store()?;
    let decay = Duration::from_secs(limit.decay.unsigned_abs());
    store
        .add(&format!("{key}:timer"), now().saturating_add(limit.decay), decay)
        .await?;
    let added = store.add(key, 0, decay).await?;
    let hits = store.increment(key, 1).await?.unwrap_or(1);
    if !added && hits == 1 {
        store.put(key, 1, decay).await?;
    }
    Ok(hits)
}

/// Seconds until the window resets (PHP `RateLimiter::availableIn`).
pub(crate) async fn available_in(key: &str) -> Result<u64, TwoFactorError> {
    let timer = store()?.get::<i64>(&format!("{key}:timer")).await?.unwrap_or(0);
    Ok((timer - now()).max(0).unsigned_abs())
}

/// Resets the window (PHP `RateLimiter::clear`).
pub(crate) async fn clear(key: &str) -> Result<(), TwoFactorError> {
    let store = store()?;
    store.forget(key).await?;
    store.forget(&format!("{key}:timer")).await?;
    Ok(())
}
