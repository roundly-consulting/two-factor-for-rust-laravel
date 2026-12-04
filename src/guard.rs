//! Replay protection: where the last used timestep is kept, so a code can't be used twice within
//! its window. Bound in the container as `dyn ReplayGuard` by `TWO_FACTOR_REPLAY_GUARD`; a host
//! can swap in its own.

use std::sync::Arc;
use std::time::Duration;

use laravel::cache::Repository;
use package_toolkit_for_rust_laravel::async_trait;

use crate::account::TwoFactorAccount;
use crate::config::{ReplayGuardMode, TwoFactorConfig};
use crate::error::TwoFactorError;

/// Records the last timestep a user's code was accepted for.
#[async_trait]
pub trait ReplayGuard: Send + Sync {
    /// The last claimed timestep, if any.
    async fn latest_timestep(&self, user: &dyn TwoFactorAccount) -> Result<Option<i64>, TwoFactorError>;

    /// Claims `timestep` atomically: `true` when it was newer than the last one and is now
    /// recorded, `false` for a replay.
    async fn claim(&self, user: &mut dyn TwoFactorAccount, timestep: i64) -> Result<bool, TwoFactorError>;
}

/// The guard `config` selects.
pub(crate) fn for_config(config: &TwoFactorConfig) -> Arc<dyn ReplayGuard> {
    match config.replay_guard {
        ReplayGuardMode::Column => Arc::new(ColumnReplayGuard),
        ReplayGuardMode::Cache => Arc::new(CacheReplayGuard {
            store: config
                .cache_store
                .as_deref()
                .map(crate::totp::php_trim)
                .filter(|store| !store.is_empty())
                .map(str::to_owned),
            ttl: config.cache_ttl.get().unsigned_abs(),
        }),
        ReplayGuardMode::None => Arc::new(NullReplayGuard),
    }
}

/// Keeps the last used timestep in a column on the user row, claimed with one conditional
/// update, so of two concurrent submissions of the same code exactly one wins.
#[derive(Debug, Clone, Copy, Default)]
pub struct ColumnReplayGuard;

#[async_trait]
impl ReplayGuard for ColumnReplayGuard {
    async fn latest_timestep(&self, user: &dyn TwoFactorAccount) -> Result<Option<i64>, TwoFactorError> {
        Ok(user.two_factor_state().last_used_timestep)
    }

    async fn claim(&self, user: &mut dyn TwoFactorAccount, timestep: i64) -> Result<bool, TwoFactorError> {
        user.claim_two_factor_timestep(timestep).await
    }
}

/// Keeps the last used timestep in the cache, keyed by morph name and key, claimed under a cache
/// lock. A cache flush drops it and briefly reopens the replay window; use the column guard
/// where that is unacceptable.
#[derive(Debug, Clone, Default)]
pub struct CacheReplayGuard {
    store: Option<String>,
    ttl: u64,
}

impl CacheReplayGuard {
    /// A guard on `store` (`None` is the default store) keeping each timestep `ttl` seconds.
    pub fn new(store: Option<String>, ttl: u64) -> Self {
        Self { store, ttl }
    }

    fn repository(&self) -> Result<Repository, TwoFactorError> {
        Ok(match &self.store {
            Some(name) => laravel::cache::store(name)?,
            None => laravel::cache::manager().default_store()?,
        })
    }

    fn key(user: &dyn TwoFactorAccount) -> String {
        let reference = user.two_factor_reference();
        format!("two-factor:last:{}:{}", reference.kind, reference.id)
    }
}

#[async_trait]
impl ReplayGuard for CacheReplayGuard {
    async fn latest_timestep(&self, user: &dyn TwoFactorAccount) -> Result<Option<i64>, TwoFactorError> {
        Ok(self.repository()?.get::<i64>(&Self::key(user)).await?)
    }

    async fn claim(&self, user: &mut dyn TwoFactorAccount, timestep: i64) -> Result<bool, TwoFactorError> {
        let repository = self.repository()?;
        let key = Self::key(user);
        let ttl = Duration::from_secs(self.ttl);
        let lock = repository.lock(&format!("two-factor:lock:{key}"), Duration::from_secs(5));
        Ok(lock
            .block(Duration::from_secs(5))
            .get(|| async {
                let latest = repository.get::<i64>(&key).await?;
                if latest.is_some_and(|latest| timestep <= latest) {
                    return Ok(false);
                }
                repository.put(&key, timestep, ttl).await?;
                Ok(true)
            })
            .await?)
    }
}

/// No replay protection: every claim succeeds and nothing is recorded.
#[derive(Debug, Clone, Copy, Default)]
pub struct NullReplayGuard;

#[async_trait]
impl ReplayGuard for NullReplayGuard {
    async fn latest_timestep(&self, _user: &dyn TwoFactorAccount) -> Result<Option<i64>, TwoFactorError> {
        Ok(None)
    }

    async fn claim(&self, _user: &mut dyn TwoFactorAccount, _timestep: i64) -> Result<bool, TwoFactorError> {
        Ok(true)
    }
}
