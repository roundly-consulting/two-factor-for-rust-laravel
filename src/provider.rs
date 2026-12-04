//! The service provider: config, the API, the replay guard and the migration.

use std::sync::Arc;

use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;

use crate::config::TwoFactorConfig;
use crate::error::TwoFactorError;
use crate::guard::{self, ReplayGuard};
use crate::{TwoFactorApi, TwoFactorManager};

laravel::db::migrations!(fn migrations = "database/migrations");

/// Registers the package: its config, the [`TwoFactorApi`], the configured
/// [`ReplayGuard`] and the migration adding the two-factor columns. The settings are checked at
/// boot, so a cache guard whose TTL a code could outlive stops the boot.
#[derive(Debug, Clone, Copy, Default)]
pub struct TwoFactorServiceProvider;

impl ServiceProvider for TwoFactorServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        package_toolkit_for_rust_laravel::configure(config, env);
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.errors().dont_report::<TwoFactorError>();
        app.instance_as(Arc::new(TwoFactorManager) as Arc<dyn TwoFactorApi>);
        let config = app.config().section::<TwoFactorConfig>().clone();
        app.instance_as(guard::for_config(&config) as Arc<dyn ReplayGuard>);
        if config.run_migrations {
            app.migrations().add(migrations());
        }
    }

    // The trait's method is async; checking the settings needs no await.
    #[allow(clippy::unused_async_trait_impl)]
    async fn boot(&self, app: &Container) -> laravel::Result<()> {
        app.config().section::<TwoFactorConfig>().validate()?;
        Ok(())
    }
}
