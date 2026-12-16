<!-- roundly-hero:start -->
<p align="center">
  <a href="https://roundly-consulting.com/open-source/docs/two-factor-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=two-factor-for-rust-laravel">
    <img src="https://raw.githubusercontent.com/roundly-consulting/two-factor-for-rust-laravel/main/art/hero.png" alt="Two-Factor Authentication for Rust Laravel — Roundly open source" width="100%">
  </a>
</p>
<!-- roundly-hero:end -->

<!-- roundly-badges:start -->
<p align="center">
  <a href="https://crates.io/crates/two-factor-for-rust-laravel"><img src="https://img.shields.io/crates/v/two-factor-for-rust-laravel?style=flat-square&label=release" alt="Latest release"></a>
  <a href="https://docs.rs/two-factor-for-rust-laravel"><img src="https://img.shields.io/docsrs/two-factor-for-rust-laravel?style=flat-square&label=docs.rs" alt="docs.rs"></a>
  <a href="https://github.com/roundly-consulting/two-factor-for-rust-laravel/actions/workflows/run-tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/two-factor-for-rust-laravel/run-tests.yml?branch=main&style=flat-square&label=tests" alt="Tests"></a>
  <a href="https://github.com/roundly-consulting/two-factor-for-rust-laravel/actions/workflows/lint.yml"><img src="https://img.shields.io/github/actions/workflow/status/roundly-consulting/two-factor-for-rust-laravel/lint.yml?branch=main&style=flat-square&label=lint" alt="Lint"></a>
  <a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/donate-support%20our%20open%20source-F24E29?style=flat-square&logo=stripe&logoColor=white" alt="Donate"></a>
  <a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/patreon-become%20a%20patron-F96854?style=flat-square&logo=patreon&logoColor=white" alt="Patreon"></a>
  <a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=two-factor-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=flat-square&logo=bitcoin&logoColor=white" alt="Crypto"></a>
</p>
<!-- roundly-badges:end -->

# Two Factor for Rust Laravel

Native RFC 6238 TOTP two-factor authentication for Laravel Rust: encrypted secrets, single-use
recovery codes, replay protection and a per-user brute-force limiter. The twin of
`two-factor-for-laravel`, sharing its columns, stored formats and JSON.

## Installation

Requires Rust 1.99 and Laravel Rust 0.3.

```bash
cargo add two-factor-for-rust-laravel
```

The crate's `sqlite`, `postgres` and `mysql` features are for its standalone builds, tests and
docs.rs only: your app's own `laravel-rust` driver feature (`database-postgres`, `database-mysql` or
`database-sqlite`) completes the build. `ModelRef` and `async_trait` (for your own `ReplayGuard`)
are re-exported at the crate root.

## Usage

Register the provider (its migration adds the two-factor columns to `users`) and opt the user
model in:

```rust
use two_factor_for_rust_laravel::{
    HasTwoFactorAuthentication, SoftDeletable, TwoFactorServiceProvider, two_factor_columns,
};

Application::configure().with_providers(|providers| {
    providers.add(TwoFactorServiceProvider);
});

impl HasTwoFactorAuthentication for User {
    two_factor_columns!();
}
impl SoftDeletable for User {} // or `const DELETED_AT: Option<&'static str> = Some("deleted_at");`
```

Enrol, confirm and challenge:

```rust
// Show `setup.provisioning_uri` as a QR code and the recovery codes once.
let setup = user.start_two_factor_enrolment(None, None).await?;

// Confirm with the first code from the authenticator app.
user.confirm_two_factor(&code).await?;

// At login: a TOTP code or a single-use recovery code.
let result = user.attempt_two_factor_code(&typed).await?;
result.method;                   // Some(TwoFactorMethod::RecoveryCode)
result.remaining_recovery_codes; // 7

// The same API, through the helper.
two_factor().await?.for_user(&mut user).status().await?.enabled; // true
```

<!-- roundly-docs:start -->
## Documentation

The full documentation (configuration, every feature and its API, and testing) lives on our
website: **[roundly-consulting.com/open-source/docs/two-factor-for-rust-laravel](https://roundly-consulting.com/open-source/docs/two-factor-for-rust-laravel?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=two-factor-for-rust-laravel)**

Release notes are in [CHANGELOG.md](CHANGELOG.md). To contribute, see the
[contributing guide](https://github.com/roundly-consulting/.github/blob/main/CONTRIBUTING.md).
<!-- roundly-docs:end -->

<!-- roundly-support:start -->
## Support our work

This crate is free and open source, built and maintained by
[Roundly Consulting](https://roundly-consulting.com/open-source?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=two-factor-for-rust-laravel).
If it saves you time, please consider supporting our open-source work — a one-time donation, a
monthly pledge on Patreon or a crypto donation helps fund maintenance, new features and new
packages.

<a href="https://donate.stripe.com/dRmeVe8FX5PF1Qd9pXcEw00"><img src="https://img.shields.io/badge/Donate-Support%20Roundly%20open%20source-F24E29?style=for-the-badge&logo=stripe&logoColor=white" alt="Donate to Roundly open source"></a>
<a href="https://www.patreon.com/cw/roundly"><img src="https://img.shields.io/badge/Patreon-Become%20a%20patron-F96854?style=for-the-badge&logo=patreon&logoColor=white" alt="Become a patron on Patreon"></a>
<a href="https://roundly-consulting.com/support-us?utm_source=github&utm_medium=readme&utm_campaign=open-source&utm_content=two-factor-for-rust-laravel#crypto"><img src="https://img.shields.io/badge/Crypto-BTC%20%C2%B7%20ETH%20%C2%B7%20BNB%20%C2%B7%20SOL-F7931A?style=for-the-badge&logo=bitcoin&logoColor=white" alt="Donate crypto: BTC, ETH, BNB or SOL"></a>
<!-- roundly-support:end -->

## License

The MIT License (MIT). See [LICENSE.md](LICENSE.md).
