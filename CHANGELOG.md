# Changelog

All notable changes to `two-factor-for-rust-laravel` are documented in this file. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## 0.2.0 - 2026-12-17

### Changed

- Builds on Laravel Rust 0.4 (`laravel-rust = "0.4"`), with `package-toolkit-for-rust-laravel` 0.2 and
  `crypto-for-rust-laravel` 0.2 (now on `aws-lc-rs`). No API or wire change.

## 0.1.0 - 2026-12-16

### Changed

- Builds on Laravel Rust 0.3 (`laravel-rust = "0.3"`); migrations and the `schema` helpers take
  0.3's `Transaction`.
- `HasTwoFactorAuthentication` requires the toolkit's shared `SoftDeletable` (re-exported at the
  crate root): add `impl SoftDeletable for User {}`, or name its `DELETED_AT` column. The fresh
  re-reads (recovery-code spend, enrolment confirm, the fake) and the column replay guard's claim
  skip a trashed row, as PHP's `newQuery()` does under `SoftDeletes`, so a trashed user fails
  closed instead of passing a challenge.

### Fixed

- The default label reads the `email` column through the model's metadata, so an email kept out of its JSON still labels the account (PHP's `getAttribute()` ignores `$hidden`).
- `confirmed_at` is stored in whole seconds, as PHP's `datetime` cast stores it.
- A recovery-code column holding a JSON object reads as its values, as PHP's `array` cast does, instead of as no codes.
- A user read from a non-default connection (`User::query().connection(..)`) keeps its two-factor re-reads, locks, replay claims and recovery-code writes on that connection.
- The fake's `generate_secret(None)` and `generate_recovery_codes(None)` follow
  `TWO_FACTOR_SECRET_LENGTH` and `TWO_FACTOR_RECOVERY_CODES_COUNT` (were 16 and 8), as the PHP twin
  now does.
- `two_factor()` returns an error outside an application instead of panicking;
  `TwoFactorConfig::current()` gives the defaults there.
- 500-class `TwoFactorError`s are reported again (the provider no longer calls `dont_report`).
- A huge `TWO_FACTOR_ATTEMPTS_DECAY` saturates the lockout timer instead of overflowing.

### Added

- `ModelRef`, `RefKey` and `async_trait` re-exported at the crate root.
- RFC 6238 TOTP enrolment, confirmation and login challenges for any host model
  (`HasTwoFactorAuthentication`, `two_factor_columns!`), with the PHP twin's columns, stored
  formats, codes and JSON.
- Encrypted secrets; single-use recovery codes, hashed (bcrypt) or encrypted at rest.
- Replay protection with the column, cache or null guard, and a per-user fixed-window
  brute-force limiter.
- The `two_factor()` helper, `TwoFactorManager`, the five actions and `TwoFactorFake`.
- The nine events, `TwoFactorError` with the PHP messages and HTTP statuses, and the
  `schema` helpers for further account tables.

