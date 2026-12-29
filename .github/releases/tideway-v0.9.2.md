# Tideway 0.9.2

## Release

- Version: 0.9.2 (`tideway`), released with `tideway-cli` 0.9.2. `tideway-macros` stays 0.1.0.
- Date: 2026-12-29
- Release owner: Jord

## Summary

Tideway 0.9.2 adds backwards-compatible, granular Cargo features (#32) so downstream consumers
(such as PostgreSQL-only SaaS APIs) can opt out of `aws-lc-sys`, bundled SQLite
(`libsqlite3-sys`), `sea-orm-migration`'s CLI (`clap`/`sea-orm-cli`), and vendored Swagger UI
assets to cut cold compile time and memory usage. It is a drop-in update for `^0.9` apps:
`cargo semver-checks` against 0.9.1 finds no breaking API changes, so `cargo update -p tideway`
picks it up. Apps on 0.8 still need the
[0.9.0 upgrade](https://github.com/jordcodes/tideway-rs/blob/main/docs/upgrading.md#08x-to-090-breaking-changes);
set `tideway = "0.9.2"`.

## Highlights

- **Selectable JWT crypto backend.** Added weak `jwt-aws-lc-rs` and `jwt-rust-crypto` features
  plus backend-neutral `auth-core` and `*-core` auth sub-features (existing `auth*` features keep
  `jwt-aws-lc-rs`). Raised `jsonwebtoken` minimum to `10.3`, added unification-safe provider
  initialization preserving caller-installed `CryptoProvider::install_default()`, and enforced
  RFC 7518 §3.3 2048–8192-bit RSA bounds across PEM, X.509 certificate, and JWKS paths.
- **PostgreSQL / SQLite driver split.** Added `database-core`, `database-postgres`,
  `database-sqlite` (forwarding SQL drivers to `sea-orm`, `sea-orm-migration`, and optional
  `sqlx`), and driver-neutral `*-seaorm-core` store features (existing `database` and `*-seaorm`
  features retain both drivers). Guarded disabled drivers before connecting across
  `DatabaseConnection`, `TestDb`, and container helpers, and hardened `redact_database_url` to
  strip query-parameter credentials and unparseable URLs.
- **Dropped `sea-orm-migration/cli`.** Set `default-features = false` on `sea-orm-migration` to
  remove `clap` and `sea-orm-cli` from every build (including `default`).
- **Granular OpenAPI.** Split `openapi-core` (`utoipa` + `utoipa-axum`) and `openapi-swagger-ui`
  (vendored Swagger UI assets), keeping `openapi` backwards-compatible.

## DX Metrics

### DX Gate Status

- [x] quickstart parity (`bash scripts/check_quickstart_parity.sh`)
- [x] docs drift (`bash scripts/check_docs_drift.sh`)
- [x] scaffold idempotency (`cargo test -p tideway-cli --test plan_mode_mutating_commands_test` and `cargo test -p tideway-cli --test resource_command_test`)
- [x] golden path integration tests (`cargo test -p tideway-cli --test dx_golden_path_test`)
- [x] downstream upgrade contract (`bash scripts/check_downstream_upgrade.sh`)

Also passing: `scripts/verify.sh` (`cargo test -p tideway` with default and all features,
`tideway-macros`, feature-gate checks, public API surface check, and `tideway-cli` suite),
`cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo audit`,
`cargo semver-checks` against `tideway-v0.9.1` (202/202 checks passing across all non-`storage`
features; `storage` is unchanged from 0.9.1 and latest `object_store` 0.14.3 requires rustc 1.95),
and `cargo publish --dry-run` for both `tideway` and `tideway-cli`.

### Metrics Snapshot

- Metrics snapshot file: `docs/dx_metrics_snapshot.md`
- Latest `tideway-dx-benchmark` workflow run/artifact: not re-run for this release
- Time to `GET /health` from clean machine (p50/p95): unchanged from snapshot (27.33s / 30.61s)
- Time to scaffold DB resource and run tests (p50/p95): unchanged from snapshot (5.60s / 5.72s)
- Idempotency pass rate for mutating CLI commands: 100% (scaffold idempotency gate passing)
- Number of onboarding docs that show non-canonical flows: 0
- Number of user-reported "which command should I use" issues: not queried
- DX gate summary copied into changelog entry: no

## Migration Notes

- Breaking changes: none.
- Deprecated or legacy paths touched: none.
- Command surface rationale / roadmap issue: none; no commands changed.
- Upgrade steps: `cargo update -p tideway`. Opt-in trimmed Postgres + pure-Rust JWT configuration
  is documented in `docs/upgrading.md#091-to-092-optional-feature-trims`.
- `docs/upgrading.md` updated for downstream changes: yes.
- Policy reference: `docs/deprecation_policy.md`

## Links

- Changelog entry: `CHANGELOG.md` `[0.9.2] - 2026-12-29`
- Related PRs: #32
- Previous release: `tideway-v0.9.1`
