# Tideway CLI 0.9.2

## Release

- Version: 0.9.2 (`tideway-cli`). Generated applications use Tideway 0.9.2.
- Date: 2026-12-29
- Release owner: Jord

## Summary

Tideway CLI 0.9.2 ships with Tideway 0.9.2 (#32). It updates CLI feature detection and validation
for Tideway's new granular Cargo features (`database-postgres`, `database-sqlite`, `database-core`,
`auth-core`, `jwt-rust-crypto`, `jwt-aws-lc-rs`, `openapi-core`, `openapi-swagger-ui`, and
`*-core` sub-features) and scaffolds new applications against Tideway 0.9.2.

Install with `cargo install tideway-cli --version 0.9.2 --locked`.

## Changed

- `tideway new`, `tideway dev`, `tideway doctor`, `tideway migrate`, and `tideway resource` now
  recognize all granular Tideway feature variants without false missing-feature warnings or lost
  migration/database autodetection.
- `tideway dev` advertises `/swagger-ui` only when `openapi` or `openapi-swagger-ui` is enabled
  (omitting it for `openapi-core`, which serves the JSON spec without Swagger UI assets).

## DX Metrics

### DX Gate Status

- [x] quickstart parity (`bash scripts/check_quickstart_parity.sh`)
- [x] docs drift (`bash scripts/check_docs_drift.sh`)
- [x] scaffold idempotency (`cargo test -p tideway-cli --test plan_mode_mutating_commands_test` and `cargo test -p tideway-cli --test resource_command_test`)
- [x] golden path integration tests (`cargo test -p tideway-cli --test dx_golden_path_test`)
- [x] downstream upgrade contract (`bash scripts/check_downstream_upgrade.sh`)

Also passing: `scripts/verify.sh`, `cargo clippy --workspace --all-targets --all-features -- -D warnings`,
and `cargo publish --dry-run -p tideway-cli`.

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
- Upgrade steps: install `tideway-cli` 0.9.2; existing applications need no changes.
- `docs/upgrading.md` updated for downstream changes: yes.
- Policy reference: `docs/deprecation_policy.md`

## Links

- Changelog entry: `CHANGELOG.md` `[tideway-cli 0.9.2] - 2026-12-29`
- Framework release: `tideway-v0.9.2`
- Related PRs: #32
- Previous release: `tideway-cli-v0.9.1`
