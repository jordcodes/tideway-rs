# Tideway CLI 0.9.1

## Release

- Version: 0.9.1 (`tideway-cli`). Generated applications use Tideway 0.9.1.
- Date: 2026-12-21
- Release owner: Jord

## Summary

Tideway CLI 0.9.1 ships with Tideway 0.9.1. It was prepared on 2026-10-24 but not published, so
it carries the `tideway add credits` fixes reported by a team upgrading from 0.7 and the CLI and
template fixes from the November 2026 security review (#16, #18, #21). New apps scaffold against
Tideway 0.9.1.

Install with `cargo install tideway-cli --version 0.9.1 --locked`.

## Security

Template changes only affect newly generated code.

- Generated React and Vue frontends share one in-flight token refresh, so concurrent 401s no
  longer trip refresh-token reuse detection and log the user out.
- The generated organization role route accepts only `member` or `admin`, so an owner can no
  longer create a second owner that cannot be removed. Impersonation tokens cannot change roles or
  remove members.
- The inline auth fallback checks `session_version` and rejects impersonation tokens.
- The generated Vue admin keeps the admin's tokens in `sessionStorage` while impersonating.
- `admin_update_plan` validates the plan, and `dev`, `migrate` and `doctor` no longer print
  `DATABASE_URL` credentials.

## Fixed

- Generated paginated queries order by the primary key, so pages no longer repeat or skip rows.
- `tideway dev` no longer exhausts inotify watches on large `target` or `node_modules` trees.
- `tideway resource --wire`, the `doctor` OpenAPI coverage warning, and the `App.vue` `Toaster`
  import are fixed.
- `tideway add` keeps the trailing newline in `.env.example` and no longer rewrites it when no
  keys are added.
- `tideway add` registers migrations in `migration/src/lib.rs` at the right indentation, keeps the
  closing `]` in place, and handles a last entry without a trailing comma.
- The generated credit revocation and billing customer repair migrations run on SQLite even when
  `sea-orm-migration` is built without `sqlx-sqlite`.
- `tideway doctor` no longer warns about `STRIPE_PRICE_ID` in apps that do not read it.

Generated code belongs to your application. Apps that already ran `tideway add credits` keep the
migrations they generated; if they run migrations on SQLite, enable `sqlx-sqlite` on
`sea-orm-migration` or copy the `has_column` helper from the new templates.

## DX Metrics

### DX Gate Status

- [x] quickstart parity (`bash scripts/check_quickstart_parity.sh`)
- [x] docs drift (`bash scripts/check_docs_drift.sh`)
- [x] scaffold idempotency (`cargo test -p tideway-cli --test plan_mode_mutating_commands_test` and `cargo test -p tideway-cli --test resource_command_test`)
- [x] golden path integration tests (`cargo test -p tideway-cli --test dx_golden_path_test`)
- [x] downstream upgrade contract (`bash scripts/check_downstream_upgrade.sh`)

Also passing: `scripts/verify.sh`. For the October fixes, the credits migration tests ran against
SQLite and PostgreSQL 17, and the changed migration templates ran on SQLite and PostgreSQL from a
crate whose `sea-orm-migration` enables only `sqlx-postgres`.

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
- Upgrade steps: install the CLI. Existing apps need no changes; they can compare their token
  refresh, organization role route and Vue admin code with the new templates.
- `docs/upgrading.md` updated for downstream changes: no.
- Policy reference: `docs/deprecation_policy.md`

## Links

- Changelog entry: `CHANGELOG.md` `[tideway-cli 0.9.1] - 2026-12-21`
- Framework release: `tideway-v0.9.1`
- Release issue: #28
- Related PRs: #16, #18, #21
- Previous release: `tideway-cli-v0.9.0`
