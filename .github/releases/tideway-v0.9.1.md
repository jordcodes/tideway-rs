# Tideway 0.9.1

## Release

- Version: 0.9.1 (`tideway`), released with `tideway-cli` 0.9.1. `tideway-macros` stays 0.1.0.
- Date: 2026-12-21
- Release owner: Jord

## Summary

Tideway 0.9.1 ships the fixes from the November 2026 security review (#12 to #22). It is a
drop-in update for `^0.9` apps: `cargo semver-checks` against 0.9.0 finds no breaking API
changes, so `cargo update -p tideway` picks it up. Apps on 0.8 still need the
[0.9.0 upgrade](https://github.com/jordcodes/tideway-rs/blob/main/docs/upgrading.md#08x-to-090-breaking-changes); set `tideway = "0.9.1"`.

Some fixes change behaviour a deployment may notice:

- A blank Stripe webhook secret no longer verifies webhooks, and `WebhookHandler::with_secrets`
  rejects one.
- `ValidatedJson` returns 413 for oversized bodies and 415 without a JSON content type, and JSON
  error messages no longer name fields or types.
- Tokens with a future `nbf` claim are rejected.
- `ws` routes close connections on messages over 1 MiB or frames over 256 KiB
  (`ConnectionManager::with_message_limits` raises them).
- `ConfigBuilder::build` fails on an invalid CSP or Permissions-Policy.
- `SubscriptionManager::reconcile` returns transient Stripe errors instead of `NotFoundInStripe`.
- Seat changes need an active subscription, refunds of zero or less are rejected, and
  `max_sessions: 0` rejects new sessions.
- `CORS_ENABLED=0` and `METRICS_ENABLED=0` disable the feature.

## Highlights

- **Webhooks.** A blank Stripe or HMAC webhook secret, such as an environment variable that is
  present but empty, made forged webhooks verify. Blank secrets now never verify anything.
- **Auth.** `nbf` is validated, `TokenRefreshFlow::revoke` rejects access tokens, unknown-account
  logins hash the password, trusted-device fingerprints need every stored part, JWKS refreshes
  without usable keys keep the cached keys, and impersonation sessions end when the target opts
  out.
- **Bounded memory.** Upload finalization reads at most `max_bytes`, WebSocket messages are
  capped, and the billing caches no longer grow on unknown plan IDs or upcoming invoices.
- **Billing correctness.** Cancel, resume and pause keep changes saved during the Stripe call,
  add-on items no longer replace the base item, and a half-open circuit breaker sends one trial
  request.
- **Dependencies.** `lettre` 0.11.26, `serde_json` 1.0.157, `url` 2.5.9 and `cookie` 0.18.3
  clear RUSTSEC advisories published since 0.9.0.

## DX Metrics

### DX Gate Status

- [x] quickstart parity (`bash scripts/check_quickstart_parity.sh`)
- [x] docs drift (`bash scripts/check_docs_drift.sh`)
- [x] scaffold idempotency (`cargo test -p tideway-cli --test plan_mode_mutating_commands_test` and `cargo test -p tideway-cli --test resource_command_test`)
- [x] golden path integration tests (`cargo test -p tideway-cli --test dx_golden_path_test`)
- [x] downstream upgrade contract (`bash scripts/check_downstream_upgrade.sh`)

Also passing: `scripts/verify.sh` (`cargo test -p tideway` with default and all features,
`tideway-macros`, feature-gate checks, the public API surface check, and the full `tideway-cli`
suite), `cargo clippy --workspace --all-targets --all-features -- -D warnings`, `cargo audit`,
and `cargo semver-checks` against 0.9.0.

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

- Breaking changes: none in the public API. Behaviour changes are listed above.
- Deprecated or legacy paths touched: none.
- Command surface rationale / roadmap issue: none; no commands changed. Release issue: #28
- Upgrade steps: `cargo update -p tideway`, set a non-blank Stripe webhook secret, then run the
  app's tests. See `docs/upgrading.md#090-to-091-behavior-changes`.
- `docs/upgrading.md` updated for downstream changes: yes.
- Policy reference: `docs/deprecation_policy.md`

## Links

- Changelog entry: `CHANGELOG.md` `[0.9.1] - 2026-12-21`
- Release issue: #28
- Related PRs: #12, #13, #14, #15, #17, #19, #20, #22
- Previous release: `tideway-v0.9.0`
