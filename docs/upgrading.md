# Upgrading Tideway Applications

Tideway upgrades should be small, reviewable changes. Update the framework and only the
dependencies or APIs required by that framework release; keep unrelated application cleanup in
separate commits.

Generated application files belong to the application after creation. The upgrade command never
regenerates or overwrites them, and an upgrade should not rerun `new`, `backend`, `add --force`, or
other broad scaffolding commands over an existing project. Apply reported changes as focused edits
that follow the application's existing structure and business rules.

New CLI capabilities are not automatically upgrade requirements. For example, newer B2B/SaaS
scaffolds include secure organization invitations, but an existing app is not warned merely for
lacking those generated files. Apps with custom organization or invitation models should use the
adoption checklist in [Organizations](organizations.md#existing-and-custom-organization-models)
and add only schema-compatible migrations. This avoids replacing application roles, route
contracts, authorization rules, or table layouts.

## Metrics scrape authentication

The built-in metrics route now requires a bearer token. Existing apps that enable metrics
must configure `MetricsConfig::builder().bearer_token(...)` or, when using environment
configuration, `TIDEWAY_METRICS_BEARER_TOKEN` (fallback: `METRICS_BEARER_TOKEN`). Set the
same token in your scraper's Authorization bearer header. Without a nonempty token, the
route is absent (404), while collection remains enabled. Invalid or missing credentials
on a configured scrape route return 401. Custom metrics paths follow the same rules.

Unknown HTTP methods now use the shared `OTHER` label. Update dashboards that previously
selected custom method labels. Standard HTTP method labels are unchanged.

## Recommended Workflow

1. Update the CLI so its checks target the current framework release:

   ```bash
   cargo install tideway-cli --locked
   ```

2. Start from a clean branch or commit, then run the read-only upgrade check from the application
   directory:

   ```bash
   tideway doctor --upgrade
   ```

   Use `--json` for CI or agent workflows. The check does not edit files or contact a registry. It
   compares the application with the framework version bundled into the installed CLI.

3. Change the Tideway version in `Cargo.toml`, then update only Tideway first:

   ```bash
   cargo update -p tideway --precise <version>
   cargo check --locked
   ```

4. Apply the specific compatibility changes reported by `doctor --upgrade` and this guide.

5. Run the normal project doctor after making the source changes. Upgrade mode intentionally checks
   compatibility only; normal mode checks environment, wiring, and migration setup:

   ```bash
   tideway doctor --deny-warnings
   ```

6. For database-backed applications, review and run pending migrations in the normal deployment
   workflow. Inspect the migration diff before applying it to shared environments.
   Tideway-generated additive migrations preserve the application's existing sequential or SeaORM
   timestamp naming convention; they do not introduce a separate framework migration history.

7. Run the application's complete test suite before committing:

   ```bash
   cargo test --locked
   ```

Avoid a broad `cargo update` during the framework upgrade. It makes failures harder to attribute
and mixes Tideway migration work with unrelated dependency changes.

After remediation, CI and code agents can require a clean upgrade report:

```bash
tideway --json doctor --upgrade --deny-warnings
```

`--deny-warnings` changes only the exit status; it does not apply fixes.

Upgrade doctor checks inspect `Cargo.toml`, application source, and migration source. They do not
connect to or verify a deployed database, so migration status and constraints must still be checked
through the application's normal migration and deployment workflow.

## 0.9.1 to 0.9.2: optional feature trims

Tideway 0.9.2 is a drop-in update for `^0.9` applications: `cargo update -p tideway` picks it up
with no breaking API changes. All builds automatically drop `sea-orm-migration`'s `cli` feature
(`clap` / `sea-orm-cli`).

PostgreSQL-only applications that want to drop `aws-lc-sys`, bundled SQLite (`libsqlite3-sys`),
and vendored Swagger UI assets can opt into the new granular `-core` features with
`default-features = false`:

```toml
[dependencies]
tideway = { version = "0.9.2", default-features = false, features = [
    "auth-core",
    "jwt-rust-crypto",
    "database-postgres",
    "openapi-core",
    # Add any needed *-core sub-features (auth-mfa-core, auth-oauth-core,
    # billing-seaorm-core, credits-seaorm-core, organizations-core,
    # organizations-seaorm-core, api-keys-seaorm-core, etc.)
] }
```

See [docs/auth.md](auth.md#selecting-a-jwt-crypto-backend),
[docs/database_traits.md](database_traits.md#seaorm), and
[docs/openapi.md](openapi.md#granular-openapi-features) for details and `jwt-rust-crypto`
trade-offs.

## 0.9.0 to 0.9.1: behavior changes

Tideway 0.9.1 is a drop-in update for `^0.9` applications: `cargo update -p tideway` picks it up
and no code needs to change to compile. Coming from 0.8.x, set `tideway = "0.9.1"` and follow the
0.8.x to 0.9.0 sections below first. The security fixes in 0.9.1 change some behavior; check the
ones your application uses:

- A blank webhook secret no longer verifies anything. For Stripe, `WebhookHandler::with_secrets`
  returns an error for a blank secret, and an app whose only secret is blank rejects every
  webhook, so make sure `STRIPE_WEBHOOK_SECRET` (or the variable your app reads) is set. A
  `webhooks::HmacSha256Verifier` with a blank secret rejects every signature and logs a warning,
  so check the secrets of other signed webhooks too.
- `ValidatedJson` returns 413 for an oversized body and 415 without a JSON `Content-Type`,
  instead of 400. JSON error messages no longer name fields or types. Update clients or tests
  that assert on those statuses or messages.
- Tokens with an `nbf` claim in the future (beyond 60 seconds of leeway) are rejected.
- `ConfigBuilder::build` fails when the Content-Security-Policy or Permissions-Policy is not a
  valid header value. Previously the header was dropped silently.
- `ws` routes close connections whose messages exceed 1 MiB or frames exceed 256 KiB. Raise the
  limits with `ConnectionManager::with_message_limits` if clients send more.
- `SubscriptionManager::reconcile` returns transient Stripe errors instead of
  `NotFoundInStripe`; only a Stripe 404 means the subscription is gone.
- `SeatManager` seat changes need an active subscription, a refund amount of zero or less is a
  bad request, and `SessionLimitConfig` with `max_sessions: 0` rejects new sessions.
- `CORS_ENABLED=0` and `METRICS_ENABLED=0` disable the feature. OpenAPI settings also read
  `TIDEWAY_`-prefixed variables, which win over unprefixed ones, and now honor
  `OPENAPI_SWAGGER_UI_PATH` and `OPENAPI_SPEC_PATH`.
- Login rejects passwords longer than 1024 bytes with "Invalid credentials".

CLI 0.9.1 template fixes apply only to newly generated code. Existing apps can compare their
generated frontend token refresh, organization role route, and Vue admin impersonation code with
the new templates; see `CHANGELOG.md` `[tideway-cli 0.9.1]`.

## 0.8.x to 0.9.0: breaking changes

> **Breaking changes for apps on `^0.8`.** Tideway 0.9.0 is not a drop-in update. Applications
> using the APIs below no longer compile, so `cargo update` leaves a `^0.8` requirement on 0.8.x.
> Change the dependency to `tideway = "0.9.0"` and fix the compile errors as described here.

| Change | Fix |
| --- | --- |
| `ImpersonationRequest` and `DeletionRequest` no longer derive `Deserialize` | Deserialize the `*Body` types; see [request bodies](#08x-to-090-impersonation-and-deletion-request-bodies) |
| `WebSocketHandler::on_upgrade` takes `&mut UpgradeRequest` | Update overrides; see [WebSocket upgrade authentication](#08x-to-090-websocket-upgrade-authentication) |
| `tideway::prelude` exports `DatabaseConnectionTrait` instead of `DatabaseConnection` | See [prelude database trait](#08x-to-090-prelude-database-trait) |
| `CachedInvoiceManager` returns `Arc<InvoiceList>` and `Option<Arc<Invoice>>` | See [shared cached invoices](#08x-to-090-shared-cached-invoices) |
| `SecureRefundManager::get_refund` takes the billable ID | See [refund lookups](#08x-to-090-refund-lookups-scoped-to-the-billable-entity) |
| `Refund` has a new `replayed` field | Set it in struct literals and custom `StripeRefundClient`s; see [replayed refunds](#08x-to-090-replayed-refunds) |
| `BillingEvent::OneTimeCheckoutCompleted` field, `CreditTransactionKind` `#[non_exhaustive]`, `credits-seaorm` migration | See [credit top-up refunds](#08x-to-090-credit-top-up-refunds-and-disputes) |
| `BillingEvent::InvoicePaid` / `InvoicePaymentFailed` have a new `invoice` field | Add `..` to patterns or set `invoice: InvoiceSummary::default()`; see [invoice summaries](#08x-to-090-invoice-summaries-on-billing-events) |
| `JobsConfig` has a new `shutdown_timeout_seconds` field | Set it in struct literals or use `..Default::default()`; see [bounded job shutdown](#08x-to-090-bounded-job-shutdown) |
| `CreateRefundRequest` has a new `idempotency_key` field | Set `idempotency_key: None`, use `..Default::default()`, or use the `for_charge` / `for_payment_intent` builders; see [replayed refunds](#08x-to-090-replayed-refunds) |
| `MetricsConfig` has a new `bearer_token` field | Set it in struct literals or use `..Default::default()`; see [metrics scrape authentication](#metrics-scrape-authentication) |
| `SessionManager` and `RedisCache` are no longer `UnwindSafe` / `RefUnwindSafe` | Wrap them in `std::panic::AssertUnwindSafe` where code passes them to `catch_unwind` |
| `RefreshTokenClaims` has a new `session_version` field | Set it from the user's session version in struct literals (`None` keeps the old, unbound behavior) |

These behavior changes compile unchanged but can break a deployment:

- The metrics route returns 404 until a bearer token is configured; see
  [metrics scrape authentication](#metrics-scrape-authentication).
- The `imp_blocked` claim uses snake_case action names (`delete_account`, not `deleteaccount`).
- `allow_admin_impersonation` no longer overrides a user's opt-out; see
  [impersonation opt-out](#08x-to-090-impersonation-opt-out-always-enforced).
- `ConfigBuilder::from_env()` keeps builder values when the environment variable is absent.
- Stripe errors map to different HTTP statuses and `TidewayError` variants; see
  [Stripe API errors](#08x-to-090-stripe-api-errors).
- `credits-seaorm` apps must run a migration before deploying; see
  [credit top-up refunds](#08x-to-090-credit-top-up-refunds-and-disputes).
- `LoginFlow` answers "Invalid credentials" for a locked account instead of `423`. Tell users
  about locks out of band, for example with a lockout email.
- `PasswordChangeFlow` and `AccountDeletionFlow` allow 5 current-password attempts per user per
  15 minutes, then return `TooManyRequests`. Configure this with `with_rate_limiter`.
- `Claims` and `ClaimsRef` call `AuthProvider::validate_claims`, which by default loads and
  validates the user. Revoked or banned users' tokens are rejected, and each request does a user
  lookup; override `validate_claims` if `verify_token` already enforces revocation.
- `OrganizationConfig::require_verified_email` defaults to `false`. Setting it to `true` without
  `with_email_verification_checker` makes organization creation fail with a configuration error.
- `OPENAPI_VISIBILITY=public` now removes operations tagged `internal` from the served spec.
- `SeaOrmOrgStore` update methods return not-found for missing rows instead of inserting them, and
  `InvitationManager::accept` can fail with `SeatLimitReached` when the organization is full.

The remaining 0.9.0 sections below describe these and other behavior changes in detail.

## 0.8.x to 0.9.0: prelude database trait

`tideway::prelude` re-exports the database trait as `DatabaseConnectionTrait`, so a glob import of
the prelude no longer collides with SeaORM's `DatabaseConnection` struct. Code that names the
trait through the prelude must change:

```rust,ignore
// Before
use tideway::prelude::DatabaseConnection;

// After
use tideway::prelude::DatabaseConnectionTrait;
// or
use tideway::DatabaseConnection;
```

The trait itself and its `tideway::DatabaseConnection` and `tideway::database` paths are unchanged.

## 0.8.x to 0.9.0: shared cached invoices

`CachedInvoiceManager::list_invoices` now returns `Arc<InvoiceList>`, and
`CachedInvoiceManager::get_upcoming_invoice` returns `Option<Arc<Invoice>>`. Cache hits share the
cached value instead of copying it, and a returned handle stays valid after invalidation.

```rust,ignore
// Before
let invoices: InvoiceList = manager.list_invoices("org_123", params).await?;
for invoice in invoices.invoices { /* owned Invoice */ }

// After
let invoices = manager.list_invoices("org_123", params).await?;
for invoice in &invoices.invoices { /* &Invoice */ }
let owned: InvoiceList = (*invoices).clone(); // only when ownership is required
```

To serialize a shared list, pass `invoices.as_ref()` to the serializer. Calls through the
`InvoiceOperations` trait still return owned values and need no change. See
[Billing](billing.md#cached-invoices).

## 0.8.x to 0.9.0: middleware on merged routers

Routes added with `App::merge_router` now pass through Tideway's middleware stack in `serve()`,
`into_router_with_middleware()`, and `into_make_service_with_connect_info()`. Before this change,
the stack was applied before merged routers were added, so those routes only received request IDs,
CORS, and `with_global_layer` layers. CLI-generated apps mount every billing router this way,
including `/billing/webhook` and `/admin/billing`, so those routes had no rate limit, timeout, or
security headers.

No public signatures change, and no migration is required. Behavior changes on merged routes:

| Middleware | Before | Now |
| --- | --- | --- |
| Rate limiting | Not applied | Applied, sharing the app's limit with module routes |
| Request timeout | Not applied | Slow handlers return `408` after `timeout_seconds` |
| Body size limit | Not applied | Extractors enforce `max_body_size` unless the router sets its own `DefaultBodyLimit` |
| Security headers, compression | Not applied | Applied |
| Request logging, tracing, metrics | Not recorded | Recorded |
| Request IDs, CORS, global layers | Applied | Unchanged |

`App::layer` still applies only to registered modules, and `into_router()` still applies no
middleware.

Before deploying:

1. Review rate limits for webhook traffic. With the `global` strategy, Stripe webhook deliveries
   now count against the same limit as all other requests, so a burst of events can be rejected
   with `429` or use up the limit for normal traffic. Stripe retries rejected deliveries, so
   events are delayed rather than lost. Raise `max_requests` if webhook volume is high, or use
   the `per_ip` strategy. With `per_ip` behind a proxy or load balancer, configure `trust_proxy`
   and `trusted_proxies`, otherwise every request shares the proxy's address. See
   [Rate limiting](rate_limiting.md).
2. Find handlers mounted with `merge_router` that can take longer than `timeout_seconds` before
   responding, such as long-polling or slow exports. They now return `408`. The timeout covers
   producing the response only, so streamed bodies and WebSocket connections are not cut off after
   the response starts or the upgrade completes.
3. Check merged routes that accept large uploads, which now count against `max_body_size`. Raise
   the limit or set `DefaultBodyLimit` on that router.
4. Remove workarounds added for this bug. Rate limiters or security header layers added directly to
   a merged router now run alongside Tideway's, so requests must pass both rate limits.

Rollback: downgrading restores the old behavior, where merged routes bypass the middleware stack.
No data or schema changes are involved.

## 0.8.x to 0.9.0: impersonation and deletion request bodies

`ImpersonationRequest` and `DeletionRequest` no longer implement `Deserialize`. Their `admin_id`
and `user_id` fields identify the acting user. Before this change, a handler that bound them
directly to a request body (`Json<ImpersonationRequest>`, `Json<DeletionRequest>`) let a client
pick which admin to act as, or which account to delete.

If your code no longer compiles after this upgrade, change the handler to deserialize the new body
type and take the actor ID from the authenticated session or JWT:

```rust,ignore
// Before (unsafe): Json(req): Json<ImpersonationRequest>
// After:
Json(body): Json<ImpersonationRequestBody>
manager.start_impersonation(body.into_request(authenticated_admin_id)).await?;

// Before (unsafe): Json(req): Json<DeletionRequest>
// After:
Json(body): Json<DeletionRequestBody>
flow.request_deletion(body.into_request(authenticated_user_id)).await?;
```

The body types reject unknown fields, so clients that still send `admin_id` or `user_id` get a
`400` instead of having the value silently ignored. The impersonation body takes a custom duration
as `duration_secs` (an integer). Code that builds the request structs directly on the server does
not need to change. CLI-generated admin routes already take the actor from `RequestActor` and are
not affected.

## 0.8.x to 0.9.0: impersonation opt-out always enforced

`ImpersonationManager::start_impersonation` used to skip `ImpersonationStore::can_be_impersonated`
whenever `allow_admin_impersonation` was enabled, so users who had opted out could still be
impersonated. The two checks are now separate:

- Admin targets are detected with `ImpersonationStore::is_admin` and rejected unless
  `allow_admin_impersonation` is enabled.
- `can_be_impersonated` is always enforced and should express per-user eligibility only (for
  example, an opt-out flag). Rejections are logged with reason `target_opted_out`.

If your store returns `false` from `can_be_impersonated` just because the user is an admin, admin
impersonation stays blocked even with `allow_admin_impersonation(true)`. Remove the admin condition
from `can_be_impersonated` if you rely on that setting. Stores that never enable it need no changes.

## 0.8.x to 0.9.0: organization owners only through ownership transfer

`MembershipManager::add_member`, `InvitationManager::invite`, and `InvitationManager::accept` now
reject memberships and invitations that grant the owner role. Before this change, they only checked
that the actor could manage members, so an admin could add or invite a new owner. Owners can now
only be created with `transfer_ownership`, which already applied to `update_membership`.

No public signatures change, and no migration is required. Behavior changes:

- `add_member` returns `InsufficientPermission` when the membership factory produces an owner
  role. This applies to every actor, including existing owners.
- `invite` returns `InsufficientPermission` for owner-role invitations when the store implements
  `InvitationStore::invitation_grants_owner`. The in-memory and SeaORM stores do.
- `accept` returns `InsufficientPermission` when the membership factory produces an owner role,
  whatever the store. The invitation is revoked rather than left pending, so the invitee's email
  can be invited again with a valid role.

Before deploying:

1. Search for `add_member` calls that pass an owner role, for example to seed co-owners. Use
   `transfer_ownership` instead.
2. Check for pending owner-role invitations. They fail once the release is deployed. With the
   SeaORM store, find them with `role = 'owner' AND status = 'pending'` on
   `organization_invitations`, then revoke them and reissue them with a non-owner role.
3. If you implement `InvitationStore` yourself, override `invitation_grants_owner` so owner-role
   invitations are rejected when created, not only when accepted.

CLI-generated invitation and membership routes already reject the `owner` role and are not
affected.

## 0.8.x to 0.9.0: ownership transfer updates the organization owner

`MembershipManager::transfer_ownership` only swapped membership roles. It never updated the
organization's `owner_id`, which `OrganizationStore::count_owned_by_user` reads to enforce
`max_orgs_per_user`. After a transfer, the organization still counted against the former owner and
not the new one.

Use the new `OrganizationManager::transfer_ownership`. It takes the same `make_owner` and
`demote_owner` closures plus a `set_owner` closure that returns the organization with its owner
set, and returns the updated organization:

```rust
org_manager
    .transfer_ownership(
        &org_id,
        &new_owner_id,
        &actor_id,
        |m| MyMembership { role: MyRole::Owner, ..m.clone() },
        |m| MyMembership { role: MyRole::Admin, ..m.clone() },
        |org, owner_id| MyOrganization { owner_id: owner_id.to_string(), ..org },
    )
    .await?;
```

It updates the organization first, then the memberships, and reverts the organization if the
membership update fails. `set_owner` must set the owner to the ID it receives, otherwise the
transfer fails without writing anything. `MembershipManager::transfer_ownership` still works but
is deprecated.

With the built-in SeaORM store, prefer `transfer_ownership_atomic`, which updates the organization
and both memberships in one transaction. It takes the role to give the former owner:

```rust
org_manager
    .transfer_ownership_atomic(&org_id, &new_owner_id, &actor_id, DefaultOrgRole::Admin)
    .await?;
```

Both methods now enforce `max_orgs_per_user` for the new owner: if they already own the maximum
number of organizations, the transfer returns `MaxOrgsReached` and nothing is written. Handle that
error wherever you expose ownership transfer.

Organizations transferred with the old method still have the former owner's ID. Find them by
comparing `owner_id` with the owner membership; with the SeaORM store:

```sql
SELECT o.id, o.owner_id, m.user_id AS owner_member
FROM organizations o
JOIN organization_members m ON m.org_id = o.id AND m.role = 'owner'
WHERE o.owner_id <> m.user_id;
```

Set `owner_id` to `owner_member` for each row in a reviewed data migration.

## 0.8.x to 0.9.0: WebSocket upgrade authentication

`WebSocketHandler::on_upgrade` was never called, so overriding it to authenticate or reject
WebSocket connections had no effect, and no hook could read request headers or cookies. The hook
now runs before every upgrade and receives the request:

```rust
// Before
async fn on_upgrade(&self, ctx: &AppContext) -> Result<()>;

// After
async fn on_upgrade(&self, req: &mut UpgradeRequest, ctx: &AppContext) -> Result<()>;
```

Handlers that do not override `on_upgrade` need no changes. If you override it:

1. Update the signature and import `tideway::websocket::UpgradeRequest`.
2. Review what the override returns. It now runs on every upgrade, and an error rejects the
   connection with that error's HTTP response (for example 401 for `TidewayError::unauthorized`).
   An override that always returned an error now blocks every connection.
3. Optionally move authentication out of `on_connect` into `on_upgrade`. Read credentials with
   `req.cookie(..)`, `req.header(..)`, or `req.uri().query()`, and call `req.set_user_id(..)` so
   `on_connect` sees `conn.user_id()`.

Later hooks can read the upgrade request through `Connection::headers`, `header`, `cookie`, and
`uri`. CLI-generated apps do not override `on_upgrade` and are not affected.

## 0.8.x to 0.9.0: namespaced Redis cache keys

`RedisCache::clear()` ran `FLUSHDB`, deleting everything in the Redis database, including
pending jobs from `RedisJobQueue` when both used the same database. The cache now stores keys
under a `cache:` prefix, and `clear()` deletes only keys with that prefix.

No code change is required. After deploying, the cache starts cold: entries written by earlier
versions are stored without the prefix, so they are no longer read and expire on their
existing TTL. If several apps or caches share one Redis database, give each a distinct prefix
with `.with_prefix("myapp:cache:")`. An empty prefix is not supported: `clear()` returns an
error rather than deleting every key in the database.

> **Warning: stale reads during rolling deploys.** While 0.8.x and 0.9.0 pods share one Redis
> database, each version reads and writes only its own keys: 0.8.x uses `user:1`, 0.9.0 uses
> `cache:user:1`. `delete()` and `clear()` remove keys only in the calling version's namespace.
> When a pod on one version invalidates an entry after a write, the other version's copy is not
> removed, and pods on that version keep serving the old value until its TTL expires. The same
> happens whenever you change the prefix passed to `with_prefix`.
>
> The stale window can last as long as the longest TTL you set (the cache's default TTL or an
> explicit `ttl` passed to `set`), counted from the last write on the old version. Plan for it
> in one of these ways:
>
> - Accept it if serving data up to one TTL old is acceptable for every cached value.
> - Lower the TTLs on 0.8.x and let entries written with the old TTLs expire before starting
>   the rollout. Raise them again once every pod runs 0.9.0.
> - Avoid mixed versions: use a recreate or blue/green deploy, or point 0.9.0 at a separate
>   Redis database.
>
> Once all pods run 0.9.0, invalidation works normally again. Keys left behind without the
> prefix are never read and expire on their TTL.

## 0.8.x to 0.9.0: refund lookups scoped to the billable entity

`SecureRefundManager::get_refund` returned any refund by ID, so a caller who knew another
organization's refund ID could read it. It now takes the billable entity and checks that the
refund's charge (or payment intent) belongs to that entity's Stripe customer:

```rust
// Before
let refund = manager.get_refund("re_xxx").await?;

// After
let refund = manager.get_refund("org_123", "re_xxx").await?;
```

A refund owned by another entity returns `BillingError::RefundNotFound` (404), the same as an
unknown ID. Pass the billable ID of the authenticated caller, not one taken from the request. For
admin-only lookups that must read any refund, use `RefundManager::get_refund`, which is unchanged.

## 0.8.x to 0.9.0: replayed refunds

Refund creation derives a Stripe idempotency key from the charge or payment intent, amount, and
reason, so a second identical refund within 24 hours returned the first refund and issued
nothing. `Refund` now has a `replayed` field that is `true` in that case:

```rust
let refund = manager.refund_charge("org_123", "ch_xxx", Some(500)).await?;
if refund.replayed {
    // No new refund was issued.
}
```

Code that constructs `Refund` must set `replayed`, and custom `StripeRefundClient`
implementations should set it to `true` when they return a cached refund. To issue an intentional
repeat refund, use `refund(...)` with `CreateRefundRequest::with_idempotency_key`; see
[refund idempotency](billing.md#refund-idempotency).

## 0.8.x to 0.9.0: bounded job shutdown

`App::serve()` used to keep accepting HTTP connections on SIGTERM until every running job finished,
with no time limit. Under Kubernetes, a slow job meant the pod was SIGKILLed while still serving
traffic. The listener now closes as soon as the signal arrives, in-flight requests drain while
workers stop in parallel, and workers get at most `jobs.shutdown_timeout_seconds` (default 25)
before running jobs are aborted.

`JobsConfig` has a new public field, so constructing it as a full struct literal no longer compiles:

```rust
// Before
JobsConfig { enabled: true, /* ... */ retry_backoff_seconds: 60 }

// After: set the field, or fill the rest from the defaults
JobsConfig { enabled: true, /* ... */ retry_backoff_seconds: 60, shutdown_timeout_seconds: 25 }
JobsConfig { enabled: true, ..Default::default() }
```

Configs loaded with `JobsConfig::from_env()` or deserialized with serde pick up the default and
need no change. Before deploying:

1. Set `shutdown_timeout_seconds` (or `TIDEWAY_JOBS_SHUTDOWN_TIMEOUT_SECONDS`) a few seconds below
   your platform's kill deadline, such as Kubernetes `terminationGracePeriodSeconds` (default 30).
   Raise both together if jobs legitimately need longer to finish.
2. Make sure job handlers are idempotent. A job aborted at the timeout stays claimed and is run
   again through the queue's normal retry handling.
3. If you manage a `WorkerPool` directly, prefer `pool.shutdown_with_timeout(timeout)` over
   `pool.shutdown()`, which still waits without a limit.

## 0.8.x to 0.9.0: invoice summaries on billing events

`BillingEvent::InvoicePaid` and `BillingEvent::InvoicePaymentFailed` now carry an
`invoice: InvoiceSummary` with the invoice number, customer email, amounts, currency, hosted
invoice URL, and billing reason. Patterns without `..` and struct literals (typically in tests) no
longer compile:

```rust
// Patterns: add `..`
BillingEvent::InvoicePaid { invoice_id, customer_id, .. } => { /* ... */ }

// Literals: set the new field
BillingEvent::InvoicePaid {
    context,
    invoice_id: Some("in_1".into()),
    subscription_id: None,
    customer_id: Some("cus_1".into()),
    invoice: InvoiceSummary::default(),
}
```

The webhook handler also processes `customer.subscription.trial_will_end` as
`BillingEvent::TrialWillEnd`. `BillingEvent` is `#[non_exhaustive]`, so existing matches already
have a wildcard arm; add the event type to your Stripe endpoint to receive it.

## 0.8.x to 0.9.0: scheduled JWKS refresh

JWKS-backed verifiers (`JwtVerifier::from_jwks_url` and `from_jwks_url_with_client`) now
re-fetch the key set every hour. Before this change, keys were fetched at startup and again only
for an unknown `kid`, so a key the provider revoked stayed trusted until the process restarted.
No code change is required. Behavior changes:

| Situation | Before | Now |
| --- | --- | --- |
| Provider removes a key | Tokens signed with it still verify | Rejected after the next scheduled refresh |
| JWKS also contains `EC`, `OKP`, or `oct` keys | Loading or refresh fails | Those keys are skipped; RSA keys are used |
| JWKS contains keys, but no valid RSA keys | Loading or refresh fails | Unchanged: loading fails, refresh keeps the current keys |
| RSA key with invalid `n`/`e` | `Internal` (500) on each request using it | Key skipped; requests using it get `Unauthorized` (401) |

The refresh runs in the background, so requests never wait for it. If it fails, the current keys
stay in use, a warning is logged, and the refresh is retried after the unknown-key cooldown
(30 seconds by default).

Before deploying, check JWKS-backed verifiers:

1. Confirm the app can reach the JWKS endpoint after startup, not just during boot. If it cannot,
   expect a warning roughly every 30 seconds.
2. Choose a different interval with `.with_jwks_refresh_interval(duration)`, or keep the old
   behavior with `.without_scheduled_jwks_refresh()`.

## 0.8.x to 0.9.0: credit top-up refunds and disputes

`CreditTopUpEventSink` now takes back prepaid credits when a Stripe payment is refunded or
disputed, and no longer grants credits for checkouts a 100%-off promotion code made free. This
needs a database migration for apps using `credits-seaorm`, and two more Stripe webhook events.

1. Run `tideway --json doctor --upgrade`. A `TW-UPGRADE-CREDIT-REVOCATION-SCHEMA` warning means
   the migration below is missing.
2. From a clean application worktree, run `tideway add credits`. When the credits ledger already
   exists, the command adds only an `add_credit_revocation` migration. It adds
   `credit_buckets.revoked_amount` and `credit_buckets.pending_revocation` (both default `0`), an
   index on `credit_buckets.idempotency_key`, and allows the `revoke` kind in
   `credit_transactions`. On SQLite this rebuilds `credit_transactions`, because SQLite cannot alter
   a CHECK constraint. Every step is safe to rerun.
3. Apply the migration before deploying the new Tideway version. `SeaOrmCreditStore` reads the new
   columns, so grants, reservations, and balance reads fail against an unmigrated database.
4. In the Stripe dashboard, add `charge.refunded` and `charge.dispute.created` to the webhook
   endpoint that already receives `checkout.session.completed`.
5. If your code constructs or exhaustively destructures `BillingEvent::OneTimeCheckoutCompleted`,
   handle the new `payment_intent_id` field. `CreditTransactionKind` has a new `Revoke` variant
   and is now `#[non_exhaustive]`, so exhaustive matches on it need a wildcard arm. Custom
   `CreditStore` implementations should implement `revoke`; the default returns an error.
6. Before deploying, check the Stripe dashboard for failed top-up webhooks waiting to be retried.
   A top-up granted before the upgrade under its event ID would be granted again under the new
   key if a later sink failed and Stripe retries it after the deploy. Let pending retries finish
   first, or reverse the duplicate grant afterwards.

Custom billing event sinks now also receive `BillingEvent::ChargeRefunded` and
`BillingEvent::ChargeDisputed`, because `WebhookHandler` processes `charge.refunded` and
`charge.dispute.created` instead of ignoring them. Apps that do not use credits need no change.

Top-ups are now granted under the key `stripe-payment-intent:{payment_intent_id}`. Purchases
granted before the upgrade used `stripe-event:{event_id}`, so their refunds and disputes are not
matched and leave the credits in place. Reverse those manually if needed. Credits already spent
before a refund cannot be taken back; the sink logs a warning with the unrecovered amount.

Rollback: the migration is additive and its down migration keeps the columns. Older Tideway
versions ignore the columns, so they return held credits from revoked grants to the balance, and
their `history` fails for an account once it has a `revoke` entry.

## 0.8.x to 0.9.0: usage-record retries and errors

This release fixes possible double billing of metered usage. `LiveStripeClient::create_usage_record`
now sends one idempotency key across all retry attempts, retries HTTP 429 and 5xx responses as
well as timeouts, and reuses a pooled HTTP client.

No database migration, generated-source change, or API change is required. Error reporting for
usage-record calls does change:

| Stripe response | Before | Now |
| --- | --- | --- |
| 429 | `Internal` (500), not retried | Retried; after the last attempt, `BadRequest` (400) |
| 5xx | `Internal` (500), not retried | Retried; after the last attempt, `Internal` (500) |
| 401/403 | `Internal` (500), message hidden | `Internal` (500), generic message |
| Other 4xx | `Internal` (500), message hidden | See [Stripe API errors](#08x-to-090-stripe-api-errors) |

The underlying error is now `BillingError::StripeApiError` with `http_status` set, matching every
other `LiveStripeClient` operation, rather than `BillingError::Internal`.

Before deploying, check applications that record usage:

1. Search for code that matches the `"HTTP client error: HTTP"` message text or relies on
   usage-record failures being `Internal`. Branch on `StripeApiError::http_status` instead.
2. If usage-record errors reach API clients, review the client-facing text described in
   [Stripe API errors](#08x-to-090-stripe-api-errors).
3. If usage is recorded on a latency-sensitive path, note that 429 and 5xx failures now take up to
   `max_retries` backoff delays before they are returned.

## 0.8.x to 0.9.0: Stripe API errors

`BillingError::StripeApiError` (returned by every `LiveStripeClient` call) now converts to
`TidewayError::Billing { public, source }`. `public` sets the HTTP status and client-facing message;
`source` is the original `BillingError`:

| Stripe status | HTTP status | Client-facing message |
| --- | --- | --- |
| 402 `card_error` | 400 | Stripe's message (for example "Your card's security code is incorrect."), with Stripe's `code` (for example `incorrect_cvc`) in the response `code` field |
| 401/403 | 500 | Generic |
| 404 | 404 | Generic ("Billing resource not found") |
| 429 | 429 | Generic |
| Other 4xx | 400 | Generic ("Unable to process billing request") |
| 5xx, timeouts | 500 | Generic in production |

Stripe's `code` is now its snake_case value (`incorrect_cvc`) instead of the Rust variant name
(`IncorrectCvc`).

Before deploying, search for code that matches Stripe failures by variant, such as
`matches!(err, TidewayError::NotFound(_))` or `Err(TidewayError::Internal(_))`. Those matches no
longer apply to Stripe errors. Match on `err.public_error()` instead, or read the original error:

```rust
if let Some(BillingError::StripeApiError { message, code, http_status, .. }) = err.billing_error() {
    // Full Stripe message and code, also for 4xx errors whose client-facing text is generic.
}
```

## CLI 0.9.0: resource timestamps

`tideway resource` now generates `datetime` fields and `created_at`/`updated_at` as UTC timestamps:
`timestamp_with_time_zone()` columns and `chrono::DateTime<chrono::Utc>` fields, serialized as
ISO-8601 strings (`"2026-10-06T09:53:56Z"`). Earlier CLIs generated unix-second `BIGINT` columns and
`i64` fields.

Existing resources are application-owned and are not changed: their columns, entities, and JSON stay
integers, and no migration is required. A resource generated with CLI 0.9.0 in the same app uses
timestamps, so API clients may see both formats. To align an older resource, write an additive
migration that converts its columns (on PostgreSQL,
`ALTER COLUMN created_at TYPE TIMESTAMPTZ USING to_timestamp(created_at)`), change its entity and
DTO fields to `chrono::DateTime<chrono::Utc>`, and replace its `current_timestamp()` helper with the
one a new resource generates. Treat this as a breaking change for that resource's API clients.

## 0.7.x to 0.8.0 / CLI 0.1.48: recoverable password resets

> **Action required for existing auth applications.** Tideway 0.8.0 is not a drop-in upgrade from
> 0.7.x when an application uses authentication, password reset, constructs `TokenSubject`
> directly, or exhaustively matches `TidewayError`. Run the upgrade doctor and complete the
> migration below before changing the Tideway dependency. Applications that remain on 0.7.x are
> unaffected.

Do not deploy Tideway 0.8.0 application code against the old auth schema. The database migration
must be deployed first.

Install the matching CLI and inspect the application before changing generated, application-owned
code:

```bash
cargo install tideway-cli --version 0.1.48 --locked
tideway --json doctor --upgrade
```

The initial doctor run is expected to report warnings. Do not use `--deny-warnings` until the
application has been remediated.

`PasswordResetFlow` now hashes the replacement password before claiming the token and delegates
the security-state transition to `PasswordResetStore::complete_password_reset`. Tideway 0.8 removes
the unsafe sequential default: custom stores must implement the new lifecycle methods. The
completion operation must revalidate and claim the submitted token,
update the password, clear login and MFA failure counts plus `locked_until`, invalidate every
outstanding reset token for the user, and revoke sessions in one commit.

Stores must also implement the non-consuming `is_reset_token_valid` preflight. The flow checks it
before Argon2 hashing, then revalidates inside `complete_password_reset`; this avoids
both invalid-token hashing abuse and long-running database transactions.

Applications with a custom reset store must implement `discard_reset_token` and retain
older reset links when storing a newly requested token. Reset requests support multiple
individually single-use links until one succeeds; email-provider failure discards only the new,
undelivered token. Run `tideway --json doctor --upgrade` and remediate
`TW-UPGRADE-PASSWORD-RESET-ATOMIC` before deployment.

Database-backed applications must add focused, additive migrations before deploying the new
source lifecycle:

1. Add a non-null `users.session_version` 64-bit integer with a default of `0`. Existing access
   tokens deserialize a missing claim as version `0`, so this migration does not log everyone out.
2. Check `auth_tokens.token_hash` or `verification_tokens.token_hash` for duplicates, resolve any
   unexpected duplicates, then add a unique constraint or unique index. Token hashes are random and
   a collision must never allow one submitted token to identify multiple rows.
3. Update token issuance to call `TokenSubject::with_session_version`, increment the column inside
   `complete_password_reset`, and reject access claims whose version differs from the current user
   row. Deleting refresh-token families alone does not revoke already-issued access JWTs.
4. Deploy the migration before source that reads or increments the new column. Roll back source
   before rolling back the column; retain the unique constraint.

The upgrade doctor reports incomplete work as
`TW-UPGRADE-PASSWORD-RESET-SESSION-VERSION` or
`TW-UPGRADE-PASSWORD-RESET-TOKEN-UNIQUE`. Custom audited implementations can use the marker named in
each finding, but the marker is an assertion by the application owner, not a runtime check.

Newly generated auth routes share one configured `PasswordPolicy` across registration, reset, and
`GET /auth/password-policy`. Error responses now include a stable optional `code` field. Clients
should branch on codes such as `password_reset.invalid_or_expired_token`,
`password_policy.too_short`, and `password_policy.too_long`, not on display text.

Password length limits count Unicode scalar values. Tideway 0.8.0 adds a coded bad-request variant
and marks `TidewayError` non-exhaustive. Because Tideway is pre-1.0, this is released as 0.8.0;
downstream exhaustive matches must add a wildcard arm.

Generated reset-request routes apply an enumeration-safe rate limit and return the same response
without waiting for account lookup or email delivery. Their background task preserves older valid
links and discards a newly stored token if delivery fails. Production deployments that require
delivery across process termination should replace the in-process task with a durable job/outbox;
the response contract remains unchanged.

After applying the migration and source changes:

```bash
cargo update -p tideway --precise 0.8.0
tideway --json doctor --upgrade --deny-warnings
tideway doctor --deny-warnings
cargo test --locked
```

## 0.7.30 to 0.7.31 / CLI 0.1.46 to 0.1.47: first paid seat creation

This release fixes the transition from zero paid seats to one or more paid seats. When a Stripe
subscription contains only its base-plan item, Tideway now creates the missing extra-seat item
using the plan's configured `extra_seat_price_id`. Existing seat quantity updates are unchanged.

No database migration or generated-source change is required.

Install the current CLI and run the read-only compatibility check:

```bash
cargo install tideway-cli --version 0.1.47 --locked
tideway --json doctor --upgrade
```

Replace any temporary Git revision with the crates.io dependency, preserving all existing
features:

```toml
[dependencies]
tideway = { version = "0.7.31", features = ["billing", "billing-seaorm"] }
```

Then update only Tideway and verify the application:

```bash
cargo update -p tideway --precise 0.7.31
cargo check --locked
tideway doctor --deny-warnings
cargo test --locked
```

Applications that call `SeatManager::set_seats`, `add_seats`, or `remove_seats` need no source
changes. Confirm every seat-enabled plan still configures `.extra_seat_price(...)`, deploy normally,
then exercise a zero-to-one paid-seat change in Stripe test mode. The resulting subscription should
contain both the base-plan item and an extra-seat item with the requested quantity.

## 0.7.29 to 0.7.30 / CLI 0.1.45 to 0.1.46: fail-safe generated authentication

This release makes newly generated authentication safer for private and invitation-only products.
It also corrects framework rate-limiter recovery semantics. The framework update is additive and
does not rewrite application-owned routes, configuration, CI, tests, OpenAPI documents, or frontend
components.

Applications upgrading from 0.7.28 or earlier must also review each intervening section below. In
particular, applications using `billing-seaorm` must complete the 0.7.28-to-0.7.29 billing customer
schema check before deploying 0.7.30.

### Install and inspect

From a clean application branch:

```bash
cargo install tideway-cli --version 0.1.46 --locked
tideway --json doctor --upgrade
```

Then set the application dependency to Tideway 0.7.30, preserving every feature the application
already enables, and update only Tideway:

```toml
[dependencies]
tideway = { version = "0.7.30", features = ["auth"] }
```

```bash
cargo update -p tideway --precise 0.7.30
cargo check --locked
```

The dependency update delivers:

- reusable `AuthRateLimitConfig` and `AuthRateLimiter` types;
- backwards-compatible `LoginRateLimitConfig` and `LoginRateLimiter` aliases;
- corrected quota construction so a configured burst is replenished across its documented window.

It does **not** change the application's existing route topology or production policy.

For a read-only comparison with the current generated shape, create a disposable reference project
outside the application and inspect its auth files. Never run a broad scaffold with `--force` over
the real application:

```bash
tideway new tideway-auth-reference --preset api --no-prompt --path /tmp/tideway-auth-reference
```

### Adopt an explicit registration policy

Historical generated routes mounted `POST /auth/register` unconditionally. Add an
application-owned setting that defaults to `false`, pass it into the auth module, and mount the
route only when enabled:

```rust
let allow_public_registration = std::env::var("ALLOW_PUBLIC_REGISTRATION")
    .is_ok_and(|value| value.eq_ignore_ascii_case("true"));

let auth_module = AuthModule::new(/* existing dependencies */)
    .with_public_registration(allow_public_registration);
```

The module route builder should conditionally add the operation rather than returning a rejection
from a permanently mounted handler:

```rust
let router = Router::new()
    .route("/login", post(login))
    .route("/refresh", post(refresh))
    .route("/logout", post(logout));

let router = if state.allow_public_registration {
    router.route("/register", post(register))
} else {
    router
};
```

Add the fail-safe default to deployment configuration:

```dotenv
ALLOW_PUBLIC_REGISTRATION=false
```

If the application publishes OpenAPI, remove `/auth/register` from the final document whenever the
route is disabled. Add tests for both policies: the private configuration returns `404`, while the
explicitly enabled configuration contains the route and OpenAPI operation.

`TW-UPGRADE-AUTH-REGISTRATION-POLICY` remains until doctor can identify either the generated policy
shape or an audited custom equivalent.

### Protect registration and refresh

Create independent endpoint limiters; do not reuse the login bucket because the costs and expected
traffic differ:

```rust
use tideway::auth::{AuthRateLimitConfig, AuthRateLimiter};

let registration_rate_limiter =
    AuthRateLimiter::new(AuthRateLimitConfig::new(5, 60 * 60));
let refresh_rate_limiter =
    AuthRateLimiter::new(AuthRateLimitConfig::new(60, 60));
```

Before password hashing, token parsing, or database writes:

1. Resolve the client address with `ClientIpResolver` and the application's exact
   `TRUSTED_PROXY_IPS` allowlist.
2. Check the limiter using the resolved client IP.
3. Return `429 Too Many Requests` with an integer `Retry-After` header when blocked.
4. Keep logout outside ordinary auth throttling so clients can revoke sessions.

Registration and refresh must use separate keys or limiter instances. Password reset and
verification resend should additionally limit normalized email addresses so rotating source IPs
cannot create unlimited delivery work.

Generated limiters are process-local. Multi-replica deployments should enforce an equivalent
shared policy at a trusted gateway or use a distributed limiter.

Add route tests that exhaust each configured quota, assert `429`, and confirm `Retry-After` is
present. `TW-UPGRADE-AUTH-ENDPOINT-RATE-LIMITS` remains until doctor identifies both generated
limiters or an audited custom equivalent.

For custom or gateway-backed implementations, review the effective controls before placing these
markers beside the relevant policy code:

```rust
// tideway:auth-registration-policy
// tideway:auth-endpoint-rate-limits
```

The markers acknowledge an application-owned audit; they do not enable any framework behavior.

### Add PostgreSQL security coverage

Existing applications do not receive new CI or test files from the dependency update. Add a
PostgreSQL service and a disposable test URL to CI:

```yaml
services:
  postgres:
    image: postgres:16
    env:
      POSTGRES_USER: postgres
      POSTGRES_PASSWORD: postgres
      POSTGRES_DB: app_test
    ports:
      - 5432:5432
    options: >-
      --health-cmd "pg_isready -U postgres -d app_test"
      --health-interval 10s
      --health-timeout 5s
      --health-retries 5
env:
  TEST_DATABASE_URL: postgres://postgres:postgres@localhost:5432/app_test
```

Keep a committed application `Cargo.lock`. A fresh scaffold may generate it once, but CI should not
replace an existing lockfile.

Use an isolated PostgreSQL schema per test database fixture, run the application's real migrations,
and cover at least:

- cross-tenant read or mutation denial;
- member denial for an owner/admin-only operation;
- concurrent uniqueness, invitation, seat, or idempotency constraints;
- concurrent refresh-token reuse;
- clean migration application against a fresh database.

SQLite may remain the fast fallback for tests that do not depend on PostgreSQL transaction,
locking, type, or constraint behavior.

### Align the generated Vue registration form

The CLI 0.1.46 Vue `RegisterForm` remains hidden unless its `registrationEnabled` prop is `true` or
the frontend build has:

```dotenv
VITE_ALLOW_PUBLIC_REGISTRATION=true
```

Set that frontend value only when the backend also has `ALLOW_PUBLIC_REGISTRATION=true`. The Vite
value controls presentation and is visible to clients; it is never an authorization boundary.
Existing custom frontends require no change if they already hide or omit registration.

### Verify and deploy

After the focused application edits:

```bash
tideway --json doctor --upgrade --deny-warnings
tideway doctor --deny-warnings
cargo test --locked
```

For PostgreSQL applications, run the suite with `TEST_DATABASE_URL` before deployment and apply any
intervening additive migrations through the normal release process. Tideway 0.7.30 itself requires
no new database migration.

Rollback is straightforward: application code can return to 0.7.29 without a schema rollback.
Preserve the explicit registration policy, endpoint protection, and security tests because they do
not depend on a breaking 0.7.30 API.

## 0.7.28 to 0.7.29: billing customer schema contract

This patch aligns fresh billing migrations with the schema already required by
`SeaOrmBillingStore`. Existing applications using a custom `BillingStore`, or applications without
`billing-seaorm`, require no migration.

Applications using `SeaOrmBillingStore` should:

1. Install the matching CLI and run `tideway doctor --upgrade`. The
   `TW-UPGRADE-BILLING-CUSTOMER-SCHEMA` warning means migration source does not contain
   `billing_customers.billable_type` and `billing_customers.updated_at`. Because doctor is
   read-only and source-based, an edited historical migration can appear ready while an already
   deployed database is still incompatible; `validate_schema` is the authoritative runtime check.
2. Run `tideway add billing-schema`. The command preserves sequential or timestamp migration names,
   always creates a forward repair unless one is already registered, does not edit the historical
   billing migration, and does not change application code or dependencies.
3. Review the new migration before applying it. Existing rows receive `billable_type = "legacy"`
   because Tideway cannot safely infer an application's user-versus-organization model. The value
   is not used for authorization. Backfill a domain-specific value only when the application can
   derive it unambiguously.
4. Apply the migration before deploying the upgraded framework. Then call
   `billing_store.validate_schema().await?` during startup or from a database contract test
   so the deployed schema is checked, not only the migration files.
5. Exercise a real store-backed customer/Checkout path in application CI. Stripe itself may remain
   mocked; the database interaction must use `SeaOrmBillingStore`.

The repair is additive and its down migration intentionally retains the required columns. For an
emergency rollback, roll application code back while leaving the columns in place. Dropping them
would also break historical Tideway versions whose SeaORM model already expected them.

## 0.7.27 to 0.7.28: optional credits and allowances

The credits module is opt-in. Upgrading Tideway does not create tables, change billing behavior, or
require existing applications to adopt it. Applications that want allowances or prepaid product
units should first complete the normal framework upgrade above, then make adoption a separate,
reviewable change:

1. From a clean application worktree, run `tideway add credits`. The command adds the `credits` and
   `credits-seaorm` features, enables SeaORM's `with-json` migration support, and creates a ledger
   migration using the next available migration number.
2. Review the `Cargo.toml`, `migration/Cargo.toml`, generated migration, and migration registration.
   The command never renames, renumbers, or overwrites existing application migrations. Rerunning it
   detects an existing credits migration rather than creating another one.
3. Apply the migration through the application's normal deployment workflow before deploying code
   that constructs `SeaOrmCreditStore`.
4. Wire `CreditManager` only at application-owned usage boundaries. Derive `account_id` from the
   authenticated actor; do not trust a tenant identifier supplied directly by a client.
5. If prepaid Stripe top-ups are needed, enable `credits-stripe`, define immutable server-side pack
   IDs, and attach `CreditTopUpEventSink` to the existing billing webhook handler.
6. Run `tideway doctor --deny-warnings` and the application's migration, authorization, billing, and
   concurrency tests before committing.

Rollback is additive: application code can stop using the module while retaining the ledger tables.
Do not drop the tables during an emergency application rollback because they contain balances,
reservations, idempotency records, and audit history. See [Credits and allowances](credits.md) for
the full reserve/commit workflow and operational guidance.

## CLI 0.1.42 to 0.1.43: stable JWT identity

This CLI update changes newly generated auth code and does not rewrite existing application-owned
files. New projects use Tideway 0.7.27's paired `JwtAuth` API. Existing projects can either upgrade
to that additive API or apply the same single-source-of-truth pattern with their current
`JwtIssuer` and `JwtVerifier` types.

Some older SaaS scaffolds issued tokens with the display-facing `APP_NAME` as `iss`, while protected
routes independently expected the Cargo package name. Those applications could successfully
register and log in but receive `InvalidIssuer` from protected routes when the two names differed.
Verification failed closed, so this was an availability and correctness problem rather than an
authentication bypass.

Existing applications should first run `tideway doctor --upgrade`. If it reports
`TW-UPGRADE-JWT-IDENTITY-DRIFT`, make a focused application-owned change:

1. Add stable `JWT_ISSUER` and `JWT_AUDIENCE` settings. Do not derive them from a human-readable
   product name.
2. Prefer Tideway 0.7.27's `JwtAuthConfig` and `JwtAuth` to construct the issuer and access-token
   verifier from those values at startup. If remaining on an older Tideway release, configure the
   existing `JwtIssuer` and `JwtVerifier` together from the same values.
3. Pass the configured verifier to protected modules instead of giving each module the raw secret
   and allowing it to reconstruct policy independently.
4. Add an integration test that logs in and uses the returned access token on at least one protected
   application route. Use an `APP_NAME` deliberately different from `JWT_ISSUER` in that test.

Changing issuer or audience invalidates tokens created under the old identity. If production
issuance and verification already agree, preserve those existing values in the new settings and
deploy both sides together. Do not rotate the signing secret merely to adopt the explicit settings.

## 0.7.25 to 0.7.26

This is an additive framework update with no required database migration. `ResendMailer` is
available as a first-party HTTPS email provider; existing `Mailer` implementations and SMTP
configuration continue to work unchanged.

Fresh Tideway CLI 0.1.41 SaaS projects can include secure organization invitations. Generated files
remain application-owned, so existing applications should not rerun broad scaffolds over custom
code. Adopt only the relevant schema-compatible patterns from `docs/organizations.md`, including
token digests, atomic claims, organization scoping, seat checks, and delivery rate limits.

The invitation limiter remains process-local by default. Single-replica deployments require no
additional configuration; multi-replica deployments should provide a shared
`InvitationRateLimitProvider` so all replicas enforce one quota.

## 0.7.24 to 0.7.25

Custom stores that support seat changes must override `compare_and_save_subscription`. The
default trait implementation performs its read and write separately and is intended only for
development compatibility. Production implementations must use one conditional database operation,
such as `UPDATE ... WHERE billable_id = ? AND updated_at = ?`, and return `false` when no row matched.
The saved version must differ from the expected version, including when two updates occur during the
same wall-clock tick. Add a database-backed concurrency test that starts two updates with the same
expected version and asserts exactly one succeeds. Tideway CLI 0.1.39 reports custom stores without
this override through `tideway doctor --upgrade`.

`WebhookHandler::with_event_sink` is an additive hook for application billing lifecycle work. New
SaaS scaffolds include an application-owned sink; existing applications can continue using
`WebhookHandler::new` unchanged and receive the no-op default. Event sinks run after core state
updates and must be idempotent by Stripe event ID because a sink error releases the claim for retry.

## 0.7.23 to 0.7.24

Tideway 0.7.24 corrects duplicate-event handling in the built-in `SeaOrmBillingStore`. Applications
using that store receive the code fix by updating Tideway. The store requires a
`billing_processed_events` table whose `event_id` column is the primary key.

Fresh CLI scaffolds include `m010_create_billing_processed_events`. Existing applications must add
an equivalent migration unless they already have that table and constraint. The older
`webhook_processed_events` table belongs to the generic `DatabaseIdempotencyStore`; it does not
replace the billing store's table. Use the next available migration number in applications that
already have an `m010` migration, and register it without rewriting existing migrations.

For Tideway 0.7.27, add an application-owned migration that adds `status` (default `processed`),
nullable `claim_token`, and nullable `claimed_at` columns to both processed-event tables. Existing
rows remain completed. Fresh CLI projects include `m012_add_webhook_claim_lifecycle`; do not replace
or renumber application migrations that have already run.

Applications with a custom `BillingStore` should override `acquire_event_claim`,
`complete_event_claim`, and `release_owned_event_claim`. Acquisition must atomically create or
reclaim a stale lease. Completion and release must condition on both event ID and the opaque claim
token, so an expired worker cannot mutate a newer worker's claim. `AlreadyProcessed` is only for
completed work; an active claim must remain retryable. Compatibility defaults keep existing stores
compiling, and `tideway doctor --upgrade` warns until they adopt recoverable claims.

The essential SeaORM result handling is:

```rust,ignore
match processed_event::Entity::insert(event)
    .on_conflict(
        OnConflict::column(processed_event::Column::EventId)
            .do_nothing()
            .to_owned(),
    )
    .do_nothing()
    .exec(db)
    .await?
{
    TryInsertResult::Inserted(_) => Ok(true),
    TryInsertResult::Conflicted => Ok(false),
    TryInsertResult::Empty => Err(TidewayError::internal("empty webhook claim insert")),
}
```

Keep side effects idempotent by Stripe event ID. A lease closes the process-crash loss window, but
no database claim can guarantee exactly-once execution of an external side effect after lease
expiry.

## Machine-readable findings

Upgrade findings emitted with `--json` contain a stable `code`, `affected_path`, `docs_url`,
`level`, and human-readable `message`. Warning codes currently include:

| Code | Meaning |
| --- | --- |
| `TW-UPGRADE-DEPENDENCY-MISSING` | No Tideway dependency was found. |
| `TW-UPGRADE-VERSION-MISMATCH` | The application and installed CLI target different Tideway versions. |
| `TW-UPGRADE-VALIDATOR-MISMATCH` | A direct Validator dependency is incompatible. |
| `TW-UPGRADE-STRIPE-TLS-CONFLICT` | Direct async-stripe TLS features conflict with Tideway. |
| `TW-UPGRADE-BILLING-CLAIM-LIFECYCLE` | A custom billing store lacks owned acquire, complete, or release overrides. |
| `TW-UPGRADE-BILLING-RECOVERABLE-CLAIMS` | Billing processed-event tables lack lease lifecycle columns. |
| `TW-UPGRADE-BILLING-SUBSCRIPTION-CAS` | A custom billing store lacks an atomic subscription compare-and-save override. |
| `TW-UPGRADE-BILLING-CUSTOMER-SCHEMA` | Migration source lacks required built-in billing customer columns. |
| `TW-UPGRADE-BILLING-MIGRATION-MISSING` | The built-in billing store's event migration is absent. |
| `TW-UPGRADE-BILLING-MIGRATION-PRIMARY-KEY` | The event-ID uniqueness constraint could not be confirmed. |
| `TW-UPGRADE-CREDIT-REVOCATION-SCHEMA` | Migration source lacks the credit revocation columns and `revoke` transaction kind. |
| `TW-UPGRADE-API-KEYS-SCHEMA` | `api-keys-seaorm` / `SeaOrmApiKeyStore` is used but no `api_keys` migration was found; run `tideway add api-keys`. |
| `TW-UPGRADE-JWT-ISSUER-SECRET` | The deprecated unchecked JWT issuer constructor is present. |
| `TW-UPGRADE-JWT-VERIFIER-SECRET` | The deprecated unchecked JWT verifier constructor is present. |
| `TW-UPGRADE-JWT-IDENTITY-DRIFT` | JWT issuance uses a display name while verification expects the Cargo package name. |
| `TW-UPGRADE-AUTH-REGISTRATION-POLICY` | A generated registration route is mounted without an explicit public-registration policy. |
| `TW-UPGRADE-AUTH-ENDPOINT-RATE-LIMITS` | Generated registration and refresh routes need endpoint-specific protection. |
| `TW-UPGRADE-PASSWORD-RESET-ATOMIC` | A custom password-reset store still uses the non-atomic compatibility lifecycle. |
| `TW-UPGRADE-PASSWORD-RESET-SESSION-VERSION` | Password reset does not immediately invalidate issued access tokens through a checked session version. |
| `TW-UPGRADE-PASSWORD-RESET-TOKEN-UNIQUE` | Reset-token hashes lack a database uniqueness constraint. |
| `TW-UPGRADE-APP-CONTEXT-DATABASE` | Application code accesses the old database field directly. |

For custom auth routing, remediate the two auth findings with equivalent application or gateway
controls. After reviewing the implementation, place `// tideway:auth-registration-policy` and
`// tideway:auth-endpoint-rate-limits` beside the relevant policy code so future read-only doctor
checks can distinguish an audited custom implementation from an unchanged historical scaffold.

## 0.7.13 to 0.7.23

Applications using the same surfaces as the API and SaaS presets may need these changes:

| Area | Required migration |
| --- | --- |
| Tideway | Set `tideway = "0.7.23"` and run `cargo update -p tideway --precise 0.7.23`. |
| Validation | If the app directly depends on `validator`, align it to `0.20`. A mismatch can surface as opaque Axum `Handler` trait errors. |
| Stripe | Tideway 0.7.23 billing selects async-stripe's `runtime-tokio-hyper` transport. A direct async-stripe dependency must select the same transport because async-stripe rejects multiple TLS implementations. |
| App context | Replace direct `context.database` field access with `context.database_opt()` or the appropriate public database accessor. |
| JWT issuing | Replace `JwtIssuerConfig::with_secret(...)` with `with_secure_secret(...)?`. Secrets must contain at least 32 bytes. |
| JWT verification | Replace `JwtVerifier::from_secret(...)` with `from_secret_checked(...)?`. |

The secure JWT constructor migration validates secret strength; it does not require changing token
audience or issuer policy. Treat policy changes as separate, explicitly reviewed auth work.

## Deployment Checks

- Confirm `JWT_SECRET` and any separate portal/auth secrets are at least 32 bytes before deploying.
- Expect `cargo check` to catch compile-time API migrations, but run integration tests for auth,
  billing, migrations, and generated routes.
- Commit the framework upgrade separately from security-audit cleanup and broad lockfile refreshes.
- Deploy schema additions before code that depends on them. Keep the previous application artifact
  available so code can be rolled back independently; do not drop additive event tables during an
  emergency rollback.

## Maintainer Contract

Before publishing a Tideway release:

- add release-specific notes here for any downstream edit;
- run `bash scripts/check_downstream_upgrade.sh`;
- keep `tideway doctor --upgrade` aligned with the versions and feature choices in the release;
- include the downstream upgrade result in the release checklist.
