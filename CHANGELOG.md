# Changelog

## 3.4.2 — 2026-12-08

### Added
- `get_trader_trades` pages through a trader's full history: `cursor` (the previous page's `data.next_cursor`) and filters `market_id`, `side`, `role` (`"taker"` / `"maker"`), `since_ms`, `until_ms`, `min_notional`. `iter_trader_trades(name, page_size=500, **filters)` yields every trade.
- `get_trader_positions(name, limit=None, offset=None, sort=None)`: `GET /v1/traders/{name}/positions`, the trader's positions with their value, unrealized P&L and status, and a summary over all of them.

## 3.4.1 — 2026-12-08

### Added
- `place_order` takes `action` (`"buy"`, default, or `"sell"` to sell shares of the outcome you hold) and `order_type` (`"limit"`, default, `"market"`, `"ioc"`, `"fok"`, `"post_only"`), as `POST /v1/orders` accepts. A market order takes no price: pass `price=None`. Before 3.4.1 the SDK could only place limit buys; other orders needed `request()`.

## 3.4.0 — 2026-12-08

### Added
- Webhook signature verification: `verify_webhook_signature(raw_body, header, secrets, tolerance_ms=300000)`, `construct_webhook_event(...)` (raises `PaxWebhookSignatureError`, code `WEBHOOK_SIGNATURE_INVALID`), `parse_webhook_signature_header()` and `WEBHOOK_EVENT_TYPES`. Accepts a list of secrets, so both secrets verify during the 24h after `rotate_webhook_secret`.
- Webhook endpoints: `list_webhooks`, `create_webhook(app_id, url, events, label=None, description=None)`, `get_webhook`, `update_webhook`, `delete_webhook`, `rotate_webhook_secret`, `list_webhook_deliveries`, `replay_webhook_delivery`, `test_webhook(id, event_type=None, data=None)`, `list_webhook_events`.
- Connect a user from a bot or CLI (device flow): `start_device_connect(client_id, scope)`, `poll_device_connect(device_code)` and `wait_for_connection(device, interval=None, timeout=None, stop=None)`, which returns the connection once the user approves and raises `ACCESS_DENIED` / `DEVICE_REQUEST_EXPIRED`.
- `place_order`, `cancel_order` and `get_orders` take `on_behalf_of` (a connected user's `account_ref`) and `subaccount_slot`.
- Public trader profiles: `get_trader(name)`, `get_trader_trades(name, limit=None)`.
- Public daily data files: `data_exports()` (manifest with sha256) and `download_export(kind, date)` (gzip CSV bytes).
- Builder fee: `get_builder_fee`, `schedule_builder_fee(taker_bps, maker_bps)`, `cancel_pending_builder_fee`, `get_builder_fee_earnings`, `get_builder_fee_ledger`; user approvals `list_builder_fee_approvals`, `approve_builder_fee`, `revoke_builder_fee_approval`.
- Price alerts: `list_price_alerts`, `create_price_alert`, `get_price_alert`, `cancel_price_alert`.
- `get_leaderboard`, `get_largest_trades`, `get_builder`, `get_builder_tier_progress`, `get_builder_leaderboard_rank`.
- `request(method, path, params=None, json_body=None)` for any documented endpoint not wrapped yet.

## 3.3.3 — 2026-12-05

### Changed
- Package links: Download points to docs.predictasiax.com/downloads, and questions and bug reports go to support@predictasiax.com. No code changes.

## 3.3.2 — 2026-12-02

### Security
- `verify_event`, `verify_chain` and `fields_match_canonical`: the `created_at_ms` binding rejects a `created_at` with an out-of-range day, hour, minute or second (for example 2026-02-30, hour 24, minute or second 60), an offset hour above 23 or minute above 59, and a timestamp followed by a newline. The conversion used `calendar.timegm`, which checks only the month and rolled the other components into a neighbouring date. Both SDKs now give the same verdict on the shared vectors in `tests/fixtures/iso_to_ms_vectors.json` (TypeScript `@predictasiax/api` 3.4.1).

## 3.3.1 — 2026-12-01

### Fixed
- `wait_for_fill` finds the order id in every shape of a `place_order` response: `data.order_id`, `data.orderId`, `data.id`, `data.order.id`, or the envelope's `attribution.order_id`. 3.3.0 read only the first three.

## 3.3.0 — 2026-12-01

### Added
- `quote(market_id, side, action="buy", amount=None, shares=None)`: average price, fee, total, best and worst price and whether the book fills the whole size, without placing anything (`GET /v1/markets/{id}/quote`, public). A buy takes `amount` (USDT), a sell takes `shares`.
- `wait_for_fill(order, market_id=None, until="final", timeout=60, poll_interval=None, ws=None, stop=None)`: waits until the order is filled, cancelled, expired or rejected (`until="any_fill"` also stops at the first partial fill) and returns `{"order", "status", "filled_size"}` as read over REST. Takes an order id or the response of `place_order`. A connected `PaxWSClient` passed as `ws` ends the wait as soon as a `user_orders_update` for that order arrives; the result is still read over REST.
- `wait_for_settlement(market_id, timeout=None, poll_interval=30, stop=None)`: polls `GET /v1/markets/{id}/resolution` until `status` is `settled` and returns its data.
- `PaxWaitTimeoutError` (code `WAIT_TIMEOUT`, `last` = last state read) and `PaxWaitAbortedError` (code `WAIT_ABORTED`). Both waits keep going through 429, 5xx and connection errors (`is_transient_wait_error`); any other error is raised.
- `get_orders` documents its filters (`status`, `market_id`, `from_ms`, `to_ms`, `cursor`, `limit`) and accepts a list for `status`.
- `normalize_order_status()`: one lower-case spelling per state (`PARTIAL` and `partially_filled` -> `partially_filled`, `canceled` -> `cancelled`).
- `PaxWSClient.off(event_type, handler)`. Handlers are now dispatched from a copy of the list, so removing one while an event is being delivered is safe.

## 3.2.4 — 2026-11-30

### Security
- `verify_event`: a `root` that is passed must be a valid 64-hex Merkle root, either bare or as the anchored batch's `merkle_root`. A missing or empty `merkle_root`, a number, or any other value now fails with a reason. Before, such a root fell back to the root inside the proof response while the result still said `independent=True`. `independent` is now true only when the Merkle check ran against the passed root.
- `verify_event`, `verify_event_hash`, `verify_chain`, `fields_match_canonical` and `verify_merkle_proof` never raise on JSON-shaped input; anything malformed is `False` / `ok=False`. Before, a deeply nested `canonical` raised `RecursionError`, a non-object `proof["batch"]` raised `AttributeError`, and a non-list `merkle_proof` raised `TypeError`. A `canonical` nested more than 64 levels deep is refused.
- `verify_event` checks the proof's `leaf_count` against the batch bounds (`last_seq - first_seq + 1`) as `checks["leaf_count_agrees"]`. When the anchored batch you pass includes `batch_num`, `checks["batch_matches_anchor"]` also requires the proof's `batch.batch_num` to equal it.
- `verify_event` results carry `unauthenticated_proof_fields`: the served proof fields nothing verifiable commits to (`verify_algo`, `verify_snippet`, `batch.anchored_at_ms`, `batch.anchor_target`, `batch.anchor_ref`, `batch.anchor_public_url`, and `batch.batch_num` unless your anchored batch names one). `ok` says nothing about them.
- `verify_chain` requires every bound field `canonical` carries to be served, as `verify_event` does, so an event with its `payload` (or `created_at_ms`) removed is a `fields_mismatch` break. Pass `data` objects of `GET /v1/audit/events/{seq}`, which serve every bound field. Seqs must be integers; anything else is `seq_invalid`.

## 3.2.3 — 2026-11-28

### Security
- `verify_event` checks `batch_seq` (and the proof's `leaf_index`) against the event's position in the batch, `seq - first_seq`, as `checks["position_in_batch"]`. Before, a served `batch_seq` was never compared to anything.
- `verify_event` results carry `unauthenticated_fields`: the served fields nothing verifiable commits to, `batch_id` and `hash_recipe`. `batch_id` is the server's internal label for a batch and appears in neither `canonical`, the Merkle root nor the anchored batch, so `ok` says nothing about it; identify a batch by `batch_num` / `first_seq` / `last_seq`.

## 3.2.2 — 2026-11-28

### Security
- `base_url` refuses a query or fragment (`https://host/?x=` or `https://host/#` swallowed every request path), and the WebSocket `url` refuses embedded credentials.
- `audit_event`, `audit_proof`, `audit_batch` and `audit_anchor` take only an `int` (`seq` from 1, `batch_num` from 0); `bool`, `float`, strings and negatives raise `ValueError` instead of being coerced into the path.
- `verify_event` no longer passes an empty or inverted batch. `first_seq`/`last_seq` must be integers with `1 <= first_seq <= last_seq`; before, `last_seq < first_seq` gave a proof length of 0, so an empty proof passed for an `event_hash` equal to the root. A malformed `expected_proof_length` fails the check instead of raising.
- `verify_event` and `verify_audit_event` accept the anchored batch `{"merkle_root", "first_seq", "last_seq"}` as `root`. Its bounds then set the seq range and the proof length, and `checks["batch_matches_anchor"]` fails if the API reports other bounds.
- `fields_match_canonical` (now exported) binds `created_at_ms` to `canonical`'s `created_at` (milliseconds, sub-millisecond digits truncated). `require_all=True` fails when a bound field `canonical` carries is not served; `verify_event` uses it.
- `verify_chain` checks the fields passed with each event against its `canonical` and reports `fields_mismatch`.

### Fixed
- `pax_api.client.__version__` (and the default `User-Agent`) said `3.1.0`; it now matches the package.

## 3.2.1 — 2026-11-24

### Security
- `verify_event_hash`, `verify_event`, `verify_audit_event` and `verify_chain` refuse a `canonical` that repeats a key in any object (and `NaN`/`Infinity`, which are not JSON). Python's `json.loads` keeps the last copy of a repeated key while other parsers keep the first, so the same hashed bytes could be read two ways; `canonical` must now have exactly one reading.
- `fields_match_canonical` compares by type as well as value. A served string matches only the identical string in `canonical`, a number only a number of the same exact decimal value, and `true`/`false`/`null` only themselves. Before, any numeric-looking string compared equal to a number (`"1234"`, `1234` and `"1.234e3"` were one value), including in identity fields such as `event_id`. The one allowance left is inside `payload`, where a number in `canonical` may be served as its plain decimal string (no exponent), because the API returns numbers a double cannot hold exactly that way.
- `verify_event_hash` requires `seq` to be the same number in the event and in `canonical` (a string `seq` no longer passes).

## 3.2.0 — 2026-11-24

### Added
- `verify_chain(events)`: checks that a range of events forms one unbroken chain (contiguous seqs, each `prev_event_hash` equal to the previous `event_hash`, every `event_hash` recomputes). Reports `seq_gap`, `prev_hash_mismatch`, `event_hash_invalid` and `duplicate_seq`.
- `verify_event` / `verify_audit_event` results carry `root_source` (`"proof"` or `"provided"`) and `independent`. A root taken from the proof response only shows the API agrees with itself; pass the anchored root for an independent check.
- `PaxWSClient.on_error(handler)`: socket errors, and refused (`auth_denied`) or revoked (`force_logout`) sign-ins as `PaxError` with code `WS_AUTH_DENIED` / `WS_FORCE_LOGOUT`. Previously these frames went only to `on(...)` handlers and private channels could go quiet while the socket stayed open.

### Fixed
- A 3xx response (redirects are not followed) was returned to the caller as data. It now raises `UNEXPECTED_REDIRECT`.
- A 2xx response whose body is only an `error` object (no `data`, `ok` not true) was returned as data; it now raises.
- `base_url` and `PaxWSClient(api_base_url=...)` refuse a URL with user info. `api_base_url`, where the API key is sent to mint sign-in tokens, is now validated at construction with the same rule as `base_url` (`https://`, cleartext only for loopback).

## 3.1.0 — 2026-11-23

### Added
- `PaxClient.create_ws_token()` — `POST /v1/ws/token`, a single-use WebSocket sign-in token (15 min, scope `orders:read`).
- `PaxWSClient(token_provider=...)`, called on every connect and reconnect; `api_base_url` for the token endpoint.

### Fixed
- `PaxWSClient(api_key=...)` sent the API key itself in `AUTH`, which the server rejected (and which put the key on the socket). It now mints a sign-in token over HTTPS for each connect; the key is never sent on the socket. A reconnect gets a new token (tokens work once).

## 3.0.1 — 2026-11-23

### Security
- `base_url` must be `https://`. `http://` is accepted only for a loopback host (`localhost`, `127.0.0.1`, `::1`), because the API key is sent on every request. Anything else raises `ValueError`.
- `PaxWSClient` accepts only `wss://` URLs (`ws://` for loopback only).
- Response bodies are read with a 10 MiB cap (`MAX_RESPONSE_BYTES`); a larger body raises `PaxError` with code `RESPONSE_TOO_LARGE` instead of being buffered in full.
- `verify_event` adds a `fields_match_canonical` check: `seq`, `event_type`, `payload`, `event_id`, `emitter`, `schema_version` and `idempotency_key` in the response must equal the values inside the hashed `canonical`. The hash alone only proved `canonical`, not the fields a caller reads. Numbers are compared by exact decimal value, because the API returns numbers beyond double precision as decimal strings.
- When the API withholds `canonical` (public view of an event that names an account), `verify_event` returns `ok: False` with a reason saying only Merkle inclusion was checked.

## 3.0.0 — 2026-11-22

2.x could not authenticate against the gateway. This release aligns the SDK with what `https://api.predictasiax.com` actually serves.

### Fixed
- Base URL is the origin `https://api.predictasiax.com`. 2.x set it to `.../v1` and then added `/v1` again, so every call went to `/v1/v1/...` (404). A `base_url` ending in `/v1` is now normalised.
- API keys are sent as `Authorization: Bearer sk_live_...`. 2.x sent `X-Api-Key`, which the gateway ignores.
- HMAC signing now matches the gateway: `PAX-ADDRESS` (key id), `PAX-TIMESTAMP` (seconds), `PAX-NONCE`, `PAX-SIGNATURE` = base64 HMAC-SHA256 keyed with the full `sk_live_` key over `timestamp\nnonce\nMETHOD\npath_with_query\nbody`. Fresh nonce and timestamp per attempt.
- One `Idempotency-Key` per logical call, reused by every retry. 2.x generated a new key on each retry attempt, so a retried POST could execute twice.
- `place_order` sends the fields the gateway requires (`side` yes/no, `price`, `size`, `client_order_id`); `client_order_id` is generated once per call when omitted.
- Every method now targets a route the gateway serves (see Changed / Removed).

### Security
- `verify_merkle_proof(leaf, root, proof, expected_length)` now requires the expected proof length and 32-byte hex elements. Without it, an interior node plus a shortened proof verified as a leaf (second-preimage).
- New `verify_event_hash` recomputes `sha256(prev_event_hash + canonical)` from `GET /v1/audit/events/{seq}`; new `verify_event` / `PaxClient.verify_audit_event` run all checks.

### Changed
- Credentials: `PaxClient(api_key=...)`, `PaxClient(api_key=..., key_id=...)` for HMAC, or `PaxClient(bearer_token=...)`. No credentials is allowed for public endpoints. `secret` / `passphrase` raise a `ValueError` explaining the migration.
- `get_account` → `get_balance` (`/v1/balance`); also `get_portfolio`, `get_positions` (`/v1/positions`), `get_orders` (`/v1/orders`), `get_order_history` (`/v1/orders/history`).
- `get_orderbook(market_id)` → `/v1/markets/{id}/orderbook`; `get_candles` → `get_price_history(market_id, range)` → `/v1/markets/{id}/price-history`.
- `create_market` → `POST /v1/composer/markets` with the composer fields.
- `cancel_orders_batch` → `cancel_all_orders(market_id=None)` (`POST /v1/orders/cancel-all`).
- `mint_sandbox_key(org_name, contact_handle=None)` (was `contact_email`, ignored by the gateway).

### Removed (no gateway route)
- `get_trades`, `get_own_trades`, `create_api_key`, `list_api_keys`, `revoke_api_key`, `admin_settle_builder`, `admin_settle_creator`.
