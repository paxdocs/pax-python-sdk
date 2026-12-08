# pax-api — Official Python SDK for PredictAsiaX

REST + WebSocket client for the PredictAsiaX API gateway (`https://api.predictasiax.com`).

**Version 3.0.0** · MIT license · Python 3.8+ · [Changelog](CHANGELOG.md)

- **Docs**: https://docs.predictasiax.com
- **Verify**: https://docs.predictasiax.com/verify — public audit-log verifier
- **Sandbox key (anonymous)**: `POST /v1/sandbox-keys`
- **Support**: support@predictasiax.com

## Install

```bash
pip install --upgrade pax-api
```

## Quickstart

```python
from pax_api import PaxClient

# Public endpoints need no key
pax = PaxClient()
print(pax.audit_status()["data"]["events"]["total"])
print(pax.get_orderbook("hadjar-f1-2026"))

# Mint a sandbox key (the api_key is shown once — store it)
key = pax.mint_sandbox_key(org_name="my-app")["data"]["api_key"]

pax = PaxClient(api_key=key)          # sent as Authorization: Bearer sk_live_...
print(pax.get_balance())
print(pax.get_positions())
```

## Credentials

| Mode | Constructor | Sent on the wire |
|------|-------------|------------------|
| API key | `PaxClient(api_key="sk_live_...")` | `Authorization: Bearer sk_live_...` |
| HMAC signing | `PaxClient(api_key="sk_live_...", key_id="api_...")` | `PAX-ADDRESS`, `PAX-TIMESTAMP`, `PAX-NONCE`, `PAX-SIGNATURE` (no key) |
| Session / OAuth | `PaxClient(bearer_token="...")` | `Authorization: Bearer ...` |

HMAC signature (what the gateway verifies):

```text
canonical = timestamp + "\n" + nonce + "\n" + METHOD + "\n" + path_with_query + "\n" + body
signature = base64(HMAC-SHA256(key = the full sk_live_ key, msg = canonical))
```

`timestamp` is Unix seconds (accepted window ±300 s), `nonce` is single-use, `path_with_query` includes `/v1` and the query string. The SDK signs every attempt afresh, retries included. `pax_api.auth.sign_request` is exported if you need the headers yourself.

## Trading

```python
pax = PaxClient(api_key="sk_live_...", key_id="api_...")

order = pax.place_order(market_id="hadjar-f1-2026", side="yes", price="0.05", size="20")
pax.get_orders(status="open")
pax.cancel_order(order_id)
pax.cancel_all_orders(market_id="hadjar-f1-2026")

pax.place_orders_batch([
    {"market_id": "hadjar-f1-2026", "side": "yes", "price": "0.04", "size": "25"},
    {"market_id": "hadjar-f1-2026", "side": "no",  "price": "0.90", "size": "5"},
])
```

`place_order` is a limit BUY of the chosen outcome (`side="yes"` or `"no"`), price 0.01–0.99.
`get_orders` filters by `status` (one or a list of open, partially_filled, filled, cancelled,
expired, rejected), `market_id`, `from_ms` / `to_ms` and `cursor` (`data.next_cursor`).

### Price, then wait

```python
# What 25 USDT buys right now, fee included. Public; nothing is placed.
q = pax.quote("hadjar-f1-2026", side="yes", amount=25)["data"]
if not (q["fill"] and q["fill"]["filled_all"]):
    raise SystemExit("not enough depth")
print(q["fill"]["avg_price"], q["fill"]["fee_usdt"], q["fill"]["total_usdt"])

placed = pax.place_order(market_id="hadjar-f1-2026", side="yes", price=q["fill"]["worst_price"], size="10")

# Until filled, cancelled, expired or rejected (until="any_fill" also stops at the first fill).
r = pax.wait_for_fill(placed, market_id="hadjar-f1-2026", timeout=30)
print(r["status"], r["filled_size"])

# Until the market settles; timeout=None (the default) waits without a limit.
res = pax.wait_for_settlement("hadjar-f1-2026", timeout=86400)
print(res["settled_outcome"])
```

Both waits read the result over REST; a connected `PaxWSClient` passed as `ws=` to
`wait_for_fill` only ends the wait sooner. They raise `PaxWaitTimeoutError` (`.last` is the last
state read) or `PaxWaitAbortedError` (when the `stop` `threading.Event` is set), and keep waiting
through 429, 5xx and connection errors.

## Fee estimate

```python
pax.estimate_fees(size="10", price="0.55", market_id="hadjar-f1-2026", side="yes")
```

## Audit log verification

Every platform event is hash-chained and batched into SHA-256 Merkle trees. The SDK checks everything locally:

```python
from pax_api import PaxClient, verify_event, verify_merkle_proof, expected_proof_length

pax = PaxClient()
result = pax.verify_audit_event(1866215)
print(result["ok"], result["checks"])
# checks: event_hash (sha256(prev_event_hash + canonical)), fields_match_canonical,
#         same_event, seq_in_batch, position_in_batch, server_length_agrees,
#         leaf_count_agrees, merkle (incl. proof length)
# result["root_source"] is "proof" or "provided"; result["independent"] is True only
# when the Merkle check ran against the anchored root you passed (a root that is not
# a 64-hex digest fails the check instead of falling back to the proof's root)
# result["unauthenticated_fields"] / result["unauthenticated_proof_fields"]: served
# event / proof fields nothing verifiable commits to (batch_id, hash_recipe; anchor
# metadata such as batch.anchored_at_ms); identify a batch by batch_num / first_seq / last_seq

# Low level
proof = pax.audit_proof(1866215)["data"]
n = proof["batch"]["last_seq"] - proof["batch"]["first_seq"] + 1
verify_merkle_proof(proof["event_hash"], proof["batch"]["merkle_root"],
                    proof["merkle_proof"], expected_proof_length(n))
```

`verify_merkle_proof` requires `expected_length`: a proof with any other number of siblings is rejected, so an interior node cannot pass as a leaf. A root read from the same API proves internal consistency; for an independent check pass the anchored root (`pax.audit_anchor(batch_num)`) as `root=`.

Chain continuity over a range (catches a deleted, reordered or substituted event that a single-event check cannot see):

```python
from pax_api import verify_chain

events = [pax.audit_event(seq)["data"] for seq in range(100, 103)]
r = verify_chain(events)
# r["ok"], r["breaks"] = [{"seq": ..., "problem": "seq_gap" | "prev_hash_mismatch" | "event_hash_invalid"
#                                               | "fields_mismatch" | "duplicate_seq" | "seq_invalid"}]
```

## WebSocket streams

```python
from pax_api import PaxWSClient

ws = PaxWSClient(api_key="sk_live_...", subscribe_on_connect=["fast_tick"])
ws.on("user_orders_update", lambda evt: print("order", evt))   # your account's order events
ws.on_error(lambda err: print("ws error", err))  # socket errors; WS_AUTH_DENIED / WS_FORCE_LOGOUT
ws.run_forever()
```

Before every connect and reconnect the client calls `POST /v1/ws/token` (scope
`orders:read`) and sends the single-use token in `AUTH`; the API key itself is never
sent on the socket. With an HMAC key or OAuth token, pass
`token_provider=lambda: pax.create_ws_token()["data"]["token"]`. A refused or revoked
sign-in reaches `on_error` as a `PaxError` (`WS_AUTH_DENIED`, `WS_FORCE_LOGOUT`) instead of
leaving private channels silently quiet. `api_base_url` must be `https://` (cleartext only
for a loopback host) and may not carry credentials. See
`examples/03_websocket.py`.

## Webhooks

Register an endpoint for one of your apps, then verify every delivery against the raw body:

```python
hook = pax.create_webhook(app_id="app_...", url="https://example.com/pax",
                          events=["trade.filled", "deposit.credited", "market.resolved"])
secret = hook["data"]["signing_secret"]  # shown once

from pax_api import construct_webhook_event, PaxWebhookSignatureError

def handle(raw_body: bytes, signature_header: str):
    try:
        event = construct_webhook_event(raw_body, signature_header, [secret])
    except PaxWebhookSignatureError:
        return 400
    if event["event_type"] == "deposit.credited":
        ...
    return 200
```

Pass both the new and the previous secret for 24h after `rotate_webhook_secret`. `test_webhook(id, event_type="market.created")` sends a signed sample.

## Connect a user from a bot or CLI

```python
req = pax.start_device_connect(client_id="app_...", scope=["trade", "read_positions"])
print("Approve here:", req["data"]["verification_uri_complete"])
conn = pax.wait_for_connection(req)          # returns once the user approves
pax.place_order(market_id="...", side="yes", price="0.42", size="10",
                on_behalf_of=conn["account_ref"])
```

## Public data

```python
pax = PaxClient()                                   # no key
name = pax.get_leaderboard(limit=1)["data"]["traders"][0]["trader"]   # public name
pax.get_trader(name)
pax.get_trader_trades(name, limit=50, side="yes", since_ms=1764547200000)   # one page; data.next_cursor continues
for t in pax.iter_trader_trades(name, role="maker"):                    # every page
    print(t["executed_at_ms"], t["side"], t["notional_usdt"])
pax.get_trader_positions(name, sort="pnl")                              # data.summary + data.positions
manifest = pax.data_exports()                       # daily files with sha256
gz = pax.download_export("trades", "2026-12-06")    # gzip CSV bytes
```

## Builder fee and price alerts

```python
pax.get_builder_fee()
pax.schedule_builder_fee(taker_bps=20, maker_bps=5)   # takes effect after the notice period
pax.create_price_alert(market_id="...", condition="above", price="0.65")  # fires price.alert.triggered
```

## Error handling

Every response error becomes a typed exception:

```python
from pax_api import (
    PaxClient,
    PaxRateLimitError,
    PaxReadOnlyModeError,
    PaxValidationError,
    PaxWrongEnvKeyError,
    PaxError,           # base class — catch-all
)

try:
    pax.place_order(...)
except PaxRateLimitError as e:
    time.sleep(e.retry_after or 5)
except PaxValidationError as e:
    print(f"Bad request: {e.details}")
except PaxReadOnlyModeError:
    print("Trading paused by ops")
except PaxWrongEnvKeyError:
    print("Wrong environment key")
except PaxError as e:
    print(f"[{e.code}] {e.message} (request_id={e.request_id})")
```

## Automatic retry

Built-in exponential backoff on `429`, `500`, `502`, `504`. `Retry-After` header respected on rate limits. Each mutating call gets one `Idempotency-Key`, reused by every retry of that call; `place_order` also fixes its `client_order_id` before the first attempt, so a retry can never place a second order.

```python
pax = PaxClient(api_key=key, max_retries=5)
# max_retries=1 disables retries
```

## Base URL

The gateway is `https://api.predictasiax.com`; methods add the `/v1/...` path themselves. A `base_url` ending in `/v1` is accepted and normalised. Sandbox and production share the host: sandbox is a tier on the key (`tier=self_serve`), with per-order and per-day caps.

## Applications (progressive trust)

Move from sandbox → trade-capped → trade-full by submitting an application:

```python
res = pax.apply(track="self_serve", org="my-org", email="team@my-org.io")
print(res["data"]["application_code"])   # save this

status = pax.get_application(res["data"]["application_code"])
print(status["data"]["status"])           # submitted → in_review → approved / declined
```

## Support

Questions and bug reports: <mailto:support@predictasiax.com>.

## Links

- [OpenAPI spec](https://docs.predictasiax.com/openapi)
- [AsyncAPI (WebSocket) spec](https://docs.predictasiax.com/asyncapi)
- [Auth guide](https://docs.predictasiax.com/auth)
- [Verify (public Merkle verifier)](https://docs.predictasiax.com/verify)
- [Error codes](https://docs.predictasiax.com/errors)
- [Rate limits](https://docs.predictasiax.com/rate-limits)
- [FAQ](https://docs.predictasiax.com/faq)
- [Changelog](https://docs.predictasiax.com/changelog)
- [API Terms](https://docs.predictasiax.com/api-terms)

## License

MIT — see [LICENSE](LICENSE).
