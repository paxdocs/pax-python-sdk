"""HMAC-signed trade example — matches Polymarket's request-signing pattern.

Use HMAC when: high-frequency trading bots, high-value account protection,
or when you want per-request signature verification.

Run:
    export PAX_LIVE_KEY="sk_live_..."
    export PAX_SECRET="<64-hex secret>"
    export PAX_PASSPHRASE="<passphrase>"
    python 02_hmac_signing.py
"""

import os

from pax_api import PaxClient

pax = PaxClient(
    api_key=os.environ["PAX_LIVE_KEY"],
    secret=os.environ["PAX_SECRET"],
    passphrase=os.environ["PAX_PASSPHRASE"],
    env="production",
)

# Every request now signed automatically with POLY_* headers.
markets = pax.list_markets(category="crypto", limit=3)
for m in markets["data"]:
    print(m["market_id"], m["title"])

acct = pax.get_account()
print("Balance:", acct["data"]["balance_free"], acct["data"]["asset"])

# Idempotent order — retry-safe via client_order_id
try:
    order = pax.place_order(
        market_id="m_...",  # from list_markets
        outcome_id="yes",
        side="buy",
        order_type="limit",
        size="10",
        price="0.55",
        client_order_id="my-bot-order-2026-08-10-001",
    )
    print("Order:", order["data"]["order_id"], order["data"]["status"])
except Exception as e:
    # PaxReadOnlyModeError, PaxValidationError, PaxRateLimitError all subclass PaxError
    print("Order failed:", type(e).__name__, e)
