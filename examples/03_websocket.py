"""WebSocket example — subscribe to real-time fills + market events.

Run:
    export PAX_TEST_KEY="sk_test_..."
    pip install "pax-api[ws]"
    python 03_websocket.py
"""

import os

from pax_api import PaxWSClient

KEY = os.environ["PAX_TEST_KEY"]

ws = PaxWSClient(
    api_key=KEY,
    env="sandbox",
    subscribe_on_connect=["fast_tick", "trade_executed", "account", "fast_round_settled"],
)

# Register handlers per event type
ws.on("fast_tick",         lambda evt: print(f"tick {evt.get('items', [])}"))
ws.on("user_orders_update", lambda evt: print(f"order {evt.get('event')} {evt}"))
ws.on("trade_executed",    lambda evt: print(f"trade {evt.get('trade_id')} {evt.get('side')} {evt.get('size')} @ {evt.get('price')}"))
ws.on("account",           lambda evt: print(f"balance now {evt.get('balance_free')}"))
ws.on("fast_round_settled", lambda evt: print(f"settled {evt.get('market_id')} → {evt.get('winning_outcome_id')}"))

# Blocks — press Ctrl+C to exit
try:
    ws.run_forever()
except KeyboardInterrupt:
    ws.close()
