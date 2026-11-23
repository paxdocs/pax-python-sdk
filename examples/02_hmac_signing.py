"""HMAC-signed trading: the key signs requests and never travels on the wire.

    export PAX_API_KEY="sk_live_..."   # shown once at mint time
    export PAX_KEY_ID="api_..."        # the key's id
"""

import os

from pax_api import PaxClient, PaxError

pax = PaxClient(api_key=os.environ["PAX_API_KEY"], key_id=os.environ["PAX_KEY_ID"])

print("balance:", pax.get_balance())
try:
    order = pax.place_order(market_id="hadjar-f1-2026", side="yes", price="0.02", size="50")
    print("order:", order)
    print("open:", pax.get_orders(status="open"))
except PaxError as e:
    print(f"[{e.code}] {e.message}")
