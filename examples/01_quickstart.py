"""Public reads, then authenticated reads with an API key.

    export PAX_API_KEY="sk_live_..."   # optional
"""

import os

from pax_api import PaxClient

pax = PaxClient()
print("health:", pax.get_health()["data"])
print("audit:", pax.audit_status()["data"]["events"])
print("book:", pax.get_orderbook("hadjar-f1-2026"))

key = os.environ.get("PAX_API_KEY")
if key:
    with PaxClient(api_key=key) as authed:
        print("balance:", authed.get_balance())
        print("positions:", authed.get_positions())
