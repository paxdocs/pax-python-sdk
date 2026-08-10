"""End-to-end sandbox flow: faucet → create market → place order → force-settle → check P&L.

Requires sandbox key with 'trade' scope.
"""

import os
import time
import uuid

from pax_api import PaxClient

KEY = os.environ["PAX_TEST_KEY"]

with PaxClient(api_key=KEY, env="sandbox") as pax:
    # Step 1: Fresh test USDT
    print("1. Faucet →", pax.faucet()["data"]["balance_free"])

    # Step 2: Create a market from template
    idempotency_key = f"e2e-test-{uuid.uuid4()}"
    market_resp = pax.create_market(
        template_id="crypto_price_binary_60s",
        params={"asset": "BTC"},
        idempotency_key=idempotency_key,
    )
    market = market_resp["data"]["market"]
    market_id = market["market_id"]
    print(f"2. Market created: {market_id} — {market['title']}")

    # Step 3: Place order — NOT YET IMPLEMENTED on backend (spec-first, handler ships in v1.1)
    # When shipped, uncomment:
    # order = pax.place_order(market_id=market_id, outcome_id="yes",
    #                         side="buy", order_type="market", size="100",
    #                         client_order_id=f"e2e-order-{uuid.uuid4()}")
    # print(f"3. Order: {order['data']['order_id']} status={order['data']['status']}")
    print("3. place_order — coming in v1.1 (spec at /openapi, handler ships next)")

    # Step 4: Force-settle to "YES" via mock oracle (sandbox superpower)
    time.sleep(1)
    try:
        settle = pax.mock_oracle(market_id=market_id, winning_outcome_id="yes")
        print(f"4. Settled: {settle['data']['market_id']} → {settle['data']['winning_outcome_id']}")
    except Exception as e:
        print(f"4. mock_oracle: {type(e).__name__}: {e}")

    # Step 5: Check balance
    acct = pax.get_account()
    print(f"5. Balance: {acct.get('data', {}).get('balance_free', '(not yet)')}")

    # Optional: reset for next run
    pax.reset()
    print("6. Reset. Ready for next test.")
