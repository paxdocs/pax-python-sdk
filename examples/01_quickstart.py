"""Quickstart — full trade lifecycle on sandbox in ~10 lines.

Run:
    export PAX_TEST_KEY="sk_test_..."
    pip install pax-api
    python 01_quickstart.py
"""

import os

from pax_api import PaxClient

KEY = os.environ["PAX_TEST_KEY"]

with PaxClient(api_key=KEY, env="sandbox") as pax:
    # 1. Get test USDT
    faucet = pax.faucet()
    print("Balance:", faucet["data"]["balance_free"], faucet["data"]["asset"])

    # 2. Pick a template
    tpl = pax.list_templates(category="Crypto", market_type="fast")
    template = tpl["data"][0]
    print("Template:", template["id"], template["name"])

    # 3. List markets (endpoint returns legacy shape — either 'data' or 'markets' key)
    markets = pax.list_markets(category="crypto", limit=5)
    items = markets.get("data") or markets.get("markets") or []
    print(f"Markets: {len(items)} found")

    # 4. Reset state (optional, before your next test run)
    reset = pax.reset()
    print("Reset — balance now:", reset["data"]["balance_free"])
