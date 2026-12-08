"""3.4.2: trader trades by cursor and filters, iter_trader_trades, get_trader_positions."""

from urllib.parse import parse_qs, urlsplit

import responses

from pax_api import PaxClient

BASE = "https://api.predictasiax.com"


@responses.activate
def test_trader_trades_params_and_positions():
    responses.add(responses.GET, BASE + "/v1/traders/Trader-A1/trades", json={"ok": True, "data": {"trades": []}})
    responses.add(responses.GET, BASE + "/v1/traders/Trader-A1/positions", json={"ok": True, "data": {"positions": []}})
    pax = PaxClient(max_retries=1)
    pax.get_trader_trades("Trader-A1", limit=50, cursor="1733650000123456_abc", market_id="m1", side="no",
                          role="maker", since_ms=1, until_ms=2, min_notional=25)
    pax.get_trader_trades("Trader-A1")
    pax.get_trader_positions("Trader-A1", limit=3, offset=6, sort="pnl")
    q = [parse_qs(urlsplit(c.request.url).query) for c in responses.calls]
    assert q[0] == {"limit": ["50"], "cursor": ["1733650000123456_abc"], "market_id": ["m1"], "side": ["no"],
                    "role": ["maker"], "since_ms": ["1"], "until_ms": ["2"], "min_notional": ["25"]}
    assert q[1] == {}
    assert urlsplit(responses.calls[2].request.url).path == "/v1/traders/Trader-A1/positions"
    assert q[2] == {"limit": ["3"], "offset": ["6"], "sort": ["pnl"]}


@responses.activate
def test_iter_trader_trades_follows_cursor():
    pages = [
        {"ok": True, "data": {"trades": [{"trade_id": "a"}, {"trade_id": "b"}], "next_cursor": "c1"}},
        {"ok": True, "data": {"trades": [{"trade_id": "c"}], "next_cursor": None}},
    ]
    for p in pages:
        responses.add(responses.GET, BASE + "/v1/traders/T/trades", json=p)
    pax = PaxClient(max_retries=1)
    got = [t["trade_id"] for t in pax.iter_trader_trades("T", page_size=2, side="yes")]
    assert got == ["a", "b", "c"]
    q = [parse_qs(urlsplit(c.request.url).query) for c in responses.calls]
    assert q[0] == {"limit": ["2"], "side": ["yes"]}
    assert q[1] == {"limit": ["2"], "side": ["yes"], "cursor": ["c1"]}
