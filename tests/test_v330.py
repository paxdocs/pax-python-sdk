"""3.3.0: quote, wait_for_fill, wait_for_settlement, order list filters."""

import threading
import time
from urllib.parse import parse_qs, urlsplit

import pytest
import requests
import responses

from pax_api import (
    PaxClient,
    PaxValidationError,
    PaxWaitAbortedError,
    PaxWaitTimeoutError,
    PaxWSClient,
    normalize_order_status,
)

BASE = "https://api.predictasiax.com"
OID = "11111111-2222-3333-4444-555555555555"


def _order(status: str, filled: str = "0", oid: str = OID) -> dict:
    return {"id": oid, "market_id": "m1", "status": status, "filled_size": filled, "size": "10"}


def _orders(*rows: dict, next_cursor=None) -> dict:
    return {"ok": True, "data": {"orders": list(rows), "count": len(rows), "next_cursor": next_cursor}}


def _q(i: int) -> dict:
    return {k: v[0] for k, v in parse_qs(urlsplit(responses.calls[i].request.url).query).items()}


def _client() -> PaxClient:
    return PaxClient(api_key="pax_live_dummy", max_retries=1)


def test_normalize_order_status() -> None:
    assert normalize_order_status("PARTIAL") == "partially_filled"
    assert normalize_order_status("partially_filled") == "partially_filled"
    assert normalize_order_status("canceled") == "cancelled"
    assert normalize_order_status("ORDER_STATUS_FILLED") == "filled"
    assert normalize_order_status(None) == ""


@responses.activate
def test_get_orders_filters() -> None:
    responses.add(responses.GET, f"{BASE}/v1/orders", json=_orders())
    _client().get_orders(status=["open", "partially_filled"], market_id="m1", from_ms=1, to_ms=2,
                         cursor="5.x", limit=10)
    assert _q(0) == {"status": "open,partially_filled", "market_id": "m1", "from_ms": "1", "to_ms": "2",
                     "cursor": "5.x", "limit": "10"}


@responses.activate
def test_wait_for_fill_until_final_from_place_result() -> None:
    for st, f in (("OPEN", "0"), ("PARTIAL", "4"), ("FILLED", "10")):
        responses.add(responses.GET, f"{BASE}/v1/orders", json=_orders(_order(st, f)))
    r = _client().wait_for_fill({"ok": True, "data": {"order_id": OID}}, market_id="m1",
                                poll_interval=0.01, timeout=5)
    assert r["status"] == "filled" and r["filled_size"] == "10"
    assert len(responses.calls) == 3
    assert _q(0)["market_id"] == "m1"


@responses.activate
def test_wait_for_fill_any_fill() -> None:
    responses.add(responses.GET, f"{BASE}/v1/orders", json=_orders(_order("OPEN")))
    responses.add(responses.GET, f"{BASE}/v1/orders", json=_orders(_order("PARTIAL", "4")))
    r = _client().wait_for_fill(OID, until="any_fill", poll_interval=0.01)
    assert r["status"] == "partially_filled" and r["filled_size"] == "4"


@pytest.mark.parametrize("st", ["CANCELLED", "EXPIRED", "REJECTED", "canceled"])
@responses.activate
def test_wait_for_fill_other_final_states(st: str) -> None:
    responses.add(responses.GET, f"{BASE}/v1/orders", json=_orders(_order(st)))
    r = _client().wait_for_fill(OID, poll_interval=0.01)
    assert r["status"] in ("cancelled", "expired", "rejected")


@responses.activate
def test_wait_for_fill_follows_cursor() -> None:
    other = "aaaaaaaa-0000-0000-0000-000000000000"
    first = _orders(_order("OPEN", oid=other), next_cursor="9." + other)
    responses.add(responses.GET, f"{BASE}/v1/orders", json=first)
    responses.add(responses.GET, f"{BASE}/v1/orders", json=_orders(_order("FILLED", "10")))
    r = _client().wait_for_fill(OID, poll_interval=0.01)
    assert r["status"] == "filled"
    assert _q(1)["cursor"] == "9." + other


@responses.activate
def test_wait_for_fill_rides_out_transient() -> None:
    err = {"ok": False, "error": {"code": "UPSTREAM_UNAVAILABLE", "message": "x"}}
    responses.add(responses.GET, f"{BASE}/v1/orders", json=err, status=503)
    rl = {"ok": False, "error": {"code": "RATE_LIMITED", "message": "x"}}
    responses.add(responses.GET, f"{BASE}/v1/orders", json=rl, status=429)
    responses.add(responses.GET, f"{BASE}/v1/orders", body=requests.ConnectionError("down"))
    responses.add(responses.GET, f"{BASE}/v1/orders", json=_orders(_order("FILLED", "10")))
    r = _client().wait_for_fill(OID, poll_interval=0.01)
    assert r["status"] == "filled"


@responses.activate
def test_wait_for_fill_raises_other_errors() -> None:
    bad = {"ok": False, "error": {"code": "VALIDATION_FAILED", "message": "bad"}}
    responses.add(responses.GET, f"{BASE}/v1/orders", json=bad, status=400)
    with pytest.raises(PaxValidationError):
        _client().wait_for_fill(OID, poll_interval=0.01)


@responses.activate
def test_wait_for_fill_timeout_keeps_last() -> None:
    responses.add(responses.GET, f"{BASE}/v1/orders", json=_orders(_order("OPEN")))
    with pytest.raises(PaxWaitTimeoutError) as ei:
        _client().wait_for_fill(OID, poll_interval=0.25, timeout=0.3)
    assert ei.value.code == "WAIT_TIMEOUT"
    assert ei.value.last["id"] == OID


@responses.activate
def test_wait_for_fill_stop() -> None:
    responses.add(responses.GET, f"{BASE}/v1/orders", json=_orders(_order("OPEN")))
    stop = threading.Event()
    threading.Timer(0.05, stop.set).start()
    t0 = time.monotonic()
    with pytest.raises(PaxWaitAbortedError):
        _client().wait_for_fill(OID, poll_interval=60, timeout=None, stop=stop)
    assert time.monotonic() - t0 < 2


@responses.activate
def test_wait_for_fill_ws_wakes_early_and_unregisters() -> None:
    responses.add(responses.GET, f"{BASE}/v1/orders", json=_orders(_order("OPEN")))
    responses.add(responses.GET, f"{BASE}/v1/orders", json=_orders(_order("FILLED", "10")))
    ws = PaxWSClient()

    def push(evt: dict) -> None:
        for cb in list(ws._handlers.get("user_orders_update", ())):
            cb(evt)

    def driver() -> None:
        time.sleep(0.1)
        push({"type": "user_orders_update", "payload": {"orderId": "other"}})
        time.sleep(0.1)
        assert len(responses.calls) == 1
        push({"type": "user_orders_update", "payload": {"orderId": OID, "status": "FILLED"}})

    threading.Thread(target=driver, daemon=True).start()
    t0 = time.monotonic()
    r = _client().wait_for_fill(OID, ws=ws, timeout=5)
    assert r["status"] == "filled"
    assert time.monotonic() - t0 < 3  # the 10 s poll interval was cut short
    assert len(responses.calls) == 2
    assert ws._handlers.get("user_orders_update") == []


@pytest.mark.parametrize("placed", [
    {"ok": True, "data": {"order_id": OID}},
    {"ok": True, "data": {"orderId": OID}},
    {"ok": True, "data": {"order": {"id": OID}}},
    {"ok": True, "data": {"ok": True}, "attribution": {"order_id": OID}},
    {"order_id": OID},
])
@responses.activate
def test_wait_for_fill_place_result_shapes(placed: dict) -> None:
    responses.add(responses.GET, f"{BASE}/v1/orders", json=_orders(_order("FILLED", "10")))
    assert _client().wait_for_fill(placed, poll_interval=0.01)["status"] == "filled"


def test_wait_for_fill_requires_id() -> None:
    with pytest.raises(ValueError):
        _client().wait_for_fill({})
    with pytest.raises(ValueError):
        _client().wait_for_fill(OID, until="soon")


@responses.activate
def test_quote_buy_and_sell() -> None:
    q = {"market_id": "m1", "side": "yes", "action": "buy", "book_routed": True,
         "best_price": {"yes": 0.5, "no": 0.5}, "fill": None}
    responses.add(responses.GET, f"{BASE}/v1/markets/m1/quote", json={"ok": True, "data": q})
    c = PaxClient()
    assert c.quote("m1", side="YES", amount=25)["data"]["book_routed"] is True
    assert urlsplit(responses.calls[0].request.url).path == "/v1/markets/m1/quote"
    assert _q(0) == {"side": "yes", "action": "buy", "amount": "25"}
    c.quote("m1", side="no", action="sell", shares="3.5")
    assert _q(1) == {"side": "no", "action": "sell", "shares": "3.5"}
    assert "Authorization" not in responses.calls[0].request.headers


def test_quote_rejects_bad_requests() -> None:
    c = PaxClient()
    with pytest.raises(ValueError, match="side"):
        c.quote("m1", side="maybe", amount=1)
    with pytest.raises(ValueError, match="amount"):
        c.quote("m1", side="yes")
    with pytest.raises(ValueError, match="shares"):
        c.quote("m1", side="yes", action="sell", amount=1)


@responses.activate
def test_wait_for_settlement() -> None:
    url = f"{BASE}/v1/markets/m1/resolution"
    responses.add(responses.GET, url, json={"ok": True, "data": {"market_id": "m1", "status": "open"}})
    up = {"ok": False, "error": {"code": "UPSTREAM_ERROR", "message": "x"}}
    responses.add(responses.GET, url, json=up, status=502)
    responses.add(responses.GET, url, json={"ok": True, "data": {"market_id": "m1", "status": "pending_resolution"}})
    responses.add(responses.GET, url, json={"ok": True, "data": {"market_id": "m1", "status": "settled",
                                                                 "settled_outcome": "YES", "settled_outcome_index": 0}})
    r = PaxClient(max_retries=1).wait_for_settlement("m1", poll_interval=0.01)
    assert r["status"] == "settled" and r["settled_outcome"] == "YES"


@responses.activate
def test_wait_for_settlement_timeout() -> None:
    open_ = {"ok": True, "data": {"market_id": "m1", "status": "open"}}
    responses.add(responses.GET, f"{BASE}/v1/markets/m1/resolution", json=open_)
    with pytest.raises(PaxWaitTimeoutError) as ei:
        PaxClient().wait_for_settlement("m1", poll_interval=1, timeout=1.1)
    assert ei.value.last["status"] == "open"


def test_ws_off() -> None:
    ws = PaxWSClient()
    h = lambda e: None  # noqa: E731
    ws.on("x", h)
    ws.off("x", h)
    ws.off("y", h)
    assert ws._handlers["x"] == []
