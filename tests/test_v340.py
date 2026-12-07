"""3.4.0: webhook signatures, device connect, traders, data exports, builder fee, price alerts,
leaderboard, on_behalf_of / subaccount_slot, request()."""

import hashlib
import hmac
import json
from urllib.parse import urlsplit

import pytest
import responses

from pax_api import (
    PaxClient,
    PaxError,
    PaxWebhookSignatureError,
    construct_webhook_event,
    parse_webhook_signature_header,
    verify_webhook_signature,
)

BASE = "https://api.predictasiax.com"
BODY = json.dumps({"event_id": "evt_1", "event_type": "deposit.credited", "is_test_event": False,
                   "created_at_ms": 1, "data": {"amount_usdt": "10"}})
T = 1796650000000


def _sign(secret: str, t: int, body: str) -> str:
    return hmac.new(secret.encode(), f"{t}.{body}".encode(), hashlib.sha256).hexdigest()


def test_verify_accepts_matching_and_rotation():
    assert verify_webhook_signature(BODY, f"t={T},v1={_sign('whsec_a', T, BODY)}", "whsec_a", now_ms=T + 1000)
    h = f"t={T},v1={_sign('new', T, BODY)},v1={_sign('old', T, BODY)}"
    assert verify_webhook_signature(BODY, h, ["old"], now_ms=T)
    assert verify_webhook_signature(BODY.encode(), h, ["new", ""], now_ms=T)


def test_verify_rejects():
    h = f"t={T},v1={_sign('s', T, BODY)}"
    assert not verify_webhook_signature(BODY, h, "other", now_ms=T)
    assert not verify_webhook_signature(BODY + " ", h, "s", now_ms=T)
    assert not verify_webhook_signature(BODY, h, "s", now_ms=T + 5 * 60 * 1000 + 1)
    assert not verify_webhook_signature(BODY, "garbage", "s", now_ms=T)
    assert not verify_webhook_signature(BODY, None, "s", now_ms=T)
    assert not verify_webhook_signature(BODY, h, [], now_ms=T)


def test_parse_and_construct():
    assert parse_webhook_signature_header(f"t=5,v1={'a' * 64},v1=bad") == (5, ["a" * 64])
    assert parse_webhook_signature_header("v1=" + "a" * 64) is None
    ev = construct_webhook_event(BODY, f"t={T},v1={_sign('s', T, BODY)}", "s", now_ms=T)
    assert ev["event_type"] == "deposit.credited"
    with pytest.raises(PaxWebhookSignatureError) as e:
        construct_webhook_event(BODY, f"t={T},v1={_sign('x', T, BODY)}", "s", now_ms=T)
    assert e.value.code == "WEBHOOK_SIGNATURE_INVALID"
    assert PaxClient.verify_webhook_signature is verify_webhook_signature


def _ok(data=None):
    return {"ok": True, "data": data if data is not None else {}}


@responses.activate
def test_paths_and_bodies():
    for m in (responses.GET, responses.POST, responses.PUT, responses.DELETE, responses.PATCH):
        responses.add(m, __import__("re").compile(BASE + "/.*"), json=_ok())
    pax = PaxClient(api_key="pax_live_dummy", max_retries=1)
    pax.get_trader("Trader-A1 B")
    pax.get_trader_trades("Trader-A1", limit=5)
    pax.schedule_builder_fee(20, 5)
    pax.cancel_pending_builder_fee()
    pax.approve_builder_fee("bld_abc123", 20, 5)
    pax.create_price_alert("m1", "above", 0.65, outcome="no")
    pax.cancel_price_alert("pa_abcdefgh")
    pax.test_webhook("wh_abcdef", event_type="market.created")
    pax.start_device_connect("app_x", ["trade", "read_positions"])
    pax.create_webhook("app_x", "https://e.com/h", ["deposit.credited"])
    pax.place_order("m1", "yes", "0.5", "2", on_behalf_of="pxu_1", subaccount_slot=3)
    pax.cancel_order("ord_123", on_behalf_of="pxu_1")
    pax.request("GET", "/v1/markets/movers", params={"window": "24h"})
    c = responses.calls

    def p(i):
        u = urlsplit(c[i].request.url)
        return u.path + ("?" + u.query if u.query else "")

    def b(i):
        return json.loads(c[i].request.body)

    assert p(0) == "/v1/traders/Trader-A1%20B"
    assert p(1) == "/v1/traders/Trader-A1/trades?limit=5"
    assert (c[2].request.method, p(2), b(2)) == ("PUT", "/v1/builders/me/fee", {"taker_bps": 20, "maker_bps": 5})
    assert (c[3].request.method, p(3)) == ("DELETE", "/v1/builders/me/fee/pending")
    assert b(4) == {"builder_id": "bld_abc123", "max_taker_bps": 20, "max_maker_bps": 5}
    assert b(5) == {"market_id": "m1", "condition": "above", "price": "0.65", "outcome": "no"}
    assert (c[6].request.method, p(6)) == ("DELETE", "/v1/price-alerts/pa_abcdefgh")
    assert b(7) == {"event_type": "market.created"}
    assert b(8) == {"client_id": "app_x", "scope": "trade read_positions"}
    assert b(9) == {"app_id": "app_x", "url": "https://e.com/h", "events": ["deposit.credited"]}
    assert b(10)["on_behalf_of"] == "pxu_1" and b(10)["subaccount_slot"] == 3 and b(10)["market_id"] == "m1"
    assert (c[11].request.method, p(11)) == ("DELETE", "/v1/orders/ord_123?on_behalf_of=pxu_1")
    assert p(12) == "/v1/markets/movers?window=24h"
    with pytest.raises(ValueError):
        pax.request("GET", "v1/x")


@responses.activate
def test_wait_for_connection_polls_until_connected():
    conn = {"connection_id": "del_1", "app_id": "app_x", "account_ref": "pxu_9", "scopes": ["trade"]}
    url = BASE + "/v1/connect/device/token"
    responses.add(responses.POST, url, json=_ok({"status": "pending", "interval": 5}))
    responses.add(responses.POST, url, json=_ok({"status": "pending", "interval": 5}))
    responses.add(responses.POST, url, json=_ok({"status": "connected", "connection": conn}))
    pax = PaxClient(api_key="pax_live_dummy", max_retries=1)
    got = pax.wait_for_connection({"ok": True, "data": {"device_code": "pxdc_x", "expires_in": 600, "interval": 5}},
                                  interval=0.01)
    assert len(responses.calls) == 3
    assert json.loads(responses.calls[0].request.body) == {"device_code": "pxdc_x"}
    assert got["account_ref"] == "pxu_9"


@responses.activate
def test_wait_for_connection_raises_when_declined():
    responses.add(responses.POST, BASE + "/v1/connect/device/token", status=403,
                  json={"ok": False, "error": {"code": "ACCESS_DENIED", "message": "the user declined the connection"}})
    pax = PaxClient(api_key="pax_live_dummy", max_retries=1)
    with pytest.raises(PaxError) as e:
        pax.wait_for_connection("pxdc_x", interval=0.01)
    assert e.value.code == "ACCESS_DENIED"


@responses.activate
def test_data_exports_and_download():
    responses.add(responses.GET, BASE + "/v1/data/exports",
                  json={"keep_days": 30, "files": [{"path": "trades/2026-12-06.csv.gz"}]})
    responses.add(responses.GET, BASE + "/v1/data/exports/trades/2026-12-06.csv.gz", body=b"\x1f\x8b\x08rest",
                  content_type="application/gzip")
    pax = PaxClient()
    assert pax.data_exports()["files"][0]["path"] == "trades/2026-12-06.csv.gz"
    assert pax.download_export("trades", "2026-12-06")[:2] == b"\x1f\x8b"
    with pytest.raises(ValueError):
        pax.download_export("trades", "../etc")
    with pytest.raises(ValueError):
        pax.download_export("users", "2026-12-06")


@responses.activate
def test_place_order_action_and_order_type():
    responses.add(responses.POST, BASE + "/v1/orders", json=_ok({"order_id": "o1"}))
    pax = PaxClient(api_key="pax_live_dummy", max_retries=1)
    pax.place_order("m1", "yes", "0.6", "5", action="sell", order_type="ioc")
    pax.place_order("m1", "no", None, "3", order_type="market")
    b0 = json.loads(responses.calls[0].request.body)
    b1 = json.loads(responses.calls[1].request.body)
    assert (b0["action"], b0["order_type"], b0["price"]) == ("sell", "ioc", "0.6")
    assert b1["order_type"] == "market" and "price" not in b1 and "action" not in b1
    with pytest.raises(ValueError):
        pax.place_order("m1", "yes", "0.5", "1", order_type="market")
    with pytest.raises(ValueError):
        pax.place_order("m1", "yes", None, "1")
    with pytest.raises(ValueError):
        pax.place_order("m1", "yes", "0.5", "1", action="short")
