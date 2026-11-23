"""PaxClient transport tests (HTTP mocked with `responses`)."""

import base64
import hashlib
import hmac
import json
from urllib.parse import urlsplit

import pytest
import responses

from pax_api import PaxClient, PaxAuthError, PaxServerError, PaxValidationError

BASE = "https://api.predictasiax.com"
KEY = "sk_live_" + "b" * 40


def _gateway_verify(req) -> bool:
    """Re-implement the gateway's HMAC check against the request on the wire."""
    u = urlsplit(req.url)
    path = u.path + ("?" + u.query if u.query else "")
    body = req.body.decode() if isinstance(req.body, bytes) else (req.body or "")
    h = req.headers
    canonical = "\n".join([h["PAX-TIMESTAMP"], h["PAX-NONCE"], req.method.upper(), path, body])
    exp = base64.b64encode(hmac.new(KEY.encode(), canonical.encode(), hashlib.sha256).digest()).decode()
    return hmac.compare_digest(exp, h["PAX-SIGNATURE"])


@responses.activate
def test_paths_have_single_v1_prefix() -> None:
    responses.add(responses.GET, f"{BASE}/v1/health", json={"data": {"status": "ok"}})
    PaxClient().get_health()
    assert responses.calls[0].request.url == f"{BASE}/v1/health"


@pytest.mark.parametrize("given", [BASE, BASE + "/", BASE + "/v1", BASE + "/v1/"])
def test_base_url_normalised(given: str) -> None:
    assert PaxClient(base_url=given).base_url == BASE


@responses.activate
def test_api_key_sent_as_bearer() -> None:
    responses.add(responses.GET, f"{BASE}/v1/balance", json={"ok": True, "data": {}})
    PaxClient(api_key=KEY).get_balance()
    h = responses.calls[0].request.headers
    assert h["Authorization"] == f"Bearer {KEY}"
    assert "X-Api-Key" not in h


@responses.activate
def test_no_credentials_sends_no_auth() -> None:
    responses.add(responses.GET, f"{BASE}/v1/audit/status", json={"ok": True, "data": {}})
    PaxClient(api_key="anonymous").audit_status()
    assert "Authorization" not in responses.calls[0].request.headers


@responses.activate
def test_hmac_headers_verify_like_gateway() -> None:
    responses.add(responses.GET, f"{BASE}/v1/orders", json={"ok": True, "data": []})
    responses.add(responses.POST, f"{BASE}/v1/orders", json={"ok": True, "data": {}})
    c = PaxClient(api_key=KEY, key_id="api_0123456789ab")
    c.get_orders(status="open", limit=5)
    c.place_order("seed_politics_07db280cc82c", "yes", "0.42", "10")
    for call in responses.calls:
        h = call.request.headers
        assert "Authorization" not in h
        assert h["PAX-ADDRESS"] == "api_0123456789ab"
        assert _gateway_verify(call.request)
    assert urlsplit(responses.calls[0].request.url).query == "status=open&limit=5"


@responses.activate
def test_retry_keeps_idempotency_key_and_client_order_id_but_refreshes_nonce() -> None:
    responses.add(responses.POST, f"{BASE}/v1/orders", json={"error": {"code": "INTERNAL_ERROR"}}, status=502)
    responses.add(responses.POST, f"{BASE}/v1/orders", json={"ok": True, "data": {"id": "o1"}})
    c = PaxClient(api_key=KEY, key_id="api_0123456789ab", max_retries=3)
    import pax_api.retry as r
    orig = r.time.sleep
    r.time.sleep = lambda s: None
    try:
        c.place_order("m1", "no", "0.30", "5")
    finally:
        r.time.sleep = orig
    a, b = (call.request for call in responses.calls)
    assert a.headers["Idempotency-Key"] == b.headers["Idempotency-Key"]
    assert json.loads(a.body)["client_order_id"] == json.loads(b.body)["client_order_id"]
    assert a.headers["PAX-NONCE"] != b.headers["PAX-NONCE"]
    assert _gateway_verify(a) and _gateway_verify(b)


@responses.activate
def test_idempotency_key_matches_gateway_format() -> None:
    import re
    responses.add(responses.POST, f"{BASE}/v1/orders/cancel-all", json={"ok": True})
    PaxClient(api_key=KEY).cancel_all_orders()
    assert re.match(r"^[A-Za-z0-9_\-]{8,128}$", responses.calls[0].request.headers["Idempotency-Key"])


def test_place_order_body_and_validation() -> None:
    with pytest.raises(ValueError):
        PaxClient(api_key=KEY).place_order("m1", "buy", "0.5", "1")


@responses.activate
def test_place_order_wire_shape() -> None:
    responses.add(responses.POST, f"{BASE}/v1/orders", json={"ok": True})
    PaxClient(api_key=KEY).place_order("m1", "YES", 0.5, 2, client_order_id="c-1", funding_mode="platform")
    assert json.loads(responses.calls[0].request.body) == {
        "market_id": "m1", "side": "yes", "price": "0.5", "size": "2",
        "client_order_id": "c-1", "funding_mode": "platform",
    }


def test_rejects_legacy_secret_passphrase() -> None:
    with pytest.raises(ValueError, match="key_id"):
        PaxClient(api_key=KEY, secret="s", passphrase="p")


def test_rejects_key_id_without_key_and_bad_prefix() -> None:
    with pytest.raises(ValueError):
        PaxClient(key_id="api_x")
    with pytest.raises(ValueError):
        PaxClient(api_key="not-a-key")


@responses.activate
def test_gateway_error_shapes() -> None:
    responses.add(responses.GET, f"{BASE}/v1/balance",
                  json={"error": {"code": "AUTH_REQUIRED", "message": "endpoint requires a credential"}},
                  status=401)
    with pytest.raises(PaxAuthError):
        PaxClient().get_balance()


@responses.activate
def test_origin_error_shape() -> None:
    responses.add(responses.GET, f"{BASE}/v1/markets/x1",
                  json={"ok": False, "error": "missing-api-key"}, status=400)
    with pytest.raises(PaxValidationError):
        PaxClient().get_market("x1")


@responses.activate
def test_list_payload_passthrough() -> None:
    responses.add(responses.GET, f"{BASE}/v1/markets/m1/price-history?range=7d", json=[{"probability": 0.5, "time": 1}])
    assert PaxClient().get_price_history("m1", range="7d") == [{"probability": 0.5, "time": 1}]


@responses.activate
def test_non_retryable_500_after_attempts() -> None:
    for _ in range(2):
        responses.add(responses.GET, f"{BASE}/v1/health", json={"error": {"code": "X"}}, status=500)
    import pax_api.retry as r
    orig = r.time.sleep
    r.time.sleep = lambda s: None
    try:
        with pytest.raises(PaxServerError):
            PaxClient(max_retries=2).get_health()
    finally:
        r.time.sleep = orig


# ── 3.0.1: transport hardening ──────────────────────────────────────────────
def test_plain_http_base_url_rejected():
    with pytest.raises(ValueError):
        PaxClient(base_url="http://api.predictasiax.com")


def test_http_loopback_allowed():
    assert PaxClient(base_url="http://localhost:8787/v1").base_url == "http://localhost:8787"


@responses.activate
def test_response_body_cap():
    from pax_api.client import MAX_RESPONSE_BYTES
    from pax_api.errors import PaxError
    responses.add(responses.GET, f"{BASE}/v1/health", body=b"x" * (MAX_RESPONSE_BYTES + 1),
                  content_type="application/json")
    with pytest.raises(PaxError) as e:
        PaxClient().get_health()
    assert e.value.code == "RESPONSE_TOO_LARGE"


def test_ws_plaintext_rejected():
    from pax_api.ws_client import PaxWSClient
    with pytest.raises(ValueError):
        PaxWSClient(url="ws://predictasiax.com/ws")
    assert PaxWSClient(url="ws://localhost:9000/ws").url == "ws://localhost:9000/ws"
