"""HMAC signing must match the gateway byte for byte.

Gateway: canonical = [ts, nonce, METHOD, pathname+search, body].join("\\n");
signature = base64(HMAC-SHA256(key = full sk_live_ key, canonical)).
"""

import base64
import hashlib
import hmac

import pytest

from pax_api.auth import build_canonical, sign_request

KEY = "sk_live_" + "a" * 40


def _gateway_sig(ts: str, nonce: str, method: str, path: str, body: str) -> str:
    canonical = "\n".join([ts, nonce, method, path, body])
    return base64.b64encode(hmac.new(KEY.encode(), canonical.encode(), hashlib.sha256).digest()).decode()


def test_canonical_layout() -> None:
    assert build_canonical("1700000000", "n1", "post", "/v1/orders?x=1", '{"a":1}') == \
        '1700000000\nn1\nPOST\n/v1/orders?x=1\n{"a":1}'


def test_headers_and_signature_match_gateway() -> None:
    h = sign_request("POST", "/v1/orders", '{"a":1}', "api_0123456789ab", KEY, timestamp=1700000000, nonce="abc")
    assert set(h) == {"PAX-ADDRESS", "PAX-TIMESTAMP", "PAX-NONCE", "PAX-SIGNATURE"}
    assert h["PAX-ADDRESS"] == "api_0123456789ab"
    assert h["PAX-TIMESTAMP"] == "1700000000"  # seconds, not ms
    assert h["PAX-SIGNATURE"] == _gateway_sig("1700000000", "abc", "POST", "/v1/orders", '{"a":1}')


def test_fresh_nonce_each_call() -> None:
    a = sign_request("GET", "/v1/balance", "", "api_x", KEY)
    b = sign_request("GET", "/v1/balance", "", "api_x", KEY)
    assert a["PAX-NONCE"] != b["PAX-NONCE"]


def test_requires_key_id_and_key() -> None:
    with pytest.raises(ValueError):
        sign_request("GET", "/v1/balance", "", "", KEY)
