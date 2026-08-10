"""Unit tests for HMAC signing helpers — verify matches Polymarket-compatible spec."""

import base64
import hashlib
import hmac

from pax_api.auth import build_message, sign_request


def test_message_construction() -> None:
    assert build_message("GET", "/v1/markets", "", 1786190400000) == "1786190400000GET/v1/markets"
    assert build_message("post", "/v1/orders", '{"a":1}', 1) == "1POST/v1/orders{\"a\":1}"
    assert build_message("GET", "/v1/markets?category=crypto", "", 42) == "42GET/v1/markets?category=crypto"


def test_signature_matches_reference() -> None:
    secret = "0123456789abcdef" * 4  # 64-hex
    ts = 1786190400000
    msg = f"{ts}GET/v1/health"
    expected = base64.b64encode(
        hmac.new(secret.encode(), msg.encode(), hashlib.sha256).digest()
    ).decode()
    headers = sign_request("GET", "/v1/health", "", "sk_live_ABC", secret, "pass", timestamp_ms=ts)
    assert headers["POLY_ACCESS_KEY"] == "sk_live_ABC"
    assert headers["POLY_TIMESTAMP"] == str(ts)
    assert headers["POLY_PASSPHRASE"] == "pass"
    assert headers["POLY_SIGNATURE"] == expected


def test_signature_differs_when_body_changes() -> None:
    secret = "s" * 32
    h1 = sign_request("POST", "/v1/orders", '{"size":"1"}', "k", secret, "p", timestamp_ms=1)
    h2 = sign_request("POST", "/v1/orders", '{"size":"2"}', "k", secret, "p", timestamp_ms=1)
    assert h1["POLY_SIGNATURE"] != h2["POLY_SIGNATURE"]


def test_signature_differs_when_timestamp_changes() -> None:
    secret = "s" * 32
    h1 = sign_request("GET", "/v1/health", "", "k", secret, "p", timestamp_ms=1)
    h2 = sign_request("GET", "/v1/health", "", "k", secret, "p", timestamp_ms=2)
    assert h1["POLY_SIGNATURE"] != h2["POLY_SIGNATURE"]


def test_method_is_upcased() -> None:
    secret = "s" * 32
    h1 = sign_request("get", "/v1/health", "", "k", secret, "p", timestamp_ms=1)
    h2 = sign_request("GET", "/v1/health", "", "k", secret, "p", timestamp_ms=1)
    assert h1["POLY_SIGNATURE"] == h2["POLY_SIGNATURE"]
